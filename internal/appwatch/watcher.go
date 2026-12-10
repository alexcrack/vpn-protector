package appwatch

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"os/user"
	"path"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"vpn-protector/internal/config"
	"vpn-protector/internal/rules"
)

// Sink is the firewall side (firewall.Firewall implements it).
type Sink interface {
	AddCgroups(v rules.Verdict, ids []uint64) error
	DelCgroups(v rules.Verdict, ids []uint64) error
}

// procSource and cgroupOps abstract /proc and /sys/fs/cgroup (faked in
// tests).
type procSource interface {
	PIDs() ([]int, error)
	Read(pid int) (Proc, error)
	SocketInodes(pid int) (map[uint32]bool, error)
}

type cgroupOps interface {
	ID(p string) (uint64, error)
	Ensure(p string) error
	Move(pid int, p string) error
	Release(child string) error
	Exists(p string) bool
	Populated(p string) (bool, error)
	FindChildren(base string) ([]string, error)
}

type Options struct {
	// Slices: cgroup prefixes whose processes app rules apply to.
	// Default: user sessions ("/user.slice/").
	Slices []string
	// MaxLevel: deepest cgroup level the firewall matches (firewall.MaxCgroupLevel).
	MaxLevel int
	Log      *slog.Logger
}

// label is a cgroup in the firewall's app sets.
type label struct {
	id      uint64
	verdict rules.Verdict
	unit    bool // a desktop-rule unit, not one of our children
	// name and rules describe the app for block reports: the desktop app
	// ID or the first placed process's name, and the rules that matched.
	name  string
	rules []string
}

// Watcher places processes according to app rules.
type Watcher struct {
	proc    procSource
	cg      cgroupOps
	sink    Sink
	destroy func(map[uint32]bool) (int, error)
	o       Options

	mu      sync.Mutex
	m       *Matcher
	labels  map[string]label // cgroup path -> label
	lastErr string
}

// New creates a watcher for the real /proc and /sys/fs/cgroup.
func New(sink Sink, o Options) *Watcher {
	return newWatcher(ProcFS{Root: "/proc"}, CgroupFS{Root: "/sys/fs/cgroup"}, sink, DestroySockets, o)
}

func newWatcher(p procSource, cg cgroupOps, sink Sink, destroy func(map[uint32]bool) (int, error), o Options) *Watcher {
	if len(o.Slices) == 0 {
		o.Slices = []string{"/user.slice/"}
	}
	if o.MaxLevel == 0 {
		o.MaxLevel = 10
	}
	if o.Log == nil {
		o.Log = slog.New(slog.DiscardHandler)
	}
	return &Watcher{proc: p, cg: cg, sink: sink, destroy: destroy, o: o,
		m: NewMatcher(nil), labels: map[string]label{}}
}

func (w *Watcher) inScope(cgroup string) bool {
	for _, s := range w.o.Slices {
		if strings.HasPrefix(cgroup, s) {
			return true
		}
	}
	return false
}

// home is the cgroup a process belongs to without our child component.
func home(cgroup string) string {
	if IsChild(path.Base(cgroup)) {
		return path.Dir(cgroup)
	}
	return cgroup
}

// Adopt takes over child cgroups left by a previous run that did not stop
// cleanly: they go back into the firewall sets, so the apps inside keep
// their routing (including existing connections, whose sockets still
// point at these cgroups). The first Rescan then corrects them to the
// current rules and removes empty ones. Call before SetRules.
func (w *Watcher) Adopt() error {
	w.mu.Lock()
	defer w.mu.Unlock()
	var errs []error
	for _, s := range w.o.Slices {
		children, err := w.cg.FindChildren(strings.TrimSuffix(s, "/"))
		if err != nil {
			errs = append(errs, err)
			continue
		}
		for _, c := range children {
			v := verdictOfChild(path.Base(c))
			id, err := w.cg.ID(c)
			if err == nil {
				err = w.sink.AddCgroups(v, []uint64{id})
			}
			if err != nil {
				errs = append(errs, fmt.Errorf("%s: %w", c, err))
				continue
			}
			w.labels[c] = label{id: id, verdict: v}
			w.o.Log.Info("adopted app cgroup from a previous run", "cgroup", c)
		}
	}
	return errors.Join(errs...)
}

// Run follows process starts until ctx is done. events comes from a
// Connector (nil in tests); a periodic rescan catches anything missed.
func (w *Watcher) Run(ctx context.Context, conn *Connector) error {
	if conn != nil {
		done := make(chan struct{})
		defer func() { <-done }()
		go func() {
			defer close(done)
			err := conn.Run(ctx, func(e Event) { w.handleExec(e.PID) }, func() {
				w.o.Log.Warn("process events were lost; rescanning")
				w.Rescan()
			})
			if err != nil {
				w.o.Log.Error("process event listener stopped; relying on periodic rescans", "err", err)
			}
		}()
	}
	t := time.NewTicker(30 * time.Second)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return nil
		case <-t.C:
			w.Rescan()
		}
	}
}

// SetRules applies a new matcher; processes are re-evaluated immediately.
func (w *Watcher) SetRules(m *Matcher) {
	w.mu.Lock()
	w.m = m
	w.mu.Unlock()
	w.Rescan()
}

// handleExec places a process that just started or renamed itself.
func (w *Watcher) handleExec(pid int) {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.m.Empty() && len(w.labels) == 0 {
		return
	}
	p, err := w.proc.Read(pid)
	if err != nil || !w.inScope(p.Cgroup) {
		return
	}
	if u, ok := UnitOf(p.Cgroup); ok {
		w.labelUnitLocked(u)
	}
	// Children inherit their parent's placement; their own rule can only
	// tighten it (VPN wins).
	v := Combine(w.m.Match(p), verdictOfChild(path.Base(p.Cgroup)))
	if v == rules.None {
		return
	}
	if err := w.placeLocked(p, v); err != nil {
		w.noteErrLocked("placing pid "+strconv.Itoa(pid), err)
	}
}

// Rescan evaluates every process and corrects placements. A process moved
// into a VPN-only child gets its existing sockets closed: sockets keep the
// cgroup they were created in, and established direct connections stay
// direct, so they would otherwise bypass the VPN.
func (w *Watcher) Rescan() {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.lastErr = "" // errors that persist are reported again below
	pids, err := w.proc.PIDs()
	if err != nil {
		w.noteErrLocked("listing processes", err)
		return
	}
	procs := map[int]Proc{}
	for _, pid := range pids {
		if p, err := w.proc.Read(pid); err == nil && w.inScope(p.Cgroup) {
			procs[pid] = p
		}
	}

	// Desktop rules label whole units.
	units := map[string]Unit{}
	for _, p := range procs {
		if u, ok := UnitOf(p.Cgroup); ok {
			units[u.Dir] = u
		}
	}
	newlyVPNUnits := map[string]bool{}
	for dir, u := range units {
		was := w.labels[dir]
		w.labelUnitLocked(u)
		if now := w.labels[dir]; now.verdict == rules.VPN && was.verdict != rules.VPN {
			newlyVPNUnits[dir] = true
		}
	}
	for dir, l := range w.labels {
		if l.unit {
			if _, ok := units[dir]; !ok || w.m.MatchUnit(units[dir].AppID) == rules.None {
				w.unlabelLocked(dir)
			}
		}
	}

	// Per-process verdicts: own rule, combined with the parent's when the
	// parent lives in the same cgroup (children of an app follow it; apps
	// launched into their own unit do not).
	own := map[int]rules.Verdict{}
	active := map[string]map[rules.Verdict]bool{} // home -> verdicts matched there
	for pid, p := range procs {
		v := w.m.Match(p)
		own[pid] = v
		if v != rules.None {
			h := home(p.Cgroup)
			if active[h] == nil {
				active[h] = map[rules.Verdict]bool{}
			}
			active[h][v] = true
		}
	}
	memo := map[int]rules.Verdict{}
	var verdict func(pid, depth int) rules.Verdict
	verdict = func(pid, depth int) rules.Verdict {
		if v, ok := memo[pid]; ok {
			return v
		}
		p := procs[pid]
		v := own[pid]
		if pp, ok := procs[p.PPID]; ok && depth < 64 && home(pp.Cgroup) == home(p.Cgroup) {
			v = Combine(v, verdict(p.PPID, depth+1))
		}
		memo[pid] = v
		return v
	}

	var toClose []int
	for pid, p := range procs {
		want := verdict(pid, 0)
		cur := verdictOfChild(path.Base(p.Cgroup))
		// A process that is already placed keeps its placement while a
		// process of the same app still matches the rule: this covers
		// helpers whose parent exited (orphans reparent outside the app).
		if want == rules.None && cur != rules.None && active[home(p.Cgroup)][cur] {
			want = cur
		}
		if newlyVPNUnits[unitDir(p.Cgroup)] {
			toClose = append(toClose, pid)
		}
		if want == cur {
			continue
		}
		if want == rules.None {
			if err := w.cg.Move(pid, home(p.Cgroup)); err != nil {
				w.noteErrLocked("moving pid "+strconv.Itoa(pid)+" back", err)
			}
			continue
		}
		if err := w.placeLocked(p, want); err != nil {
			w.noteErrLocked("placing pid "+strconv.Itoa(pid), err)
			continue
		}
		if want == rules.VPN {
			toClose = append(toClose, pid)
		}
	}
	w.sweepLocked()
	w.closeSocketsLocked(toClose)
}

func unitDir(cgroup string) string {
	u, _ := UnitOf(cgroup)
	return u.Dir
}

// placeLocked moves p into <home>/vpnprot-<v>. The cgroup is in the
// firewall set before the process enters it.
func (w *Watcher) placeLocked(p Proc, v rules.Verdict) error {
	target := home(p.Cgroup) + "/" + ChildName(v)
	if p.Cgroup == target {
		return nil
	}
	if Level(target) > w.o.MaxLevel {
		return fmt.Errorf("cgroup %s is deeper than the firewall matches (%d levels)", target, w.o.MaxLevel)
	}
	if _, ok := w.labels[target]; !ok {
		if err := w.cg.Ensure(target); err != nil {
			return err
		}
		id, err := w.cg.ID(target)
		if err != nil {
			return err
		}
		if err := w.sink.AddCgroups(v, []uint64{id}); err != nil {
			return err
		}
		w.labels[target] = label{id: id, verdict: v, name: appName(p)}
	}
	l := w.labels[target]
	for _, r := range w.m.RulesFor(p, v) {
		if !slices.Contains(l.rules, r) {
			l.rules = append(l.rules, r)
		}
	}
	w.labels[target] = l
	if err := w.cg.Move(p.PID, target); err != nil {
		return err
	}
	w.o.Log.Debug("placed process", "pid", p.PID, "comm", p.Comm, "verdict", v, "cgroup", target)
	return nil
}

// appName names a placed process by its script or program name (not its
// unit: a program started from a terminal would be named after the
// terminal).
func appName(p Proc) string {
	if looksLikeInterpreter(p.Exe) {
		if s := ScriptArg(p.Args); s != "" {
			return path.Base(s)
		}
	}
	return p.Comm
}

// AppRef names the app behind a labeled cgroup.
type AppRef struct {
	Name    string        // desktop app ID or program name
	AppID   string        // desktop app ID, for desktop: rules
	Verdict rules.Verdict // the label's verdict
	Rules   []string      // app rule values that caused it (config form)
}

// Describe finds the app label that applies to a socket created in
// cgroup (the cgroup itself or its nearest labeled ancestor, as the
// firewall's level matches do). ok is false when no app rule applies.
func (w *Watcher) Describe(cgroup string) (AppRef, bool) {
	w.mu.Lock()
	defer w.mu.Unlock()
	for c := path.Clean("/" + cgroup); c != "/" && c != "."; c = path.Dir(c) {
		l, ok := w.labels[c]
		if !ok {
			continue
		}
		ref := AppRef{Name: l.name, Verdict: l.verdict}
		if l.unit {
			ref.AppID = l.name
		}
		if ref.Name == "" { // adopted from a previous run
			ref.Name = path.Base(home(c))
		}
		for _, r := range l.rules {
			if w.m.Has(r, l.verdict) {
				ref.Rules = append(ref.Rules, r)
			}
		}
		return ref, true
	}
	return AppRef{}, false
}

// labelUnitLocked adds or updates the label of a desktop-rule unit.
func (w *Watcher) labelUnitLocked(u Unit) {
	v := w.m.MatchUnit(u.AppID)
	cur, has := w.labels[u.Dir]
	if v == rules.None || (has && cur.verdict == v) {
		return
	}
	if has {
		w.unlabelLocked(u.Dir)
	}
	if Level(u.Dir) > w.o.MaxLevel {
		w.noteErrLocked("labeling "+u.AppID, fmt.Errorf("cgroup deeper than %d levels", w.o.MaxLevel))
		return
	}
	id, err := w.cg.ID(u.Dir)
	if err == nil {
		err = w.sink.AddCgroups(v, []uint64{id})
	}
	if err != nil {
		w.noteErrLocked("labeling "+u.AppID, err)
		return
	}
	w.labels[u.Dir] = label{id: id, verdict: v, unit: true, name: u.AppID,
		rules: []string{config.AppDesktopPrefix + u.AppID}}
	w.o.Log.Info("app rule applies to desktop app", "app", u.AppID, "verdict", v)
}

func (w *Watcher) unlabelLocked(dir string) {
	l, ok := w.labels[dir]
	if !ok {
		return
	}
	if !l.unit {
		if err := w.cg.Release(dir); err != nil {
			w.noteErrLocked("releasing "+dir, err)
		}
	}
	if err := w.sink.DelCgroups(l.verdict, []uint64{l.id}); err != nil {
		w.noteErrLocked("unlabeling "+dir, err)
	}
	delete(w.labels, dir)
}

// sweepLocked forgets labels of cgroups that are gone and removes our
// children that became empty.
func (w *Watcher) sweepLocked() {
	for dir, l := range w.labels {
		if !w.cg.Exists(dir) {
			_ = w.sink.DelCgroups(l.verdict, []uint64{l.id})
			delete(w.labels, dir)
			continue
		}
		if !l.unit {
			if pop, err := w.cg.Populated(dir); err == nil && !pop {
				w.unlabelLocked(dir)
			}
		}
	}
}

func (w *Watcher) closeSocketsLocked(pids []int) {
	if len(pids) == 0 {
		return
	}
	inodes := map[uint32]bool{}
	for _, pid := range pids {
		ins, err := w.proc.SocketInodes(pid)
		if err != nil {
			continue
		}
		for i := range ins {
			inodes[i] = true
		}
	}
	n, err := w.destroy(inodes)
	if err != nil {
		w.noteErrLocked("closing connections of VPN-only apps", err)
	}
	if n > 0 {
		w.o.Log.Info("closed existing connections of apps that became VPN-only", "sockets", n)
	}
}

func (w *Watcher) noteErrLocked(what string, err error) {
	w.lastErr = what + ": " + err.Error()
	w.o.Log.Warn("app rules: "+what, "err", err)
}

// Close moves all processes out of our children and removes them.
func (w *Watcher) Close() error {
	w.mu.Lock()
	defer w.mu.Unlock()
	var errs []error
	for dir, l := range w.labels {
		if !l.unit {
			if err := w.cg.Release(dir); err != nil {
				errs = append(errs, err)
			}
		}
		delete(w.labels, dir)
	}
	return errors.Join(errs...)
}

// Stats summarizes what is currently labeled.
type Stats struct {
	// Cgroups: our child cgroups in use (one per app instance and verdict).
	Cgroups   int      `json:"cgroups"`
	Units     []string `json:"units"` // desktop apps labeled by desktop: rules
	LastError string   `json:"last_error,omitempty"`
}

func (w *Watcher) Stats() Stats {
	w.mu.Lock()
	defer w.mu.Unlock()
	st := Stats{Units: []string{}, LastError: w.lastErr}
	for dir, l := range w.labels {
		if l.unit {
			u, _ := UnitOf(dir)
			st.Units = append(st.Units, u.AppID)
		} else {
			st.Cgroups++
		}
	}
	slices.Sort(st.Units)
	st.Units = slices.Compact(st.Units)
	return st
}

// ProcInfo is one entry of ListProcesses (processes grouped by program).
// Processes of one program in one desktop app with the same routing are
// one entry; Comm is the name of its lowest PID (usually the main process).
type ProcInfo struct {
	Comm    string `json:"comm"`
	Exe     string `json:"exe"`
	Script  string `json:"script,omitempty"`
	AppID   string `json:"app_id,omitempty"`
	User    string `json:"user"`
	PIDs    []int  `json:"pids"`
	Verdict string `json:"verdict"` // current placement: none, direct, vpn
}

// Processes lists user-session processes for the app picker, with their
// current placement. Read-only.
func (w *Watcher) Processes() ([]ProcInfo, error) {
	pids, err := w.proc.PIDs()
	if err != nil {
		return nil, err
	}
	slices.Sort(pids) // first entry of a group: lowest PID
	w.mu.Lock()
	unitLabels := map[string]rules.Verdict{}
	for dir, l := range w.labels {
		if l.unit {
			unitLabels[dir] = l.verdict
		}
	}
	w.mu.Unlock()

	users := map[uint32]string{}
	byKey := map[string]*ProcInfo{}
	var order []string
	for _, pid := range pids {
		p, err := w.proc.Read(pid)
		if err != nil || !w.inScope(p.Cgroup) {
			continue
		}
		u, _ := UnitOf(p.Cgroup)
		script := ""
		if looksLikeInterpreter(p.Exe) {
			script = ScriptArg(p.Args)
		}
		v := Combine(verdictOfChild(path.Base(p.Cgroup)), unitLabels[u.Dir])
		prog := p.Exe
		if prog == "" {
			prog = p.Comm
		}
		key := strings.Join([]string{prog, script, u.AppID, v.String(), strconv.Itoa(int(p.UID))}, "\x00")
		pi := byKey[key]
		if pi == nil {
			name, ok := users[p.UID]
			if !ok {
				name = strconv.Itoa(int(p.UID))
				if uu, err := user.LookupId(name); err == nil {
					name = uu.Username
				}
				users[p.UID] = name
			}
			pi = &ProcInfo{Comm: p.Comm, Exe: p.Exe, Script: script, AppID: u.AppID, User: name, Verdict: v.String()}
			byKey[key] = pi
			order = append(order, key)
		}
		pi.PIDs = append(pi.PIDs, pid)
	}
	out := make([]ProcInfo, 0, len(order))
	for _, k := range order {
		out = append(out, *byKey[k])
	}
	slices.SortFunc(out, func(a, b ProcInfo) int {
		if c := strings.Compare(strings.ToLower(a.AppID), strings.ToLower(b.AppID)); c != 0 {
			return c
		}
		return strings.Compare(strings.ToLower(a.Comm), strings.ToLower(b.Comm))
	})
	return out, nil
}

func looksLikeInterpreter(exe string) bool {
	b := path.Base(exe)
	for _, p := range []string{"python", "node", "java", "perl", "ruby", "bash", "sh", "php", "gjs", "electron"} {
		if strings.HasPrefix(b, p) {
			return true
		}
	}
	return false
}
