package appwatch

import (
	"errors"
	"maps"
	"path"
	"slices"
	"strings"
	"testing"

	"vpn-protector/internal/rules"
)

// fakeSys is an in-memory /proc + cgroupfs.
type fakeSys struct {
	procs   map[int]*Proc
	dirs    map[string]uint64
	nextID  uint64
	sockets map[int]map[uint32]bool
	closed  map[uint32]bool
}

func newFakeSys() *fakeSys {
	return &fakeSys{procs: map[int]*Proc{}, dirs: map[string]uint64{}, nextID: 100,
		sockets: map[int]map[uint32]bool{}, closed: map[uint32]bool{}}
}

func (f *fakeSys) mkdir(p string) {
	if _, ok := f.dirs[p]; !ok {
		f.nextID++
		f.dirs[p] = f.nextID
	}
}

func (f *fakeSys) spawn(pid, ppid int, exe, cgroup string, args ...string) {
	f.mkdir(cgroup)
	f.procs[pid] = &Proc{PID: pid, PPID: ppid, UID: 1000, Exe: exe, Comm: path.Base(exe), Args: append([]string{exe}, args...), Cgroup: cgroup}
}

// fork starts a child in the parent's current cgroup (inheritance).
func (f *fakeSys) fork(pid, ppid int, exe string) {
	f.spawn(pid, ppid, exe, f.procs[ppid].Cgroup)
}

func (f *fakeSys) PIDs() ([]int, error) { return slices.Sorted(maps.Keys(f.procs)), nil }
func (f *fakeSys) Read(pid int) (Proc, error) {
	if p, ok := f.procs[pid]; ok {
		return *p, nil
	}
	return Proc{}, errors.New("gone")
}
func (f *fakeSys) SocketInodes(pid int) (map[uint32]bool, error) { return f.sockets[pid], nil }

func (f *fakeSys) ID(p string) (uint64, error) {
	if id, ok := f.dirs[p]; ok {
		return id, nil
	}
	return 0, errors.New("no cgroup " + p)
}
func (f *fakeSys) Ensure(p string) error { f.mkdir(p); return nil }
func (f *fakeSys) Move(pid int, p string) error {
	if _, ok := f.dirs[p]; !ok {
		return errors.New("no cgroup " + p)
	}
	if pr, ok := f.procs[pid]; ok {
		pr.Cgroup = p
	}
	return nil
}
func (f *fakeSys) Release(child string) error {
	for _, p := range f.procs {
		if p.Cgroup == child {
			p.Cgroup = path.Dir(child)
		}
	}
	delete(f.dirs, child)
	return nil
}
func (f *fakeSys) Exists(p string) bool { _, ok := f.dirs[p]; return ok }
func (f *fakeSys) Populated(p string) (bool, error) {
	for _, pr := range f.procs {
		if pr.Cgroup == p || strings.HasPrefix(pr.Cgroup, p+"/") {
			return true, nil
		}
	}
	return false, nil
}
func (f *fakeSys) FindChildren(base string) ([]string, error) {
	var out []string
	for d := range f.dirs {
		if strings.HasPrefix(d, base+"/") && IsChild(path.Base(d)) {
			out = append(out, d)
		}
	}
	return out, nil
}
func (f *fakeSys) destroy(in map[uint32]bool) (int, error) {
	for i := range in {
		f.closed[i] = true
	}
	return len(in), nil
}

type fakeSink struct {
	sets map[rules.Verdict]map[uint64]bool
}

func newFakeSink() *fakeSink {
	return &fakeSink{sets: map[rules.Verdict]map[uint64]bool{rules.Direct: {}, rules.VPN: {}}}
}
func (s *fakeSink) AddCgroups(v rules.Verdict, ids []uint64) error {
	for _, id := range ids {
		s.sets[v][id] = true
	}
	return nil
}
func (s *fakeSink) DelCgroups(v rules.Verdict, ids []uint64) error {
	for _, id := range ids {
		delete(s.sets[v], id)
	}
	return nil
}

const (
	appSlice = "/user.slice/user-1000.slice/user@1000.service/app.slice"
	tab      = appSlice + "/app-org.kde.yakuake-14322.scope/tab(42419).scope"
	tgScope  = appSlice + "/app-org.telegram.desktop-555.scope"
)

func setup(t *testing.T) (*fakeSys, *fakeSink, *Watcher) {
	t.Helper()
	fs, sink := newFakeSys(), newFakeSink()
	fs.mkdir("/system.slice/cron.service")
	fs.spawn(1, 0, "/usr/lib/systemd/systemd", "/init.scope")
	fs.spawn(10, 1, "/usr/bin/bash", tab)
	fs.spawn(20, 1, "/usr/bin/telegram-desktop", tgScope)
	fs.spawn(30, 1, "/usr/bin/curl", "/system.slice/cron.service")
	return fs, sink, newWatcher(fs, fs, sink, fs.destroy, Options{})
}

// labeled reports which set the cgroup a process is in (or its unit) is in.
func labeled(fs *fakeSys, sink *fakeSink, pid int) rules.Verdict {
	cg := fs.procs[pid].Cgroup
	v := rules.None
	for dir := cg; dir != "/" && dir != "."; dir = path.Dir(dir) {
		id := fs.dirs[dir]
		if sink.sets[rules.VPN][id] {
			v = Combine(v, rules.VPN)
		} else if sink.sets[rules.Direct][id] {
			v = Combine(v, rules.Direct)
		}
	}
	return v
}

func TestWatcherPlacement(t *testing.T) {
	fs, sink, w := setup(t)
	fs.sockets[10] = map[uint32]bool{7: true}
	w.SetRules(NewMatcher(map[rules.Verdict][]string{rules.VPN: {"curl", "chrome"}, rules.Direct: {"bash"}}))

	if got := fs.procs[10].Cgroup; got != tab+"/vpnprot-direct" {
		t.Fatalf("bash in %s", got)
	}
	if labeled(fs, sink, 10) != rules.Direct {
		t.Error("bash not labeled direct")
	}
	if fs.procs[30].Cgroup != "/system.slice/cron.service" {
		t.Error("system service must not be touched")
	}
	if fs.closed[7] {
		t.Error("direct placement must not close sockets")
	}

	// chrome started from the terminal: inherits direct, own rule VPN wins.
	fs.fork(40, 10, "/opt/google/chrome/chrome")
	w.handleExec(40)
	if got := fs.procs[40].Cgroup; got != tab+"/vpnprot-vpn" || labeled(fs, sink, 40) != rules.VPN {
		t.Fatalf("chrome in %s (%v)", got, labeled(fs, sink, 40))
	}
	// Block reports name the app and the rule (also for sockets in a
	// cgroup below the labeled one).
	for _, cg := range []string{tab + "/vpnprot-vpn", tab + "/vpnprot-vpn/sub"} {
		ref, ok := w.Describe(cg)
		if !ok || ref.Name != "chrome" || ref.Verdict != rules.VPN || !slices.Equal(ref.Rules, []string{"chrome"}) {
			t.Errorf("Describe(%s) = %+v, %v", cg, ref, ok)
		}
	}
	if _, ok := w.Describe(tab); ok {
		t.Error("Describe of an unlabeled cgroup")
	}
	// chrome's helpers inherit VPN without any rule of their own.
	fs.fork(41, 40, "/opt/google/chrome/chrome_crashpad_handler")
	w.handleExec(41)
	fs.fork(42, 10, "/usr/bin/ls") // bash child: direct by inheritance
	w.handleExec(42)
	if labeled(fs, sink, 41) != rules.VPN || labeled(fs, sink, 42) != rules.Direct {
		t.Error("inheritance")
	}
	// Orphaned helper (parent exited, reparented to init) keeps VPN while
	// chrome still runs.
	fs.procs[41].PPID = 1
	w.Rescan()
	if labeled(fs, sink, 41) != rules.VPN {
		t.Error("orphan lost its placement")
	}

	// chrome rule removed: chrome follows its parent (direct); the orphan
	// has no matching relative left and goes home; the vpn child vanishes.
	w.SetRules(NewMatcher(map[rules.Verdict][]string{rules.Direct: {"bash"}}))
	if labeled(fs, sink, 40) != rules.Direct {
		t.Errorf("chrome: %s", fs.procs[40].Cgroup)
	}
	if fs.procs[41].Cgroup != tab || labeled(fs, sink, 41) != rules.None {
		t.Errorf("orphan: %s", fs.procs[41].Cgroup)
	}
	if fs.Exists(tab+"/vpnprot-vpn") || len(sink.sets[rules.VPN]) != 0 {
		t.Error("empty vpn child must be removed and unlabeled")
	}

	// bash switched to VPN: moved, existing sockets closed, old child gone.
	w.SetRules(NewMatcher(map[rules.Verdict][]string{rules.VPN: {"bash"}}))
	if labeled(fs, sink, 10) != rules.VPN || !fs.closed[7] {
		t.Errorf("bash switched to vpn: %v closed=%v", labeled(fs, sink, 10), fs.closed[7])
	}
	if fs.Exists(tab+"/vpnprot-direct") || len(sink.sets[rules.Direct]) != 0 {
		t.Error("direct child must be removed")
	}

	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	if fs.procs[10].Cgroup != tab || fs.Exists(tab+"/vpnprot-vpn") {
		t.Error("Close must release everything")
	}
}

func TestWatcherDesktopRule(t *testing.T) {
	fs, sink, w := setup(t)
	fs.sockets[20] = map[uint32]bool{9: true}
	w.SetRules(NewMatcher(map[rules.Verdict][]string{rules.VPN: {"desktop:org.telegram.desktop"}}))
	if fs.procs[20].Cgroup != tgScope {
		t.Error("desktop rule must not move processes")
	}
	if labeled(fs, sink, 20) != rules.VPN || !fs.closed[9] {
		t.Error("unit must be labeled VPN and existing sockets closed")
	}
	if st := w.Stats(); len(st.Units) != 1 || st.Units[0] != "org.telegram.desktop" {
		t.Errorf("stats %+v", st)
	}
	if ref, ok := w.Describe(tgScope); !ok || ref.AppID != "org.telegram.desktop" ||
		!slices.Equal(ref.Rules, []string{"desktop:org.telegram.desktop"}) {
		t.Errorf("Describe = %+v, %v", ref, ok)
	}
	// A new instance of the app (new scope) is labeled on exec.
	fs.spawn(21, 1, "/usr/bin/telegram-desktop", appSlice+"/app-org.telegram.desktop-777.scope")
	w.handleExec(21)
	if labeled(fs, sink, 21) != rules.VPN {
		t.Error("new scope not labeled")
	}
	// Unit gone: label dropped on the next rescan.
	delete(fs.procs, 21)
	delete(fs.dirs, appSlice+"/app-org.telegram.desktop-777.scope")
	w.Rescan()
	if len(sink.sets[rules.VPN]) != 1 {
		t.Errorf("vpn set %v", sink.sets[rules.VPN])
	}
	w.SetRules(NewMatcher(nil))
	if len(sink.sets[rules.VPN]) != 0 || labeled(fs, sink, 20) != rules.None {
		t.Error("rule removal must unlabel the unit")
	}
}

func TestWatcherAdopt(t *testing.T) {
	fs, sink, w := setup(t)
	// Left by a crashed run: bash in a vpn child, plus an empty one.
	fs.mkdir(tab + "/vpnprot-vpn")
	fs.procs[10].Cgroup = tab + "/vpnprot-vpn"
	fs.mkdir(tgScope + "/vpnprot-direct")
	fs.mkdir(appSlice + "/vpnprot-foreign")
	if err := w.Adopt(); err != nil {
		t.Fatal(err)
	}
	if labeled(fs, sink, 10) != rules.VPN {
		t.Error("adopted child must be labeled before rules apply")
	}
	w.SetRules(NewMatcher(map[rules.Verdict][]string{rules.VPN: {"bash"}}))
	if fs.procs[10].Cgroup != tab+"/vpnprot-vpn" || labeled(fs, sink, 10) != rules.VPN {
		t.Error("still-matching process must stay")
	}
	if fs.Exists(tgScope + "/vpnprot-direct") {
		t.Error("empty leftover must be removed")
	}
	if !fs.Exists(appSlice + "/vpnprot-foreign") {
		t.Error("a foreign vpnprot-* cgroup must be left alone")
	}
}

func TestWatcherMaxLevel(t *testing.T) {
	fs, sink, _ := setup(t)
	w := newWatcher(fs, fs, sink, fs.destroy, Options{MaxLevel: 6})
	w.SetRules(NewMatcher(map[rules.Verdict][]string{rules.VPN: {"bash"}}))
	if fs.procs[10].Cgroup != tab || w.Stats().LastError == "" {
		t.Errorf("too deep must be refused and reported: %s %q", fs.procs[10].Cgroup, w.Stats().LastError)
	}
}

func TestProcesses(t *testing.T) {
	fs, _, w := setup(t)
	fs.fork(11, 10, "/usr/bin/bash")
	w.SetRules(NewMatcher(map[rules.Verdict][]string{rules.Direct: {"telegram-desktop"}}))
	ps, err := w.Processes()
	if err != nil {
		t.Fatal(err)
	}
	if len(ps) != 2 { // bash (2 pids), telegram; curl (system) and init excluded
		t.Fatalf("%+v", ps)
	}
	if ps[0].Comm != "bash" || len(ps[0].PIDs) != 2 || ps[0].AppID != "org.kde.yakuake" || ps[0].Verdict != "none" {
		t.Errorf("bash %+v", ps[0])
	}
	if ps[1].Comm != "telegram-desktop" || ps[1].Verdict != "direct" || ps[1].AppID != "org.telegram.desktop" {
		t.Errorf("telegram %+v", ps[1])
	}
}
