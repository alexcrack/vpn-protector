// Command vpn-protectorctl controls vpn-protectord over the system D-Bus.
package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"slices"
	"strings"
	"syscall"
	"text/tabwriter"
	"time"

	"vpn-protector/internal/api"
	"vpn-protector/internal/appwatch"
	"vpn-protector/internal/buildinfo"
	"vpn-protector/internal/config"
	"vpn-protector/internal/events"
)

const usage = `usage: vpn-protectorctl <command> [args]

commands:
  status [--json]                    daemon, VPN, uplink and DNS status
  rules [--json]                     list rules
  add <type> <value> <action>        add or update a rule
      [--comment TEXT] [--disabled]    type: domain|cidr|country|app
                                       action: direct|vpn
                                       app values: program name, /path/to/exe,
                                       desktop:<app-id>, script:<name|/path>
  remove <type> <value>              remove a rule
  mode vpn-default|direct-default    unmatched traffic: VPN or direct
  enable | disable                   turn rerouting on / off
  config                             print the configuration (JSON)
  config set <file|->                replace the configuration (validated)
  log [-f] [-n N] [--json]           recent events; -f follows live
  geoip [--json]                     GeoIP data: age, sources, countries in rules
  geoip refresh                      download GeoIP data now and wait for the result
  apps [--json] [FILTER]             running programs, their app IDs and routing
  version                            print version

Changes are saved to the daemon's config file and applied immediately.
`

// daemonAPI is the subset of api.Client the commands use (faked in tests).
type daemonAPI interface {
	Status(context.Context) (api.Status, error)
	Config(context.Context) (*config.Config, error)
	SetConfig(context.Context, []byte) error
	SetEnabled(context.Context, bool) error
	SetMode(context.Context, config.Mode) error
	AddRule(context.Context, config.Rule) error
	RemoveRule(context.Context, config.RuleType, string) error
	Events(context.Context, uint64) ([]events.Event, error)
	RefreshGeoIP(context.Context) error
	Processes(context.Context) ([]appwatch.ProcInfo, error)
	Watch(context.Context) (<-chan api.Notification, error)
}

type env struct {
	stdin          io.Reader
	stdout, stderr io.Writer
	dial           func() (daemonAPI, func(), error)
	now            func() time.Time
}

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	e := env{
		stdin: os.Stdin, stdout: os.Stdout, stderr: os.Stderr, now: time.Now,
		dial: func() (daemonAPI, func(), error) {
			c, err := api.Dial()
			if err != nil {
				return nil, nil, err
			}
			return c, func() { c.Close() }, nil
		},
	}
	os.Exit(run(ctx, os.Args[1:], e))
}

// errUsage makes run print the usage and exit with 2.
var errUsage = errors.New("usage")

func run(ctx context.Context, args []string, e env) int {
	if len(args) == 0 {
		fmt.Fprint(e.stderr, usage)
		return 2
	}
	cmd, rest := args[0], args[1:]
	switch cmd {
	case "version", "--version", "-v":
		fmt.Fprintln(e.stdout, "vpn-protectorctl", buildinfo.String())
		return 0
	case "help", "--help", "-h":
		fmt.Fprint(e.stdout, usage)
		return 0
	}
	f, ok := commands[cmd]
	if !ok {
		fmt.Fprintf(e.stderr, "vpn-protectorctl: unknown command %q\n\n%s", cmd, usage)
		return 2
	}
	c, closeFn, err := e.dial()
	if err != nil {
		fmt.Fprintln(e.stderr, "vpn-protectorctl:", err)
		return 1
	}
	defer closeFn()
	callCtx := ctx
	timeout := 30 * time.Second
	switch cmd {
	case "log":
		timeout = 0 // log -f runs until interrupted
	case "geoip":
		timeout = 20 * time.Minute // refresh waits for the downloads
	}
	if timeout > 0 {
		var cancel context.CancelFunc
		callCtx, cancel = context.WithTimeout(ctx, timeout)
		defer cancel()
	}
	err = f(callCtx, c, rest, e)
	switch {
	case err == nil:
		return 0
	case errors.Is(err, errUsage):
		fmt.Fprint(e.stderr, usage)
		return 2
	case errors.Is(err, context.Canceled) && ctx.Err() != nil:
		return 0 // Ctrl-C
	}
	fmt.Fprintln(e.stderr, "vpn-protectorctl:", err)
	return 1
}

type command func(ctx context.Context, c daemonAPI, args []string, e env) error

var commands = map[string]command{
	"status": cmdStatus,
	"rules":  cmdRules,
	"add":    cmdAdd,
	"remove": cmdRemove,
	"mode":   cmdMode,
	"enable": func(ctx context.Context, c daemonAPI, a []string, e env) error {
		return cmdSetEnabled(ctx, c, a, e, true)
	},
	"disable": func(ctx context.Context, c daemonAPI, a []string, e env) error {
		return cmdSetEnabled(ctx, c, a, e, false)
	},
	"config": cmdConfig,
	"log":    cmdLog,
	"geoip":  cmdGeoIP,
	"apps":   cmdApps,
}

// parse accepts flags anywhere between positional arguments.
func parse(fs *flag.FlagSet, args []string) ([]string, error) {
	fs.SetOutput(io.Discard)
	var pos []string
	for {
		if err := fs.Parse(args); err != nil {
			return nil, fmt.Errorf("%w: %v", errUsage, err)
		}
		if fs.NArg() == 0 {
			return pos, nil
		}
		pos = append(pos, fs.Arg(0))
		args = fs.Args()[1:]
	}
}

func nargs(pos []string, n int) error {
	if len(pos) != n {
		return errUsage
	}
	return nil
}

func writeJSON(w io.Writer, v any) error {
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(v)
}

func cmdStatus(ctx context.Context, c daemonAPI, args []string, e env) error {
	fs := flag.NewFlagSet("status", flag.ContinueOnError)
	asJSON := fs.Bool("json", false, "")
	pos, err := parse(fs, args)
	if err != nil {
		return err
	}
	if err := nargs(pos, 0); err != nil {
		return err
	}
	st, err := c.Status(ctx)
	if err != nil {
		return err
	}
	if *asJSON {
		return writeJSON(e.stdout, st)
	}
	formatStatus(e.stdout, st, e.now())
	return nil
}

func formatStatus(w io.Writer, st api.Status, now time.Time) {
	tw := tabwriter.NewWriter(w, 0, 0, 2, ' ', 0)
	p := func(k, format string, a ...any) { fmt.Fprintf(tw, "%s\t"+format+"\n", append([]any{k}, a...)...) }
	p("Daemon:", "running %s, up %s", st.Version, now.Sub(st.Started).Round(time.Second))
	state := "ENABLED"
	if !st.Enabled {
		state = "DISABLED (VPN-only rules still enforced)"
	}
	p("Rerouting:", "%s, mode %s, %d rules", state, st.Mode, st.Rules)
	d := st.DNS
	if d.Resolved {
		guard := "guard on"
		if !d.Guard {
			guard = "guard off"
		}
		p("DNS:", "system DNS → proxy %s on %s (%s), upstreams %s", d.Server, d.Link, guard, strings.Join(d.Upstreams, ", "))
	} else {
		p("DNS:", "proxy NOT used by systemd-resolved (also listening on %s)", d.Listen)
	}
	last := "never"
	if !d.LastQuery.IsZero() {
		last = now.Sub(d.LastQuery).Round(time.Second).String() + " ago"
	}
	p("", "%d queries, %d failures, last %s; learned %d direct / %d VPN addresses",
		d.Queries, d.Failures, last, d.LearnedDirect, d.LearnedVPN)
	if g := st.GeoIP; len(g.Countries) > 0 {
		var codes []string
		for _, c := range g.Countries {
			codes = append(codes, c.Code)
		}
		p("GeoIP:", "%s; countries in rules: %s", geoAge(g, now), strings.Join(codes, ", "))
	}
	if a := st.Apps; a.Rules > 0 {
		x := fmt.Sprintf("%d rules, %d app cgroups", a.Rules, a.Cgroups)
		if len(a.Units) > 0 {
			x += "; desktop apps: " + strings.Join(a.Units, ", ")
		}
		if !a.Watching {
			x += " (process starts not followed)"
		}
		p("Apps:", "%s", x)
	}
	tw.Flush()
	fmt.Fprintln(w)
	if st.Network != nil {
		st.Network.Format(w)
	} else {
		fmt.Fprintln(w, "Network: not analyzed yet")
	}
	if len(st.Problems) > 0 {
		fmt.Fprintln(w, "\nProblems:")
		for _, x := range st.Problems {
			fmt.Fprintln(w, "  !", x)
		}
	}
}

func cmdRules(ctx context.Context, c daemonAPI, args []string, e env) error {
	fs := flag.NewFlagSet("rules", flag.ContinueOnError)
	asJSON := fs.Bool("json", false, "")
	pos, err := parse(fs, args)
	if err != nil {
		return err
	}
	if err := nargs(pos, 0); err != nil {
		return err
	}
	cfg, err := c.Config(ctx)
	if err != nil {
		return err
	}
	if *asJSON {
		return writeJSON(e.stdout, cfg.Rules)
	}
	if len(cfg.Rules) == 0 {
		fmt.Fprintln(e.stdout, "no rules")
		return nil
	}
	tw := tabwriter.NewWriter(e.stdout, 0, 0, 2, ' ', 0)
	fmt.Fprintln(tw, "TYPE\tVALUE\tACTION\tENABLED\tCOMMENT")
	for _, r := range cfg.Rules {
		on := "yes"
		if !r.Enabled {
			on = "no"
		}
		fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\n", r.Type, r.Value, r.Action, on, r.Comment)
	}
	return tw.Flush()
}

func cmdAdd(ctx context.Context, c daemonAPI, args []string, e env) error {
	fs := flag.NewFlagSet("add", flag.ContinueOnError)
	comment := fs.String("comment", "", "")
	disabled := fs.Bool("disabled", false, "")
	pos, err := parse(fs, args)
	if err != nil {
		return err
	}
	if err := nargs(pos, 3); err != nil {
		return err
	}
	r := config.Rule{Type: config.RuleType(pos[0]), Value: pos[1], Action: config.Action(pos[2]), Enabled: !*disabled, Comment: *comment}
	if err := r.Normalize(); err != nil { // early, readable error
		return err
	}
	if err := c.AddRule(ctx, r); err != nil {
		return err
	}
	fmt.Fprintf(e.stdout, "rule %s → %s saved\n", r.Key(), r.Action)
	return nil
}

func cmdRemove(ctx context.Context, c daemonAPI, args []string, e env) error {
	pos, err := parse(flag.NewFlagSet("remove", flag.ContinueOnError), args)
	if err != nil {
		return err
	}
	if err := nargs(pos, 2); err != nil {
		return err
	}
	if err := c.RemoveRule(ctx, config.RuleType(pos[0]), pos[1]); err != nil {
		return err
	}
	fmt.Fprintf(e.stdout, "rule %s:%s removed\n", pos[0], pos[1])
	return nil
}

func cmdMode(ctx context.Context, c daemonAPI, args []string, e env) error {
	if len(args) != 1 {
		return errUsage
	}
	if err := c.SetMode(ctx, config.Mode(args[0])); err != nil {
		return err
	}
	fmt.Fprintln(e.stdout, "mode:", args[0])
	return nil
}

func cmdSetEnabled(ctx context.Context, c daemonAPI, args []string, e env, on bool) error {
	if len(args) != 0 {
		return errUsage
	}
	if err := c.SetEnabled(ctx, on); err != nil {
		return err
	}
	if on {
		fmt.Fprintln(e.stdout, "rerouting enabled")
	} else {
		fmt.Fprintln(e.stdout, "rerouting disabled (VPN-only rules are still enforced)")
	}
	return nil
}

func cmdConfig(ctx context.Context, c daemonAPI, args []string, e env) error {
	switch {
	case len(args) == 0:
		cfg, err := c.Config(ctx)
		if err != nil {
			return err
		}
		b, err := cfg.Marshal()
		if err != nil {
			return err
		}
		_, err = e.stdout.Write(b)
		return err
	case len(args) == 2 && args[0] == "set":
		var b []byte
		var err error
		if args[1] == "-" {
			b, err = io.ReadAll(e.stdin)
		} else {
			b, err = os.ReadFile(args[1])
		}
		if err != nil {
			return err
		}
		if _, err := config.Parse(b); err != nil { // validate locally first
			return err
		}
		if err := c.SetConfig(ctx, b); err != nil {
			return err
		}
		fmt.Fprintln(e.stdout, "configuration replaced")
		return nil
	}
	return errUsage
}

func cmdLog(ctx context.Context, c daemonAPI, args []string, e env) error {
	fs := flag.NewFlagSet("log", flag.ContinueOnError)
	follow := fs.Bool("f", false, "")
	n := fs.Int("n", 50, "")
	asJSON := fs.Bool("json", false, "")
	pos, err := parse(fs, args)
	if err != nil {
		return err
	}
	if err := nargs(pos, 0); err != nil {
		return err
	}
	print := func(ev events.Event) {
		if *asJSON {
			b, _ := json.Marshal(ev)
			fmt.Fprintln(e.stdout, string(b))
		} else {
			fmt.Fprintln(e.stdout, formatEvent(ev))
		}
	}

	var notes <-chan api.Notification
	if *follow { // subscribe before the backfill so nothing is missed
		if notes, err = c.Watch(ctx); err != nil {
			return err
		}
	}
	evs, err := c.Events(ctx, 0)
	if err != nil {
		return err
	}
	var last uint64
	for i, ev := range evs {
		if i >= len(evs)-*n {
			print(ev)
		}
		last = ev.ID
	}
	if !*follow {
		return nil
	}
	for {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case note, ok := <-notes:
			if !ok {
				return ctx.Err()
			}
			switch {
			case note.Event != nil && note.Event.ID > last:
				print(*note.Event)
				last = note.Event.ID
			case note.OwnerChanged && !note.Running:
				fmt.Fprintln(e.stderr, "-- vpn-protectord stopped --")
			case note.OwnerChanged && note.Running:
				fmt.Fprintln(e.stderr, "-- vpn-protectord started --")
				last = 0 // a new daemon numbers events from 1
			}
		}
	}
}

func formatEvent(ev events.Event) string {
	var b strings.Builder
	fmt.Fprintf(&b, "%s %-5s %s", ev.Time.Local().Format("2006-01-02 15:04:05"), ev.Level, ev.Message)
	keys := make([]string, 0, len(ev.Attrs))
	for k := range ev.Attrs {
		keys = append(keys, k)
	}
	slices.Sort(keys)
	for _, k := range keys {
		v := ev.Attrs[k]
		s := fmt.Sprint(v)
		if xs, ok := v.([]any); ok {
			parts := make([]string, len(xs))
			for i, x := range xs {
				parts[i] = fmt.Sprint(x)
			}
			s = strings.Join(parts, ",")
		}
		if strings.ContainsAny(s, " \t\"") {
			s = fmt.Sprintf("%q", s)
		}
		fmt.Fprintf(&b, " %s=%s", k, s)
	}
	return b.String()
}

func geoAge(g api.GeoIPStatus, now time.Time) string {
	switch {
	case g.Refreshing:
		return "downloading…"
	case g.Updated.IsZero():
		return "no data yet"
	}
	return fmt.Sprintf("data from %s (%s old)", g.Updated.Local().Format("2006-01-02 15:04"), age(now.Sub(g.Updated)))
}

func age(d time.Duration) string {
	switch {
	case d >= 48*time.Hour:
		return fmt.Sprintf("%dd", int(d.Hours()/24))
	case d >= time.Hour:
		return fmt.Sprintf("%dh", int(d.Hours()))
	}
	return d.Round(time.Minute).String()
}

func cmdApps(ctx context.Context, c daemonAPI, args []string, e env) error {
	fs := flag.NewFlagSet("apps", flag.ContinueOnError)
	asJSON := fs.Bool("json", false, "")
	pos, err := parse(fs, args)
	if err != nil {
		return err
	}
	if len(pos) > 1 {
		return errUsage
	}
	ps, err := c.Processes(ctx)
	if err != nil {
		return err
	}
	if len(pos) == 1 {
		f := strings.ToLower(pos[0])
		ps = slices.DeleteFunc(ps, func(p appwatch.ProcInfo) bool {
			return !strings.Contains(strings.ToLower(p.Comm+" "+p.Exe+" "+p.Script+" "+p.AppID), f)
		})
	}
	if *asJSON {
		return writeJSON(e.stdout, ps)
	}
	if len(ps) == 0 {
		fmt.Fprintln(e.stdout, "no matching processes")
		return nil
	}
	tw := tabwriter.NewWriter(e.stdout, 0, 0, 2, ' ', 0)
	fmt.Fprintln(tw, "ROUTE	PROGRAM	PROCS	DESKTOP APP	SCRIPT	USER")
	for _, p := range ps {
		prog := p.Exe
		if prog == "" {
			prog = p.Comm
		}
		route := map[string]string{"none": "-"}[p.Verdict]
		if route == "" {
			route = p.Verdict
		}
		fmt.Fprintf(tw, "%s\t%s\t%d\t%s\t%s\t%s\n", route, prog, len(p.PIDs), dash(p.AppID), dash(p.Script), p.User)
	}
	if err := tw.Flush(); err != nil {
		return err
	}
	fmt.Fprintln(e.stdout, "\nAdd a rule: vpn-protectorctl add app <program name | /path | desktop:<app> | script:<script>> direct|vpn")
	return nil
}

func dash(s string) string {
	if s == "" {
		return "-"
	}
	return s
}

func cmdGeoIP(ctx context.Context, c daemonAPI, args []string, e env) error {
	fs := flag.NewFlagSet("geoip", flag.ContinueOnError)
	asJSON := fs.Bool("json", false, "")
	pos, err := parse(fs, args)
	if err != nil {
		return err
	}
	switch {
	case len(pos) == 0:
		st, err := c.Status(ctx)
		if err != nil {
			return err
		}
		if *asJSON {
			return writeJSON(e.stdout, st.GeoIP)
		}
		formatGeoIP(e.stdout, st.GeoIP, e.now())
		return nil
	case len(pos) == 1 && pos[0] == "refresh":
		return geoRefresh(ctx, c, e)
	}
	return errUsage
}

func formatGeoIP(w io.Writer, g api.GeoIPStatus, now time.Time) {
	tw := tabwriter.NewWriter(w, 0, 0, 2, ' ', 0)
	fmt.Fprintf(tw, "Data:\t%s\n", geoAge(g, now))
	if !g.LastAttempt.IsZero() {
		fmt.Fprintf(tw, "Last attempt:\t%s\n", g.LastAttempt.Local().Format("2006-01-02 15:04"))
	}
	next := "not scheduled (no country rules)"
	if !g.NextRefresh.IsZero() {
		next = g.NextRefresh.Local().Format("2006-01-02 15:04")
		if !g.NextRefresh.After(now) {
			next = "due now"
		}
	}
	fmt.Fprintf(tw, "Next refresh:\t%s\n", next)
	tw.Flush()

	fmt.Fprintln(w, "\nCountries in rules:")
	if len(g.Countries) == 0 {
		fmt.Fprintln(w, "  none")
	}
	tw = tabwriter.NewWriter(w, 0, 0, 2, ' ', 0)
	for _, c := range g.Countries {
		if c.Missing {
			fmt.Fprintf(tw, "  %s\t%s\tNO DATA (rule inactive)\n", c.Code, c.Action)
		} else {
			fmt.Fprintf(tw, "  %s\t%s\t%d IPv4 / %d IPv6 prefixes\n", c.Code, c.Action, c.V4, c.V6)
		}
	}
	tw.Flush()

	fmt.Fprintln(w, "\nSources:")
	tw = tabwriter.NewWriter(w, 0, 0, 2, ' ', 0)
	for _, s := range g.Sources {
		name := s.URL
		if i := strings.LastIndex(name, "/"); i >= 0 {
			name = name[i+1:]
		}
		state := "no data"
		if !s.Fetched.IsZero() {
			state = fmt.Sprintf("%s, %d records", s.Fetched.Local().Format("2006-01-02 15:04"), s.Records)
		}
		if s.Error != "" {
			state += "; last download FAILED: " + s.Error
		}
		fmt.Fprintf(tw, "  %s\t%s\n", name, state)
	}
	tw.Flush()
}

// geoRefresh starts a download and waits until the daemon reports a newer
// attempt (status signals, with polling as a fallback).
func geoRefresh(ctx context.Context, c daemonAPI, e env) error {
	before, err := c.Status(ctx)
	if err != nil {
		return err
	}
	notes, err := c.Watch(ctx)
	if err != nil {
		return err
	}
	if err := c.RefreshGeoIP(ctx); err != nil {
		return err
	}
	fmt.Fprintln(e.stderr, "downloading GeoIP data (about 45 MB)…")
	done := func(g api.GeoIPStatus) bool {
		return !g.Refreshing && g.LastAttempt.After(before.GeoIP.LastAttempt)
	}
	tick := time.NewTicker(2 * time.Second)
	defer tick.Stop()
	for {
		var st api.Status
		select {
		case <-ctx.Done():
			return ctx.Err()
		case n, ok := <-notes:
			if !ok {
				return ctx.Err()
			}
			if n.OwnerChanged && !n.Running {
				return errors.New("vpn-protectord stopped during the refresh")
			}
			if n.Status == nil {
				continue
			}
			st = *n.Status
		case <-tick.C:
			if st, err = c.Status(ctx); err != nil {
				return err
			}
		}
		if !done(st.GeoIP) {
			continue
		}
		formatGeoIP(e.stdout, st.GeoIP, e.now())
		for _, s := range st.GeoIP.Sources {
			if s.Error != "" {
				return errors.New("some sources failed; cached data is used for them")
			}
		}
		return nil
	}
}
