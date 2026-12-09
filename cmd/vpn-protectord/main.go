// Command vpn-protectord is the privileged split-tunneling daemon.
//
// Without flags it runs as a daemon (root / CAP_NET_ADMIN): installs the
// nftables table, keeps policy routing in sync with the network and removes
// everything on SIGINT/SIGTERM. SIGHUP reloads the config file.
package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"os"
	"os/signal"
	"path/filepath"
	"reflect"
	"syscall"
	"time"

	"vpn-protector/internal/buildinfo"
	"vpn-protector/internal/config"
	"vpn-protector/internal/daemon"
	"vpn-protector/internal/events"
	"vpn-protector/internal/firewall"
	"vpn-protector/internal/geoip"
	"vpn-protector/internal/netwatch"
	"vpn-protector/internal/rules"
	"vpn-protector/internal/vpnstate"
)

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr))
}

type options struct {
	cfgPath      string
	check        bool
	printDefault bool
	version      bool
	dryRun       bool
	watch        bool
	jsonOut      bool
	dumpSnapshot bool
	ruleset      bool
	logLevel     string
	noDBus       bool
	stateDir     string
}

func run(args []string, stdout, stderr io.Writer) int {
	var o options
	fs := flag.NewFlagSet("vpn-protectord", flag.ContinueOnError)
	fs.SetOutput(stderr)
	fs.StringVar(&o.cfgPath, "config", config.DefaultPath, "path to config.json")
	fs.BoolVar(&o.check, "check-config", false, "validate the config file and exit")
	fs.BoolVar(&o.printDefault, "print-default-config", false, "print the default config and exit")
	fs.BoolVar(&o.version, "version", false, "print version and exit")
	fs.BoolVar(&o.dryRun, "dry-run", false, "detect and print network status without changing anything (no root needed)")
	fs.BoolVar(&o.watch, "watch", false, "with --dry-run: keep running and print status on every change")
	fs.BoolVar(&o.jsonOut, "json", false, "with --dry-run: print JSON instead of text")
	fs.BoolVar(&o.dumpSnapshot, "dump-snapshot", false, "with --dry-run: print the raw snapshot (links, routes, NM) as JSON, for bug reports")
	fs.BoolVar(&o.ruleset, "ruleset", false, "with --dry-run: print the nftables ruleset that would be installed")
	fs.StringVar(&o.logLevel, "log-level", "info", "debug, info, warn or error")
	fs.StringVar(&o.stateDir, "state-dir", "/var/lib/vpn-protector", "directory for caches (GeoIP data)")
	fs.BoolVar(&o.noDBus, "no-dbus", false, "do not serve the D-Bus API (development; no single-instance guard)")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if fs.NArg() > 0 {
		fmt.Fprintf(stderr, "unexpected arguments: %v\n", fs.Args())
		return 2
	}

	var level slog.Level
	if err := level.UnmarshalText([]byte(o.logLevel)); err != nil {
		fmt.Fprintf(stderr, "invalid --log-level %q\n", o.logLevel)
		return 2
	}
	// Info and above also go to the event history (GetEvents, live log).
	ev := events.New(1000)
	log := slog.New(ev.Handler(slog.NewTextHandler(stderr, &slog.HandlerOptions{Level: level}), slog.LevelInfo))

	switch {
	case o.version:
		fmt.Fprintln(stdout, "vpn-protectord", buildinfo.String())
		return 0
	case o.printDefault:
		b, err := config.Default().Marshal()
		if err != nil {
			fmt.Fprintln(stderr, err)
			return 1
		}
		stdout.Write(b)
		return 0
	}

	cfg, err := config.Load(o.cfgPath)
	if err != nil {
		fmt.Fprintln(stderr, "config error:", err)
		return 1
	}
	if o.check {
		fmt.Fprintf(stdout, "%s: OK (%d rules, mode %s)\n", o.cfgPath, len(cfg.Rules), cfg.Mode)
		return 0
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	if o.dryRun {
		return dryRun(ctx, o, cfg, log, stdout, stderr)
	}

	if err := daemon.CheckPrivileges(); err != nil {
		fmt.Fprintln(stderr, err)
		return 1
	}
	log.Info("starting", "version", buildinfo.String(), "config", o.cfgPath)
	if err := daemon.New(o.cfgPath, o.stateDir, log, ev, !o.noDBus).Run(ctx); err != nil {
		log.Error("exiting", "err", err)
		return 1
	}
	log.Info("stopped")
	return 0
}

func dryRun(ctx context.Context, o options, cfg *config.Config, log *slog.Logger, stdout, stderr io.Writer) int {
	nm := netwatch.NewNMClient(log)
	defer nm.Close()
	col := &netwatch.Collector{NM: nm}
	params := vpnstate.ParamsFrom(cfg)

	print := func(s vpnstate.Snapshot, st vpnstate.State) {
		switch {
		case o.dumpSnapshot:
			writeJSON(stdout, s)
		case o.jsonOut:
			writeJSON(stdout, st)
		default:
			if o.watch {
				fmt.Fprintf(stdout, "=== %s\n", s.Time.Format(time.DateTime))
			}
			st.Format(stdout)
			if o.watch {
				fmt.Fprintln(stdout)
			}
		}
	}

	if o.ruleset {
		rs := rules.Compile(cfg)
		spec := firewall.SpecFrom(cfg, rs)
		geo := geoip.New(filepath.Join(o.stateDir, "geoip"), cfg.GeoIP.Sources, log)
		if err := geo.Load(); err != nil {
			log.Warn("GeoIP cache", "err", err)
		}
		if missing := spec.AddCountries(rs, geo.Lookup); len(missing) > 0 {
			fmt.Fprintf(stdout, "# no GeoIP data in %s for: %v\n", o.stateDir, missing)
		}
		firewall.Render(stdout, spec)
		return 0
	}
	if !o.watch {
		s, err := col.Collect(ctx)
		if err != nil {
			fmt.Fprintln(stderr, "error:", err)
			return 1
		}
		print(s, vpnstate.Analyze(s, params))
		return 0
	}

	var last *vpnstate.State
	w := &netwatch.Watcher{Log: log, Collector: col}
	w.Run(ctx, func(s vpnstate.Snapshot) {
		st := vpnstate.Analyze(s, params)
		if last != nil && reflect.DeepEqual(*last, st) && !o.dumpSnapshot {
			log.Debug("network event without status change")
			return
		}
		last = &st
		print(s, st)
	})
	return 0
}

func writeJSON(w io.Writer, v any) {
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	_ = enc.Encode(v)
}
