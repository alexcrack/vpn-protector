// Package daemon wires the components together: it applies the firewall
// ruleset, keeps policy routing and DNS in sync with the network state,
// serves the D-Bus API and cleans up on exit.
package daemon

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"os/signal"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/godbus/dbus/v5"
	"golang.org/x/sys/unix"

	"vpn-protector/internal/api"
	"vpn-protector/internal/appwatch"
	"vpn-protector/internal/buildinfo"
	"vpn-protector/internal/config"
	"vpn-protector/internal/events"
	"vpn-protector/internal/firewall"
	"vpn-protector/internal/geoip"
	"vpn-protector/internal/netwatch"
	"vpn-protector/internal/routing"
	"vpn-protector/internal/rules"
	"vpn-protector/internal/vpnstate"
)

type Daemon struct {
	log      *slog.Logger
	cfgPath  string
	stateDir string
	ev       *events.Log
	now      func() time.Time
	useDBus  bool
	started  time.Time

	mu     sync.Mutex
	cfg    *config.Config
	fw     *firewall.Firewall
	rt     *routing.Manager
	dns    *dnsStack
	apps   *appsStack
	blk    *blockedStack // nil if NFLOG is unavailable
	blkErr string
	srv    *api.Server // nil with --no-dbus
	snap   *vpnstate.Snapshot
	state  *vpnstate.State

	geo           *geoip.Store
	geoKick       chan struct{}
	geoForce      atomic.Bool
	geoNext       time.Time
	geoRefreshing bool
	geoMissing    []string // countries in rules without data
}

// New creates a daemon. stateDir holds caches (GeoIP); ev receives the log
// records (see events.Handler); useDBus=false skips the bus (development
// without the policy installed).
func New(cfgPath, stateDir string, log *slog.Logger, ev *events.Log, useDBus bool) *Daemon {
	return &Daemon{cfgPath: cfgPath, stateDir: stateDir, log: log, ev: ev, useDBus: useDBus,
		now: time.Now, geoKick: make(chan struct{}, 1)}
}

func routingOptions(c *config.Config) routing.Options {
	return routing.Options{
		Mark: c.Routing.FwMark, Table: c.Routing.Table, Priority: c.Routing.RulePriority,
		IPv6: c.Routing.IPv6, RPFilter: c.Routing.SetRPFilter,
	}
}

// Run applies the configuration and keeps it applied until ctx is done.
// Everything it installed is removed before it returns.
func (d *Daemon) Run(ctx context.Context) (err error) {
	d.started = time.Now()
	cfg, err := config.Load(d.cfgPath)
	if err != nil {
		return err
	}

	// Claim the bus name first: it is the single-instance guard (a second
	// daemon would replace the first one's firewall table).
	var conn *dbus.Conn
	if d.useDBus {
		if conn, err = dbus.ConnectSystemBus(); err != nil {
			return fmt.Errorf("connecting to the system D-Bus: %w", err)
		}
		defer conn.Close() // releases the name; runs last
		if err := api.Claim(conn); err != nil {
			return err
		}
	}

	geo := d.newGeoStore(cfg)
	fw, err := firewall.New()
	if err != nil {
		return err
	}
	d.cfg, d.fw, d.geo = cfg, fw, geo
	d.rt = routing.New(nil, nil, routingOptions(cfg), d.log)

	defer func() {
		d.mu.Lock()
		defer d.mu.Unlock()
		cerr := errors.Join(d.fw.Close(), d.rt.Close())
		if cerr != nil {
			d.log.Error("cleanup incomplete", "err", cerr)
		} else {
			d.log.Info("removed firewall table, routing rules and routes")
		}
		err = errors.Join(err, cerr)
	}()

	if err := d.applyFirewall(); err != nil {
		return err
	}
	d.log.Info("firewall ruleset applied", "mode", cfg.Mode, "enabled", cfg.Enabled, "rules", len(cfg.Rules))
	if len(d.geoMissing) > 0 {
		d.log.Warn("country rules without GeoIP data are inactive for now", "countries", d.geoMissing)
	}

	nm := netwatch.NewNMClient(d.log)
	defer nm.Close()

	dns, err := startDNS(ctx, cfg, fw, nm, d.log)
	if err != nil {
		return err
	}
	d.dns = dns
	defer func() { // runs before the firewall/routing cleanup above
		d.mu.Lock()
		defer d.mu.Unlock()
		d.log.Info("DNS statistics", "summary", d.dns.summary())
		if derr := d.dns.stop(); derr != nil {
			d.log.Error("DNS cleanup incomplete", "err", derr)
			err = errors.Join(err, derr)
		}
	}()

	d.mu.Lock()
	d.apps = startApps(ctx, cfg, fw, d.log)
	d.mu.Unlock()
	defer func() { // runs before the DNS cleanup above
		if aerr := d.apps.stop(); aerr != nil {
			d.log.Error("app rule cleanup incomplete", "err", aerr)
			err = errors.Join(err, aerr)
		} else {
			d.log.Info("moved app processes back to their own cgroups")
		}
	}()

	if blk, berr := d.startBlocked(ctx); berr != nil {
		d.log.Error("kill-switch block reports unavailable", "err", berr)
		d.mu.Lock()
		d.blkErr = berr.Error()
		d.mu.Unlock()
	} else {
		d.mu.Lock()
		d.blk = blk
		d.mu.Unlock()
		defer func() {
			if berr := blk.stop(); berr != nil {
				d.log.Warn("stopping block reports", "err", berr)
			}
		}()
	}

	if conn != nil {
		srv, err := api.Export(conn, d, d.log, nil)
		if err != nil {
			return err
		}
		d.mu.Lock()
		d.srv = srv
		d.mu.Unlock()
		d.ev.Subscribe(srv.EmitEvent)
		defer d.ev.Subscribe(nil)
		d.log.Info("D-Bus API ready", "name", api.BusName)
	}

	go d.geoLoop(ctx)

	hup := make(chan os.Signal, 1)
	signal.Notify(hup, syscall.SIGHUP)
	defer signal.Stop(hup)
	go func() {
		for {
			select {
			case <-ctx.Done():
				return
			case <-hup:
				if err := d.Reload(); err != nil {
					d.log.Error("reload failed; keeping previous configuration", "err", err)
				}
			}
		}
	}()

	w := &netwatch.Watcher{Log: d.log, Collector: &netwatch.Collector{NM: nm}}
	w.Run(ctx, d.onSnapshot)
	return nil
}

// Reload re-reads the config file and applies it (SIGHUP).
func (d *Daemon) Reload() error {
	cfg, err := config.Load(d.cfgPath)
	if err != nil {
		return err
	}
	d.mu.Lock()
	if err := d.applyConfigLocked(cfg); err != nil {
		d.mu.Unlock()
		return err
	}
	d.log.Info("configuration reloaded", "mode", cfg.Mode, "enabled", cfg.Enabled, "rules", len(cfg.Rules))
	d.notifyConfigLocked()
	d.mu.Unlock()
	return nil
}

// applyConfigLocked makes cfg the active configuration. On error the
// previous configuration stays active.
func (d *Daemon) applyConfigLocked(cfg *config.Config) error {
	old, oldGeo := d.cfg, d.geo
	d.cfg = cfg
	if !slices.Equal(old.GeoIP.Sources, cfg.GeoIP.Sources) {
		d.geo = d.newGeoStore(cfg)
	}
	if err := d.applyFirewall(); err != nil {
		d.cfg, d.geo = old, oldGeo
		return err
	}
	d.kickGeo(false) // country rules or refresh interval may have changed
	if err := d.dns.reconfigure(cfg); err != nil {
		d.log.Error("DNS reconfiguration failed", "err", err)
	}
	if d.apps != nil {
		d.apps.reconfigure(cfg)
	}
	if routingOptions(old) != routingOptions(cfg) {
		if err := d.rt.Close(); err != nil {
			d.log.Warn("removing old routing setup", "err", err)
		}
		d.rt = routing.New(nil, nil, routingOptions(cfg), d.log)
	}
	// Interface patterns may have changed: re-analyze the last snapshot.
	if d.snap != nil {
		d.onSnapshotLocked(*d.snap)
	}
	return nil
}

func (d *Daemon) notifyConfigLocked() {
	if d.srv != nil {
		d.srv.EmitConfigChanged()
		d.srv.EmitStatus(d.statusLocked())
	}
}

// Update implements api.Backend: validate, apply, persist. If the file
// cannot be written the change is reverted, so the running state never
// differs from what a restart would load.
func (d *Daemon) Update(who, what string, fn func(*config.Config) error) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	nc := d.cfg.Clone()
	if err := fn(nc); err != nil {
		return err
	}
	if err := nc.Normalize(); err != nil {
		return fmt.Errorf("%w: %v", api.ErrInvalid, err)
	}
	if reflect.DeepEqual(nc, d.cfg) {
		return nil
	}
	old := d.cfg
	if err := d.applyConfigLocked(nc); err != nil {
		return fmt.Errorf("applying the change: %w", err)
	}
	if err := nc.Save(d.cfgPath); err != nil {
		if rerr := d.applyConfigLocked(old); rerr != nil {
			d.log.Error("reverting configuration failed", "err", rerr)
		}
		return fmt.Errorf("saving %s: %w (change reverted)", d.cfgPath, err)
	}
	d.log.Info("configuration changed", "by", who, "change", what)
	d.notifyConfigLocked()
	return nil
}

// Config implements api.Backend.
func (d *Daemon) Config() *config.Config {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.cfg.Clone()
}

// Processes implements api.Backend.
func (d *Daemon) Processes() ([]appwatch.ProcInfo, error) {
	d.mu.Lock()
	a := d.apps
	d.mu.Unlock()
	if a == nil {
		return nil, errors.New("app watcher not started yet")
	}
	return a.w.Processes()
}

// Events implements api.Backend.
func (d *Daemon) Events(since uint64) []events.Event { return d.ev.Since(since) }

// Status implements api.Backend.
func (d *Daemon) Status() api.Status {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.statusLocked()
}

func (d *Daemon) statusLocked() api.Status {
	st := api.Status{
		Version: buildinfo.String(), Started: d.started,
		Enabled: d.cfg.Enabled, Mode: string(d.cfg.Mode), Rules: len(d.cfg.Rules),
		Network: d.state, DNS: d.dns.status(d.cfg), GeoIP: d.geoStatusLocked(), Problems: []string{},
	}
	st.Problems = append(st.Problems, d.geoProblemsLocked(st.GeoIP)...)
	if d.apps != nil {
		st.Apps = d.apps.status()
		if st.Apps.Rules > 0 && !st.Apps.Watching {
			st.Problems = append(st.Problems, "process starts are not followed: app rules apply up to 30s late")
		}
		if st.Apps.LastError != "" {
			st.Problems = append(st.Problems, "app rules: "+st.Apps.LastError)
		}
	}
	if d.blkErr != "" {
		st.Problems = append(st.Problems, "kill-switch block reports unavailable: "+d.blkErr)
	}
	if !st.DNS.Resolved {
		st.Problems = append(st.Problems, "systemd-resolved does not use the DNS proxy: domain rules are inactive")
	}
	if d.state != nil && d.state.Uplink4 == nil && d.state.Uplink6 == nil {
		st.Problems = append(st.Problems, "no physical uplink: direct traffic cannot be routed")
	}
	if d.state != nil && !d.state.VPNActive && d.cfg.Enabled {
		st.Problems = append(st.Problems, "VPN is not connected: traffic with VPN rules is blocked")
	}
	return st
}

func (d *Daemon) applyFirewall() error {
	rs := rules.Compile(d.cfg)
	spec := firewall.SpecFrom(d.cfg, rs)
	d.geoMissing = spec.AddCountries(rs, d.geo.Lookup)
	return d.fw.Apply(spec)
}

func (d *Daemon) applyRouting(st vpnstate.State) error {
	up6 := st.Uplink6
	if !d.cfg.Routing.IPv6 {
		up6 = nil
	}
	return d.rt.Apply(st.Uplink4, up6)
}

func (d *Daemon) onSnapshot(s vpnstate.Snapshot) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.onSnapshotLocked(s) && d.srv != nil {
		d.srv.EmitStatus(d.statusLocked())
	}
}

// onSnapshotLocked analyzes s, re-applies routing and the DNS guard, and
// reports whether the network state changed.
func (d *Daemon) onSnapshotLocked(s vpnstate.Snapshot) bool {
	d.snap = &s
	st := vpnstate.Analyze(s, vpnstate.ParamsFrom(d.cfg))
	// Re-apply even if unchanged: cheap, and repairs rules/routes someone
	// else removed (the 30 s resync also triggers this).
	if err := d.applyRouting(st); err != nil {
		d.log.Error("routing update failed", "err", err)
	}
	d.dns.onState(context.Background(), d.cfg, s, st)
	if d.state != nil && reflect.DeepEqual(*d.state, st) {
		return false
	}
	d.logChanges(d.state, st)
	d.state = &st
	return true
}

func (d *Daemon) logChanges(old *vpnstate.State, st vpnstate.State) {
	if old == nil || old.VPNActive != st.VPNActive {
		var names []string
		for _, v := range st.VPNs {
			if v.Active {
				names = append(names, v.Name)
			}
		}
		if st.VPNActive {
			d.log.Info("VPN connected", "interfaces", names)
		} else {
			d.log.Info("VPN disconnected")
		}
	}
	up := func(u *vpnstate.Uplink) string {
		if u == nil {
			return "none"
		}
		return fmt.Sprintf("%s via %s", u.Name, u.Gateway)
	}
	if old == nil || up(old.Uplink4) != up(st.Uplink4) || up(old.Uplink6) != up(st.Uplink6) {
		d.log.Info("physical uplink", "ipv4", up(st.Uplink4), "ipv6", up(st.Uplink6))
	}
	if old == nil || !reflect.DeepEqual(old.Warnings, st.Warnings) {
		for _, w := range st.Warnings {
			d.log.Warn(w)
		}
	}
}

// ErrNoPrivileges is returned when the daemon lacks CAP_NET_ADMIN.
var ErrNoPrivileges = errors.New("vpn-protectord needs root or CAP_NET_ADMIN; use --dry-run to inspect without privileges")

// CheckPrivileges fails early with a clear message instead of a netlink
// EPERM halfway through setup. It only reads /proc/self/status.
func CheckPrivileges() error {
	b, err := os.ReadFile("/proc/self/status")
	if err != nil {
		return err
	}
	for _, line := range strings.Split(string(b), "\n") {
		hex, ok := strings.CutPrefix(line, "CapEff:")
		if !ok {
			continue
		}
		caps, err := strconv.ParseUint(strings.TrimSpace(hex), 16, 64)
		if err != nil {
			return err
		}
		if caps&(1<<unix.CAP_NET_ADMIN) == 0 {
			return ErrNoPrivileges
		}
		return nil
	}
	return ErrNoPrivileges
}
