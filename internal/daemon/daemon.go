// Package daemon wires the components together: it applies the firewall
// ruleset, keeps policy routing in sync with the network state and cleans up
// on exit.
package daemon

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"os/signal"
	"reflect"
	"strconv"
	"strings"
	"sync"
	"syscall"

	"golang.org/x/sys/unix"

	"vpn-protector/internal/config"
	"vpn-protector/internal/firewall"
	"vpn-protector/internal/netwatch"
	"vpn-protector/internal/routing"
	"vpn-protector/internal/rules"
	"vpn-protector/internal/vpnstate"
)

type Daemon struct {
	log     *slog.Logger
	cfgPath string

	mu    sync.Mutex
	cfg   *config.Config
	fw    *firewall.Firewall
	rt    *routing.Manager
	dns   *dnsStack
	state *vpnstate.State
}

func New(cfgPath string, log *slog.Logger) *Daemon {
	return &Daemon{cfgPath: cfgPath, log: log}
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
	cfg, err := config.Load(d.cfgPath)
	if err != nil {
		return err
	}
	fw, err := firewall.New()
	if err != nil {
		return err
	}
	d.cfg, d.fw = cfg, fw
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

	dns, err := startDNS(ctx, cfg, fw, d.log)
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

	nm := netwatch.NewNMClient(d.log)
	defer nm.Close()
	w := &netwatch.Watcher{Log: d.log, Collector: &netwatch.Collector{NM: nm}}
	w.Run(ctx, d.onSnapshot)
	return nil
}

// Reload re-reads the config file and re-applies firewall and routing.
func (d *Daemon) Reload() error {
	cfg, err := config.Load(d.cfgPath)
	if err != nil {
		return err
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	old := d.cfg
	d.cfg = cfg
	if err := d.applyFirewall(); err != nil {
		d.cfg = old
		return err
	}
	if err := d.dns.reconfigure(cfg); err != nil {
		d.log.Error("DNS reconfiguration failed", "err", err)
	}
	if routingOptions(old) != routingOptions(cfg) {
		if err := d.rt.Close(); err != nil {
			d.log.Warn("removing old routing setup", "err", err)
		}
		d.rt = routing.New(nil, nil, routingOptions(cfg), d.log)
	}
	if d.state != nil {
		if err := d.applyRouting(*d.state); err != nil {
			d.log.Error("routing update failed", "err", err)
		}
	}
	d.log.Info("configuration reloaded", "mode", cfg.Mode, "enabled", cfg.Enabled, "rules", len(cfg.Rules))
	return nil
}

func (d *Daemon) applyFirewall() error {
	return d.fw.Apply(firewall.SpecFrom(d.cfg, rules.Compile(d.cfg)))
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
	st := vpnstate.Analyze(s, vpnstate.ParamsFrom(d.cfg))
	// Re-apply even if unchanged: cheap, and repairs rules/routes someone
	// else removed (the 30 s resync also triggers this).
	if err := d.applyRouting(st); err != nil {
		d.log.Error("routing update failed", "err", err)
	}
	d.dns.onState(context.Background(), d.cfg, s, st)
	if d.state == nil || !reflect.DeepEqual(*d.state, st) {
		d.logChanges(d.state, st)
		d.state = &st
	}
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

// State returns the last observed network state (nil before the first one).
func (d *Daemon) State() *vpnstate.State {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.state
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
