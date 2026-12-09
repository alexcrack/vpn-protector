// Package resolved points systemd-resolved at the DNS proxy and keeps it
// there (docs/PLAN.md §6):
//
//   - a runtime drop-in /run/systemd/resolved.conf.d/50-vpn-protector.conf
//     (DNS=<proxy>, Domains=~.), applied with a reload of the service;
//   - the guard: other links (VPN clients, NetworkManager) often carry the
//     catch-all routing domain "~." too, which makes resolved send queries
//     to their servers in parallel, bypassing the proxy. The guard removes
//     "~." from those links and restores it on shutdown.
//
// A clean Uninstall removes the drop-in. After a crash it stays (DNS fails
// closed until the daemon restarts); /run is cleared on reboot.
package resolved

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"sync"
	"time"

	"github.com/godbus/dbus/v5"
)

const (
	DefaultDropInDir = "/run/systemd/resolved.conf.d"
	DropInName       = "50-vpn-protector.conf"

	resolveBus     = "org.freedesktop.resolve1"
	resolvePath    = dbus.ObjectPath("/org/freedesktop/resolve1")
	resolveManager = "org.freedesktop.resolve1.Manager"
	resolveLink    = "org.freedesktop.resolve1.Link"
	systemdBus     = "org.freedesktop.systemd1"
	systemdPath    = dbus.ObjectPath("/org/freedesktop/systemd1")
	resolvedUnit   = "systemd-resolved.service"
)

// Domain is a resolved link domain; RouteOnly marks "~domain" entries.
type Domain struct {
	Name      string
	RouteOnly bool
}

// DropIn returns the drop-in content for the proxy address.
func DropIn(listen netip.AddrPort) string {
	return fmt.Sprintf("# Managed by vpn-protectord; removed when it stops.\n[Resolve]\nDNS=%s\nDomains=~.\n", listen)
}

// StripCatchAll removes the route-only root domain ("~.").
func StripCatchAll(ds []Domain) ([]Domain, bool) {
	out := slices.DeleteFunc(slices.Clone(ds), func(d Domain) bool { return d.RouteOnly && (d.Name == "." || d.Name == "") })
	return out, len(out) != len(ds)
}

type Manager struct {
	log    *slog.Logger
	dir    string
	listen netip.AddrPort

	mu    sync.Mutex
	conn  *dbus.Conn
	saved map[int32][]Domain // ifindex -> original domains we replaced
	set   map[int32][]Domain // ifindex -> domains we set (to detect foreign changes)
}

func New(listen netip.AddrPort, log *slog.Logger) *Manager {
	return &Manager{log: log, dir: DefaultDropInDir, listen: listen, saved: map[int32][]Domain{}, set: map[int32][]Domain{}}
}

func (m *Manager) bus() (*dbus.Conn, error) {
	if m.conn != nil && m.conn.Connected() {
		return m.conn, nil
	}
	c, err := dbus.ConnectSystemBus()
	if err != nil {
		return nil, err
	}
	m.conn = c
	return c, nil
}

// Install writes the drop-in, reloads resolved and waits until it uses the
// proxy.
func (m *Manager) Install(ctx context.Context) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if err := writeAtomic(filepath.Join(m.dir, DropInName), []byte(DropIn(m.listen))); err != nil {
		return fmt.Errorf("resolved drop-in: %w", err)
	}
	if err := m.reload(ctx); err != nil {
		return err
	}
	deadline := time.Now().Add(5 * time.Second)
	for {
		ok, err := m.usesProxyLocked(ctx)
		if ok {
			m.log.Info("systemd-resolved forwards to the DNS proxy", "dns", m.listen)
			return nil
		}
		if time.Now().After(deadline) {
			if err != nil {
				return fmt.Errorf("checking whether systemd-resolved picked up %s: %w", DropInName, err)
			}
			return fmt.Errorf("systemd-resolved does not list %s as a DNS server after reloading with %s", m.listen, DropInName)
		}
		time.Sleep(100 * time.Millisecond)
	}
}

// Uninstall removes the drop-in and reloads resolved.
func (m *Manager) Uninstall(ctx context.Context) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	err := os.Remove(filepath.Join(m.dir, DropInName))
	if errors.Is(err, os.ErrNotExist) {
		err = nil
	}
	return errors.Join(err, m.reload(ctx))
}

func (m *Manager) reload(ctx context.Context) error {
	c, err := m.bus()
	if err != nil {
		return err
	}
	var job dbus.ObjectPath
	if err := c.Object(systemdBus, systemdPath).CallWithContext(ctx, "org.freedesktop.systemd1.Manager.ReloadUnit", 0, resolvedUnit, "replace").Store(&job); err != nil {
		return fmt.Errorf("reload %s: %w", resolvedUnit, err)
	}
	return nil
}

// UsesProxy reports whether resolved's global DNS servers include the proxy.
func (m *Manager) UsesProxy(ctx context.Context) (bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.usesProxyLocked(ctx)
}

func (m *Manager) usesProxyLocked(ctx context.Context) (bool, error) {
	c, err := m.bus()
	if err != nil {
		return false, err
	}
	v, err := c.Object(resolveBus, resolvePath).GetProperty(resolveManager + ".DNSEx")
	if err != nil {
		return false, err
	}
	var servers []Server
	if err := dbus.Store([]any{v.Value()}, &servers); err != nil {
		return false, err
	}
	return HasServer(servers, m.listen), nil
}

// Server is one DNSEx entry: a(iiayqs).
type Server struct {
	Ifindex int32
	Family  int32
	Addr    []byte
	Port    uint16
	Name    string
}

// HasServer reports whether the proxy address is among the servers.
// The ifindex is ignored: resolved reports global loopback servers with
// ifindex 1 (lo), not 0, and no link carries the proxy's address anyway.
func HasServer(servers []Server, listen netip.AddrPort) bool {
	for _, s := range servers {
		a, ok := netip.AddrFromSlice(s.Addr)
		if ok && a.Unmap() == listen.Addr() && s.Port == listen.Port() {
			return true
		}
	}
	return false
}

// Guard removes "~." from the given links (all but loopback). Safe to call
// repeatedly; NetworkManager re-adding the domain is undone on the next call.
func (m *Manager) Guard(ctx context.Context, ifindexes []int) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	c, err := m.bus()
	if err != nil {
		return err
	}
	var errs []error
	for _, idx := range ifindexes {
		i := int32(idx)
		cur, err := m.linkDomains(ctx, c, i)
		if err != nil {
			continue // link unknown to resolved (lo, just removed)
		}
		stripped, changed := StripCatchAll(cur)
		if !changed {
			continue
		}
		if prev, ok := m.set[i]; !ok || !slices.Equal(prev, cur) {
			m.saved[i] = cur // first change, or someone re-pushed new values
		}
		if err := m.setLinkDomains(ctx, c, i, stripped); err != nil {
			errs = append(errs, fmt.Errorf("link %d: %w", i, err))
			continue
		}
		m.set[i] = stripped
		m.log.Info("removed catch-all DNS route from link", "ifindex", i, "domains_now", fmtDomains(stripped))
	}
	return errors.Join(errs...)
}

// RestoreGuard puts back the domains Guard replaced, unless someone changed
// them meanwhile (then the newer values are kept).
func (m *Manager) RestoreGuard(ctx context.Context) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	c, err := m.bus()
	if err != nil {
		return err
	}
	var errs []error
	for i, orig := range m.saved {
		cur, err := m.linkDomains(ctx, c, i)
		if err == nil && slices.Equal(cur, m.set[i]) {
			if err := m.setLinkDomains(ctx, c, i, orig); err != nil {
				errs = append(errs, fmt.Errorf("restore link %d: %w", i, err))
			} else {
				m.log.Info("restored link DNS domains", "ifindex", i, "domains", fmtDomains(orig))
			}
		}
		delete(m.saved, i)
		delete(m.set, i)
	}
	return errors.Join(errs...)
}

func (m *Manager) linkDomains(ctx context.Context, c *dbus.Conn, idx int32) ([]Domain, error) {
	var path dbus.ObjectPath
	if err := c.Object(resolveBus, resolvePath).CallWithContext(ctx, resolveManager+".GetLink", 0, idx).Store(&path); err != nil {
		return nil, err
	}
	v, err := c.Object(resolveBus, path).GetProperty(resolveLink + ".Domains")
	if err != nil {
		return nil, err
	}
	var ds []Domain
	if err := dbus.Store([]any{v.Value()}, &ds); err != nil {
		return nil, err
	}
	return ds, nil
}

func (m *Manager) setLinkDomains(ctx context.Context, c *dbus.Conn, idx int32, ds []Domain) error {
	if ds == nil {
		ds = []Domain{}
	}
	return c.Object(resolveBus, resolvePath).CallWithContext(ctx, resolveManager+".SetLinkDomains", 0, idx, ds).Err
}

func (m *Manager) Close() {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.conn != nil {
		m.conn.Close()
		m.conn = nil
	}
}

func fmtDomains(ds []Domain) []string {
	out := []string{}
	for _, d := range ds {
		if d.RouteOnly {
			out = append(out, "~"+d.Name)
		} else {
			out = append(out, d.Name)
		}
	}
	return out
}

func writeAtomic(path string, data []byte) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return err
	}
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, data, 0o644); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}
