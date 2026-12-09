// Package resolved points systemd-resolved at the DNS proxy and keeps it
// there (docs/PLAN.md §6), using only rtnetlink and resolved's D-Bus API:
//
//   - a dummy link (vpnprot0) carries the address 192.0.0.8/32 (RFC 7600
//     "IPv4 dummy address", site scope: never chosen as a source address
//     for Internet traffic). The proxy listens there too, and resolved is
//     told over D-Bus that the link's DNS server is 192.0.0.8:<port> with
//     the routing domain "~." — the way VPN clients configure DNS.
//   - the guard: other links (VPN clients, NetworkManager) often carry "~."
//     as well, which makes resolved query their servers in parallel,
//     bypassing the proxy. The guard removes "~." from those links and
//     restores it on shutdown.
//
// Deleting the link makes resolved forget its settings: nothing is left
// behind. (An earlier design used a resolved.conf drop-in, but resolved
// keeps global domains across reloads, so it could not be undone cleanly.)
// After a crash the link stays with nothing listening: DNS fails closed
// until the daemon restarts and recreates it.
package resolved

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"sync"
	"time"

	"github.com/godbus/dbus/v5"
	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"

	"vpn-protector/internal/config"
)

const (
	resolveBus     = "org.freedesktop.resolve1"
	resolvePath    = dbus.ObjectPath("/org/freedesktop/resolve1")
	resolveManager = "org.freedesktop.resolve1.Manager"
	resolveLink    = "org.freedesktop.resolve1.Link"
	systemdBus     = "org.freedesktop.systemd1"
	systemdPath    = dbus.ObjectPath("/org/freedesktop/systemd1")
	resolvedUnit   = "systemd-resolved.service"

	// legacyDropIn was written by versions before the dummy link.
	legacyDropIn = "/run/systemd/resolved.conf.d/50-vpn-protector.conf"

	scopeDNS = 1 // ScopesMask bit
)

// LinkAddr is the proxy's address on the dummy link.
var LinkAddr = netip.MustParseAddr("192.0.0.8")

// Domain is a resolved link domain; RouteOnly marks "~domain" entries.
type Domain struct {
	Name      string
	RouteOnly bool
}

// Server is one DNSEx entry of the Manager: a(iiayqs).
type Server struct {
	Ifindex int32
	Family  int32
	Addr    []byte
	Port    uint16
	Name    string
}

// linkServer is one SetLinkDNSEx entry: a(iayqs).
type linkServer struct {
	Family int32
	Addr   []byte
	Port   uint16
	Name   string
}

var catchAll = []Domain{{".", true}}

// StripCatchAll removes the route-only root domain ("~.").
func StripCatchAll(ds []Domain) ([]Domain, bool) {
	out := slices.DeleteFunc(slices.Clone(ds), func(d Domain) bool { return d.RouteOnly && (d.Name == "." || d.Name == "") })
	return out, len(out) != len(ds)
}

// HasServer reports whether addr is among the servers of link ifindex.
func HasServer(servers []Server, ifindex int32, addr netip.AddrPort) bool {
	for _, s := range servers {
		a, ok := netip.AddrFromSlice(s.Addr)
		if ok && s.Ifindex == ifindex && a.Unmap() == addr.Addr() && s.Port == addr.Port() {
			return true
		}
	}
	return false
}

type Manager struct {
	log    *slog.Logger
	server netip.AddrPort // LinkAddr:port

	mu      sync.Mutex
	conn    *dbus.Conn
	ifindex int
	saved   map[int32][]Domain // ifindex -> original domains we replaced
	set     map[int32][]Domain // ifindex -> domains we set (to detect foreign changes)
}

// New creates a manager for a proxy listening on port.
func New(port uint16, log *slog.Logger) *Manager {
	return &Manager{
		log: log, server: netip.AddrPortFrom(LinkAddr, port),
		saved: map[int32][]Domain{}, set: map[int32][]Domain{},
	}
}

// Server is the address the proxy must also listen on.
func (m *Manager) Server() netip.AddrPort { return m.server }

// Ifindex of the dummy link (0 before CreateLink).
func (m *Manager) Ifindex() int {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.ifindex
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

// CreateLink (re)creates the dummy link with the proxy address. Call it
// before the proxy binds to Server().
func (m *Manager) CreateLink() error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if old, err := netlink.LinkByName(config.DNSLinkName); err == nil {
		// Left by a crashed daemon: start from a clean link.
		if err := netlink.LinkDel(old); err != nil {
			return fmt.Errorf("removing stale %s: %w", config.DNSLinkName, err)
		}
	}
	la := netlink.NewLinkAttrs()
	la.Name = config.DNSLinkName
	if err := netlink.LinkAdd(&netlink.Dummy{LinkAttrs: la}); err != nil {
		return fmt.Errorf("creating %s: %w", config.DNSLinkName, err)
	}
	l, err := netlink.LinkByName(config.DNSLinkName)
	if err != nil {
		return err
	}
	m.ifindex = l.Attrs().Index
	addr := &netlink.Addr{
		IPNet: &net.IPNet{IP: LinkAddr.AsSlice(), Mask: net.CIDRMask(32, 32)},
		Scope: unix.RT_SCOPE_SITE,
		Flags: unix.IFA_F_NOPREFIXROUTE,
	}
	if err := netlink.AddrAdd(l, addr); err != nil {
		return fmt.Errorf("address on %s: %w", config.DNSLinkName, err)
	}
	if err := netlink.LinkSetUp(l); err != nil {
		return fmt.Errorf("%s up: %w", config.DNSLinkName, err)
	}
	return nil
}

// Configure gives the link its DNS settings and waits until resolved has a
// DNS scope on it.
func (m *Manager) Configure(ctx context.Context) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	c, err := m.bus()
	if err != nil {
		return err
	}
	idx := int32(m.ifindex)
	deadline := time.Now().Add(5 * time.Second)
	// resolved learns about the new link from rtnetlink asynchronously.
	for {
		if _, err = m.linkPath(ctx, c, idx); err == nil {
			break
		}
		if time.Now().After(deadline) {
			return fmt.Errorf("systemd-resolved does not know %s: %w", config.DNSLinkName, err)
		}
		time.Sleep(50 * time.Millisecond)
	}
	if err := m.applyLinkLocked(ctx, c); err != nil {
		return err
	}
	for {
		mask, err := m.scopes(ctx, c, idx)
		if err == nil && mask&scopeDNS != 0 {
			m.log.Info("systemd-resolved forwards to the DNS proxy", "link", config.DNSLinkName, "dns", m.server)
			return nil
		}
		if time.Now().After(deadline) {
			if err != nil {
				return err
			}
			return fmt.Errorf("systemd-resolved has no DNS scope on %s (ScopesMask=%#x)", config.DNSLinkName, mask)
		}
		time.Sleep(50 * time.Millisecond)
	}
}

func (m *Manager) applyLinkLocked(ctx context.Context, c *dbus.Conn) error {
	idx := int32(m.ifindex)
	o := c.Object(resolveBus, resolvePath)
	srv := []linkServer{{Family: unix.AF_INET, Addr: m.server.Addr().AsSlice(), Port: m.server.Port()}}
	for _, call := range []struct {
		method string
		arg    any
	}{
		{"SetLinkDNSEx", srv},
		{"SetLinkDomains", catchAll},
		{"SetLinkDefaultRoute", true},
		{"SetLinkLLMNR", "no"},
		{"SetLinkMulticastDNS", "no"},
		{"SetLinkDNSOverTLS", "no"},
	} {
		if err := o.CallWithContext(ctx, resolveManager+"."+call.method, 0, idx, call.arg).Err; err != nil {
			return fmt.Errorf("%s on %s: %w", call.method, config.DNSLinkName, err)
		}
	}
	return nil
}

// Reassert re-applies the link settings if someone (NetworkManager, an
// admin) changed them. Settings are only written when they differ, since
// writing flushes resolved's cache.
func (m *Manager) Reassert(ctx context.Context) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.ifindex == 0 {
		return nil
	}
	c, err := m.bus()
	if err != nil {
		return err
	}
	idx := int32(m.ifindex)
	ds, err := m.linkDomains(ctx, c, idx)
	if err != nil {
		return err
	}
	v, err := c.Object(resolveBus, resolvePath).GetProperty(resolveManager + ".DNSEx")
	if err != nil {
		return err
	}
	var servers []Server
	if err := dbus.Store([]any{v.Value()}, &servers); err != nil {
		return err
	}
	if slices.Equal(ds, catchAll) && HasServer(servers, idx, m.server) {
		return nil
	}
	m.log.Warn("DNS settings of the proxy link were changed by someone else; re-applying", "link", config.DNSLinkName)
	return m.applyLinkLocked(ctx, c)
}

// Active reports whether resolved currently has a DNS scope on the link.
func (m *Manager) Active(ctx context.Context) bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.ifindex == 0 {
		return false
	}
	c, err := m.bus()
	if err != nil {
		return false
	}
	mask, err := m.scopes(ctx, c, int32(m.ifindex))
	return err == nil && mask&scopeDNS != 0
}

// RemoveLink deletes the dummy link; resolved drops its settings with it.
func (m *Manager) RemoveLink() error {
	m.mu.Lock()
	defer m.mu.Unlock()
	l, err := netlink.LinkByName(config.DNSLinkName)
	if err != nil {
		var nf netlink.LinkNotFoundError
		if errors.As(err, &nf) {
			m.ifindex = 0
			return nil
		}
		return err
	}
	if err := netlink.LinkDel(l); err != nil {
		return fmt.Errorf("deleting %s: %w", config.DNSLinkName, err)
	}
	m.ifindex = 0
	return nil
}

// RemoveLegacyDropIn deletes the drop-in of earlier versions, if present.
func (m *Manager) RemoveLegacyDropIn(ctx context.Context) error {
	if err := os.Remove(legacyDropIn); err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		return err
	}
	m.log.Warn("removed resolved drop-in of an older version; its global '~.' domain stays until systemd-resolved restarts", "file", filepath.Base(legacyDropIn))
	m.mu.Lock()
	defer m.mu.Unlock()
	c, err := m.bus()
	if err != nil {
		return err
	}
	var job dbus.ObjectPath
	return c.Object(systemdBus, systemdPath).CallWithContext(ctx, "org.freedesktop.systemd1.Manager.ReloadUnit", 0, resolvedUnit, "replace").Store(&job)
}

// Guard removes "~." from the given links, except our own. Safe to call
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
		if idx == m.ifindex {
			continue
		}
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
	if len(m.saved) == 0 {
		return nil
	}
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

func (m *Manager) linkPath(ctx context.Context, c *dbus.Conn, idx int32) (dbus.ObjectPath, error) {
	var path dbus.ObjectPath
	err := c.Object(resolveBus, resolvePath).CallWithContext(ctx, resolveManager+".GetLink", 0, idx).Store(&path)
	return path, err
}

func (m *Manager) scopes(ctx context.Context, c *dbus.Conn, idx int32) (uint64, error) {
	path, err := m.linkPath(ctx, c, idx)
	if err != nil {
		return 0, err
	}
	v, err := c.Object(resolveBus, path).GetProperty(resolveLink + ".ScopesMask")
	if err != nil {
		return 0, err
	}
	mask, _ := v.Value().(uint64)
	return mask, nil
}

func (m *Manager) linkDomains(ctx context.Context, c *dbus.Conn, idx int32) ([]Domain, error) {
	path, err := m.linkPath(ctx, c, idx)
	if err != nil {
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
