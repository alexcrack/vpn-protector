// Package routing maintains the policy routing for direct traffic
// (docs/PLAN.md §5.2):
//
//	ip rule  fwmark M lookup main suppress_prefixlength 1   priority P-1
//	ip rule  fwmark M lookup T                              priority P
//	ip route default via <uplink gw> dev <uplink> onlink    table T
//	rp_filter=2 (loose) on the uplink
//
// The first rule keeps specific routes of the main table (LAN, VPN-pushed
// subnets, the VPN server's host route) authoritative for marked packets,
// while their default (/0, /1) routes are skipped.
package routing

import (
	"errors"
	"fmt"
	"log/slog"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"

	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"

	"vpn-protector/internal/vpnstate"
)

// Proto tags our rules and routes (rtnetlink protocol id), so they can be
// found and removed after a crash: `ip rule show proto 186`.
const Proto = 186

type Options struct {
	Mark     uint32
	Table    int
	Priority int
	IPv6     bool
	RPFilter bool
}

// Sysctl reads and writes kernel parameters ("net/ipv4/conf/all/rp_filter").
type Sysctl interface {
	Get(key string) (string, error)
	Set(key, value string) error
}

// ProcSysctl accesses /proc/sys. The network sysctls of the calling
// thread's network namespace are used.
type ProcSysctl struct{ Root string }

func (p ProcSysctl) path(key string) string {
	root := p.Root
	if root == "" {
		root = "/proc/sys"
	}
	return filepath.Join(root, key)
}

func (p ProcSysctl) Get(key string) (string, error) {
	b, err := os.ReadFile(p.path(key))
	return strings.TrimSpace(string(b)), err
}

func (p ProcSysctl) Set(key, value string) error {
	return os.WriteFile(p.path(key), []byte(value), 0o644)
}

type Manager struct {
	h   *netlink.Handle
	sys Sysctl
	o   Options
	log *slog.Logger

	mu sync.Mutex
	rp map[string]string // device -> original rp_filter value we overwrote
}

// New creates a manager. h may be nil (current network namespace).
func New(h *netlink.Handle, sys Sysctl, o Options, log *slog.Logger) *Manager {
	if h == nil {
		h = &netlink.Handle{}
	}
	if sys == nil {
		sys = ProcSysctl{}
	}
	if log == nil {
		log = slog.Default()
	}
	return &Manager{h: h, sys: sys, o: o, log: log, rp: map[string]string{}}
}

func (m *Manager) families() []int {
	if m.o.IPv6 {
		return []int{netlink.FAMILY_V4, netlink.FAMILY_V6}
	}
	return []int{netlink.FAMILY_V4}
}

// Apply makes rules, table routes and rp_filter match the given uplinks
// (nil = none for that family). It is idempotent.
func (m *Manager) Apply(up4, up6 *vpnstate.Uplink) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	var errs []error
	for _, fam := range m.families() {
		errs = append(errs, m.syncRules(fam, desiredRules(m.o, fam)))
		up := up4
		if fam == netlink.FAMILY_V6 {
			up = up6
		}
		errs = append(errs, m.syncRoutes(fam, desiredRoutes(m.o, fam, up)))
	}
	if !m.o.IPv6 { // IPv6 was turned off: remove leftovers
		errs = append(errs, m.syncRules(netlink.FAMILY_V6, nil), m.syncRoutes(netlink.FAMILY_V6, nil))
	}
	dev := ""
	if up4 != nil && m.o.RPFilter {
		dev = up4.Name
	}
	errs = append(errs, m.syncRPFilter(dev))
	return errors.Join(errs...)
}

// Close removes everything Apply created and restores rp_filter.
func (m *Manager) Close() error {
	m.mu.Lock()
	defer m.mu.Unlock()
	var errs []error
	for _, fam := range []int{netlink.FAMILY_V4, netlink.FAMILY_V6} {
		errs = append(errs, m.syncRules(fam, nil), m.syncRoutes(fam, nil))
	}
	errs = append(errs, m.syncRPFilter(""))
	return errors.Join(errs...)
}

func desiredRules(o Options, fam int) []netlink.Rule {
	mask := uint32(0xffffffff)
	suppress := 1 // skips 0/0, 0/1, 128/1 of the main table
	if fam == netlink.FAMILY_V6 {
		suppress = 4 // also OpenVPN's 2000::/4 + 3000::/4
	}
	r1 := *netlink.NewRule()
	r1.Family, r1.Priority, r1.Table = fam, o.Priority-1, unix.RT_TABLE_MAIN
	r1.Mark, r1.Mask, r1.SuppressPrefixlen, r1.Protocol = o.Mark, &mask, suppress, Proto

	r2 := *netlink.NewRule()
	r2.Family, r2.Priority, r2.Table = fam, o.Priority, o.Table
	r2.Mark, r2.Mask, r2.Protocol = o.Mark, &mask, Proto
	return []netlink.Rule{r1, r2}
}

func sameRule(a, b netlink.Rule) bool {
	maskOf := func(r netlink.Rule) uint32 {
		if r.Mask == nil {
			return 0xffffffff
		}
		return *r.Mask
	}
	supp := func(r netlink.Rule) int {
		if r.SuppressPrefixlen < 0 {
			return -1
		}
		return r.SuppressPrefixlen
	}
	return a.Priority == b.Priority && a.Table == b.Table && a.Mark == b.Mark &&
		maskOf(a) == maskOf(b) && supp(a) == supp(b) && !a.Invert && !b.Invert
}

func (m *Manager) syncRules(fam int, want []netlink.Rule) error {
	have, err := m.h.RuleList(fam)
	if err != nil {
		return fmt.Errorf("list rules: %w", err)
	}
	var errs []error
	matched := make([]bool, len(want))
	for _, r := range have {
		if r.Protocol != Proto {
			continue
		}
		keep := false
		for i, w := range want {
			if !matched[i] && sameRule(r, w) {
				matched[i], keep = true, true
				break
			}
		}
		if !keep {
			r.Family = fam
			if err := m.h.RuleDel(&r); err != nil && !errors.Is(err, unix.ENOENT) {
				errs = append(errs, fmt.Errorf("delete rule %v: %w", r, err))
			} else {
				m.log.Debug("removed ip rule", "rule", r.String())
			}
		}
	}
	for i, w := range want {
		if matched[i] {
			continue
		}
		if err := m.h.RuleAdd(&w); err != nil && !errors.Is(err, unix.EEXIST) {
			errs = append(errs, fmt.Errorf("add rule %v: %w", w, err))
		} else {
			m.log.Info("added ip rule", "family", famName(fam), "priority", w.Priority, "table", w.Table, "fwmark", fmt.Sprintf("%#x", w.Mark))
		}
	}
	return errors.Join(errs...)
}

func desiredRoutes(o Options, fam int, up *vpnstate.Uplink) []netlink.Route {
	if up == nil {
		return nil
	}
	dst := &net.IPNet{IP: net.IPv4zero.To4(), Mask: net.CIDRMask(0, 32)}
	if fam == netlink.FAMILY_V6 {
		dst = &net.IPNet{IP: net.IPv6zero, Mask: net.CIDRMask(0, 128)}
	}
	r := netlink.Route{
		Family: fam, Table: o.Table, Dst: dst, LinkIndex: up.Index,
		Protocol: Proto, Type: unix.RTN_UNICAST,
	}
	if up.Gateway.IsValid() {
		r.Gw = net.IP(up.Gateway.AsSlice())
		r.Flags = int(netlink.FLAG_ONLINK)
		r.Scope = netlink.SCOPE_UNIVERSE
	} else {
		r.Scope = netlink.SCOPE_LINK // device route (PPP)
	}
	return []netlink.Route{r}
}

func (m *Manager) syncRoutes(fam int, want []netlink.Route) error {
	have, err := m.h.RouteListFiltered(fam, &netlink.Route{Table: m.o.Table}, netlink.RT_FILTER_TABLE)
	if err != nil {
		return fmt.Errorf("list routes of table %d: %w", m.o.Table, err)
	}
	var errs []error
	for _, w := range want {
		if err := m.h.RouteReplace(&w); err != nil {
			errs = append(errs, fmt.Errorf("set route %v: %w", w, err))
		}
	}
	for _, r := range have {
		if r.Protocol != Proto {
			continue
		}
		stale := true
		for _, w := range want {
			if r.LinkIndex == w.LinkIndex && r.Gw.Equal(w.Gw) && r.Dst.String() == w.Dst.String() {
				stale = false
			}
		}
		if stale {
			if err := m.h.RouteDel(&r); err != nil && !errors.Is(err, unix.ESRCH) {
				errs = append(errs, fmt.Errorf("delete route %v: %w", r, err))
			}
		}
	}
	if len(want) > 0 && len(errs) == 0 {
		m.log.Debug("table routes in sync", "family", famName(fam), "table", m.o.Table, "via", want[0].Gw, "dev", want[0].LinkIndex)
	}
	return errors.Join(errs...)
}

// syncRPFilter makes dev's effective rp_filter loose (2) and restores any
// device we changed earlier that is no longer the uplink. dev "" restores all.
// The effective value is max(conf/all, conf/<dev>), so strict mode in "all"
// is overridden by writing 2 to the device.
func (m *Manager) syncRPFilter(dev string) error {
	var errs []error
	for d, orig := range m.rp {
		if d == dev {
			continue
		}
		if err := m.sys.Set(rpKey(d), orig); err != nil && !errors.Is(err, os.ErrNotExist) {
			errs = append(errs, fmt.Errorf("restore rp_filter of %s: %w", d, err))
		}
		m.log.Info("restored rp_filter", "dev", d, "value", orig)
		delete(m.rp, d)
	}
	if dev == "" {
		return errors.Join(errs...)
	}
	if _, done := m.rp[dev]; done {
		return errors.Join(errs...)
	}
	all, err := m.sys.Get("net/ipv4/conf/all/rp_filter")
	if err != nil {
		return errors.Join(append(errs, err)...)
	}
	cur, err := m.sys.Get(rpKey(dev))
	if err != nil {
		return errors.Join(append(errs, err)...)
	}
	if max(all, cur) != "1" { // values are single digits 0..2
		return errors.Join(errs...)
	}
	if err := m.sys.Set(rpKey(dev), "2"); err != nil {
		return errors.Join(append(errs, fmt.Errorf("set rp_filter of %s: %w", dev, err))...)
	}
	m.rp[dev] = cur
	m.log.Info("set rp_filter to loose", "dev", dev, "was", cur, "all", all)
	return errors.Join(errs...)
}

func rpKey(dev string) string { return "net/ipv4/conf/" + dev + "/rp_filter" }

func famName(fam int) string {
	if fam == netlink.FAMILY_V6 {
		return "ipv6"
	}
	return "ipv4"
}
