// Package vpnstate derives the network status (VPN tunnels, physical uplink,
// actual egress) from a raw snapshot of links, routes and NetworkManager
// state. It is pure logic: snapshots are collected by package netwatch.
package vpnstate

import (
	"cmp"
	"fmt"
	"net/netip"
	"slices"
	"time"

	"vpn-protector/internal/config"
)

const (
	TableMain  = 254
	TableLocal = 255

	RouteTypeUnicast = 1 // RTN_UNICAST
)

// Snapshot is a point-in-time copy of the relevant kernel and NM state.
type Snapshot struct {
	Time   time.Time `json:"time"`
	Links  []Link    `json:"links"`
	Routes []Route   `json:"routes"`
	// Probes: result of `ip route get <public address>` without a mark, i.e.
	// where ordinary traffic leaves right now.
	Probes []Probe `json:"probes"`
	NM     NMInfo  `json:"nm"`
}

type Link struct {
	Index     int    `json:"index"`
	Name      string `json:"name"`
	Kind      string `json:"kind"` // "wireguard", "tuntap", "device", "bridge", ...
	AdminUp   bool   `json:"admin_up"`
	LowerUp   bool   `json:"lower_up"`
	OperState string `json:"oper_state"` // "up", "down", "unknown", ...
}

// Usable reports whether the link can carry traffic. Tunnel devices usually
// report oper state "unknown" even when working, so LOWER_UP decides there.
func (l Link) Usable() bool {
	return l.AdminUp && (l.OperState == "up" || (l.OperState == "unknown" && l.LowerUp))
}

type Route struct {
	Family    int          `json:"family"` // 4 or 6
	Table     int          `json:"table"`
	Type      int          `json:"type"`
	Dst       netip.Prefix `json:"dst"` // 0.0.0.0/0 or ::/0 for default routes
	Gateway   netip.Addr   `json:"gateway,omitzero"`
	LinkIndex int          `json:"link_index"`
	Metric    int          `json:"metric"`
}

type Probe struct {
	Family    int        `json:"family"`
	Target    netip.Addr `json:"target"`
	LinkIndex int        `json:"link_index,omitempty"`
	Gateway   netip.Addr `json:"gateway,omitzero"`
	Src       netip.Addr `json:"src,omitzero"`
	Err       string     `json:"err,omitempty"`
}

type NMInfo struct {
	Available bool     `json:"available"`
	State     string   `json:"state,omitempty"`
	Conns     []NMConn `json:"conns,omitempty"`
}

type NMConn struct {
	ID       string   `json:"id"`
	Type     string   `json:"type"` // "802-11-wireless", "vpn", "wireguard", ...
	VPN      bool     `json:"vpn"`
	State    string   `json:"state"` // "activated", "activating", ...
	Devices  []string `json:"devices"`
	Default4 bool     `json:"default4"`
	Default6 bool     `json:"default6"`
}

// IsVPN reports whether NM considers the connection a VPN tunnel.
func (c NMConn) IsVPN() bool { return c.VPN || c.Type == "vpn" || c.Type == "wireguard" }

// Params are the interface classification settings from the config.
type Params struct {
	VPNInterfaces    []string
	IgnoreInterfaces []string
}

func ParamsFrom(c *config.Config) Params {
	ignore := append(slices.Clone(c.IgnoreInterfaces), config.DNSLinkName)
	return Params{VPNInterfaces: c.VPNInterfaces, IgnoreInterfaces: ignore}
}

// State is the derived status, published to clients.
type State struct {
	VPNActive bool      `json:"vpn_active"`
	VPNs      []VPN     `json:"vpns"`
	Uplink4   *Uplink   `json:"uplink4"`
	Uplink6   *Uplink   `json:"uplink6"`
	Egress4   *Egress   `json:"egress4"`
	Egress6   *Egress   `json:"egress6"`
	NM        NMSummary `json:"nm"`
	Warnings  []string  `json:"warnings"`
}

// VPN describes one tunnel interface (present, not necessarily active).
type VPN struct {
	Name   string `json:"name"`
	Index  int    `json:"index"`
	Kind   string `json:"kind"`
	Up     bool   `json:"up"`
	Active bool   `json:"active"` // up and carries a default(-ish) route
	// DefaultTables lists routing tables holding a default-ish route via it.
	DefaultTables []int  `json:"default_tables,omitempty"`
	NMName        string `json:"nm_name,omitempty"`
}

// Uplink is the physical interface + gateway used for direct traffic.
type Uplink struct {
	Name    string     `json:"name"`
	Index   int        `json:"index"`
	Gateway netip.Addr `json:"gateway,omitzero"` // zero for device-only routes (PPP)
	Metric  int        `json:"metric"`
}

// Egress is where unmarked traffic to the internet leaves right now.
type Egress struct {
	Name   string     `json:"name"`
	Index  int        `json:"index"`
	Target netip.Addr `json:"target"`
	ViaVPN bool       `json:"via_vpn"`
}

type NMSummary struct {
	Available      bool     `json:"available"`
	State          string   `json:"state,omitempty"`
	VPNConnections []string `json:"vpn_connections,omitempty"`
}

// Analyze derives State from a snapshot. It is deterministic: the same input
// always yields an identical (DeepEqual) result.
func Analyze(s Snapshot, p Params) State {
	links := make(map[int]Link, len(s.Links))
	for _, l := range s.Links {
		links[l.Index] = l
	}

	// Devices NM attributes to VPN connections count as VPNs even when their
	// names don't match a pattern.
	nmVPNDev := map[string]string{}
	var st State
	st.NM = NMSummary{Available: s.NM.Available, State: s.NM.State}
	for _, c := range s.NM.Conns {
		if !c.IsVPN() {
			continue
		}
		st.NM.VPNConnections = append(st.NM.VPNConnections, fmt.Sprintf("%s (%s, %s)", c.ID, c.Type, c.State))
		if c.Type == "wireguard" { // for plugin VPNs Devices is the parent device
			for _, d := range c.Devices {
				nmVPNDev[d] = c.ID
			}
		}
	}
	slices.Sort(st.NM.VPNConnections)

	isVPN := func(l Link) bool {
		_, nm := nmVPNDev[l.Name]
		return config.MatchIf(p.VPNInterfaces, l.Name) || l.Kind == "wireguard" || nm
	}

	// VPN links and their default-ish routes.
	vpnIdx := map[int]*VPN{}
	for _, l := range s.Links {
		if !isVPN(l) {
			continue
		}
		st.VPNs = append(st.VPNs, VPN{Name: l.Name, Index: l.Index, Kind: l.Kind, Up: l.Usable(), NMName: nmVPNDev[l.Name]})
	}
	for i := range st.VPNs {
		vpnIdx[st.VPNs[i].Index] = &st.VPNs[i]
	}
	for _, r := range s.Routes {
		v, ok := vpnIdx[r.LinkIndex]
		if !ok || r.Table == TableLocal || r.Type != RouteTypeUnicast || !defaultish(r.Dst) {
			continue
		}
		if !slices.Contains(v.DefaultTables, r.Table) {
			v.DefaultTables = append(v.DefaultTables, r.Table)
		}
	}
	for i := range st.VPNs {
		v := &st.VPNs[i]
		slices.Sort(v.DefaultTables)
		v.Active = v.Up && len(v.DefaultTables) > 0
		st.VPNActive = st.VPNActive || v.Active
	}
	slices.SortFunc(st.VPNs, func(a, b VPN) int { return cmp.Compare(a.Name, b.Name) })

	// Physical uplinks: lowest-metric default route in main on a usable,
	// non-VPN, non-ignored link.
	pick := func(family int) *Uplink {
		var best *Uplink
		for _, r := range s.Routes {
			if r.Family != family || r.Table != TableMain || r.Type != RouteTypeUnicast || !r.Dst.IsValid() || r.Dst.Bits() != 0 {
				continue
			}
			l, ok := links[r.LinkIndex]
			if !ok || !l.Usable() || isVPN(l) || config.MatchIf(p.IgnoreInterfaces, l.Name) {
				continue
			}
			c := &Uplink{Name: l.Name, Index: l.Index, Gateway: r.Gateway, Metric: r.Metric}
			if best == nil || c.Metric < best.Metric || (c.Metric == best.Metric && c.Index < best.Index) {
				best = c
			}
		}
		return best
	}
	st.Uplink4, st.Uplink6 = pick(4), pick(6)

	for _, pr := range s.Probes {
		if pr.Err != "" || pr.LinkIndex == 0 {
			continue
		}
		l := links[pr.LinkIndex]
		e := &Egress{Name: l.Name, Index: pr.LinkIndex, Target: pr.Target, ViaVPN: vpnIdx[pr.LinkIndex] != nil}
		if pr.Family == 4 {
			st.Egress4 = e
		} else {
			st.Egress6 = e
		}
	}

	st.Warnings = warnings(st)
	// Empty lists instead of null keep the JSON schema stable for clients.
	if st.VPNs == nil {
		st.VPNs = []VPN{}
	}
	if st.Warnings == nil {
		st.Warnings = []string{}
	}
	return st
}

// defaultish reports whether a prefix redirects (a large part of) the internet:
// 0.0.0.0/0, 0.0.0.0/1, 128.0.0.0/1, ::/0, ::/1, 8000::/1 and the 2000::/3
// family of splits used by OpenVPN (2000::/4, 3000::/4).
func defaultish(p netip.Prefix) bool {
	if !p.IsValid() {
		return false
	}
	if p.Addr().Is4() {
		return p.Bits() <= 1
	}
	if p.Bits() <= 1 {
		return true
	}
	return p.Bits() <= 4 && netip.MustParsePrefix("2000::/3").Overlaps(p)
}

func warnings(st State) []string {
	var w []string
	if st.Uplink4 == nil && st.Uplink6 == nil {
		w = append(w, "no physical uplink with a default route: direct traffic cannot be routed")
	}
	for _, v := range st.VPNs {
		if v.Up && !v.Active && v.Kind == "wireguard" {
			w = append(w, fmt.Sprintf("%s is up but has no default route (split-tunnel WireGuard?)", v.Name))
		}
	}
	for _, e := range []*Egress{st.Egress4, st.Egress6} {
		if e == nil {
			continue
		}
		if !e.ViaVPN && (st.Uplink4 == nil || e.Index != st.Uplink4.Index) && (st.Uplink6 == nil || e.Index != st.Uplink6.Index) {
			w = append(w, fmt.Sprintf("traffic to %s leaves via %s, which is neither the uplink nor a known VPN; add it to vpn_interfaces or ignore_interfaces", e.Target, e.Name))
		}
	}
	if st.VPNActive {
		for _, e := range []*Egress{st.Egress4} {
			if e != nil && !e.ViaVPN {
				w = append(w, fmt.Sprintf("a VPN is active but IPv4 traffic leaves via %s", e.Name))
			}
		}
	}
	return w
}
