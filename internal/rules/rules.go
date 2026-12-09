// Package rules compiles configured rules into lookup structures and defines
// the routing precedence (docs/PLAN.md §4). The kernel enforces precedence via
// nftables; Decide is the reference implementation used by tests and by
// diagnostics ("why does this go via VPN?").
package rules

import (
	"net/netip"
	"strings"

	"vpn-protector/internal/config"
)

// Verdict is the action a lookup produced; None means no rule matched.
type Verdict int

const (
	None Verdict = iota
	Direct
	VPN
)

func (v Verdict) String() string {
	switch v {
	case Direct:
		return "direct"
	case VPN:
		return "vpn"
	}
	return "none"
}

func verdictOf(a config.Action) Verdict {
	if a == config.ActionVPN {
		return VPN
	}
	return Direct
}

// Set is a compiled, immutable view of the enabled rules.
type Set struct {
	Domains *Matcher
	// CIDRs, Countries and Apps grouped by action.
	CIDRs     map[Verdict][]netip.Prefix
	Countries map[Verdict][]string
	Apps      map[Verdict][]string
}

// Compile builds a Set from a normalized config. Disabled rules are skipped.
func Compile(c *config.Config) *Set {
	s := &Set{
		Domains:   &Matcher{entries: map[string]Verdict{}},
		CIDRs:     map[Verdict][]netip.Prefix{},
		Countries: map[Verdict][]string{},
		Apps:      map[Verdict][]string{},
	}
	for _, r := range c.Rules {
		if !r.Enabled {
			continue
		}
		v := verdictOf(r.Action)
		switch r.Type {
		case config.RuleDomain:
			s.Domains.entries[r.Value] = v
		case config.RuleCIDR:
			if p, err := netip.ParsePrefix(r.Value); err == nil {
				s.CIDRs[v] = append(s.CIDRs[v], p)
			}
		case config.RuleCountry:
			s.Countries[v] = append(s.Countries[v], r.Value)
		case config.RuleApp:
			s.Apps[v] = append(s.Apps[v], r.Value)
		}
	}
	return s
}

// Matcher matches domain names against listed suffixes on whole labels.
type Matcher struct {
	entries map[string]Verdict
}

// NewMatcher builds a matcher from normalized domains (tests/tools).
func NewMatcher(direct, vpn []string) *Matcher {
	m := &Matcher{entries: map[string]Verdict{}}
	for _, d := range direct {
		m.entries[d] = Direct
	}
	for _, d := range vpn {
		m.entries[d] = VPN // listed in both: VPN wins
	}
	return m
}

func (m *Matcher) Len() int {
	if m == nil {
		return 0
	}
	return len(m.entries)
}

// Match returns the verdict of the most specific listed suffix of name and
// the entry that matched.
func (m *Matcher) Match(name string) (Verdict, string) {
	if m.Len() == 0 {
		return None, ""
	}
	name = strings.ToLower(strings.TrimSuffix(name, "."))
	for s := name; s != ""; {
		if v, ok := m.entries[s]; ok {
			return v, s
		}
		i := strings.IndexByte(s, '.')
		if i < 0 {
			break
		}
		s = s[i+1:]
	}
	return None, ""
}

// Packet describes what is known about an outgoing packet at routing time.
type Packet struct {
	// PreMarked: another program already set a firewall mark (WireGuard,
	// Tailscale, SO_MARK users). Such packets are never touched.
	PreMarked bool
	// LAN: destination is loopback/private/CGNAT/link-local/multicast or in
	// never_touch. Never rerouted; reachable by VPN-only apps if allow_lan.
	LAN bool
	App Verdict // verdict of the sending app's rule
	Dst Verdict // verdict of the destination (DNS-learned IP, CIDR, country)
}

// Decision is what the daemon makes the kernel do with a packet.
type Decision struct {
	// Direct: mark the packet so it is routed via the physical gateway.
	Direct bool
	// RequireVPN: drop the packet unless it leaves via a VPN interface or lo.
	RequireVPN bool
	// Reason names the precedence step that decided (for diagnostics).
	Reason string
}

// Decide applies the precedence from docs/PLAN.md §4. enabled=false turns
// rerouting off entirely while VPN-only enforcement stays active.
func Decide(mode config.Mode, enabled, allowLAN bool, p Packet) Decision {
	switch {
	case p.PreMarked:
		return Decision{Reason: "already marked by another program"}
	case p.App == VPN && p.LAN && allowLAN:
		return Decision{Reason: "VPN-only app, LAN destination allowed"}
	case p.App == VPN:
		return Decision{RequireVPN: true, Reason: "app is VPN-only"}
	case p.LAN:
		return Decision{Reason: "LAN / never-touch destination"}
	case !enabled:
		if p.Dst == VPN {
			return Decision{RequireVPN: true, Reason: "destination is VPN-only (routing disabled)"}
		}
		return Decision{Reason: "routing disabled"}
	case p.App == Direct:
		return Decision{Direct: true, Reason: "app is direct"}
	case p.Dst == VPN:
		return Decision{RequireVPN: true, Reason: "destination is VPN-only"}
	case p.Dst == Direct:
		return Decision{Direct: true, Reason: "destination is direct"}
	case mode == config.ModeDirectDefault:
		return Decision{Direct: true, Reason: "mode direct-default"}
	}
	return Decision{Reason: "mode vpn-default"}
}
