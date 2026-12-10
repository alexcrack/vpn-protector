package config

import (
	"errors"
	"fmt"
	"strings"
)

type RuleType string

const (
	RuleDomain  RuleType = "domain"  // suffix match on whole labels
	RuleCIDR    RuleType = "cidr"    // IPv4/IPv6 address or prefix
	RuleCountry RuleType = "country" // ISO 3166-1 alpha-2, via GeoIP
	// RuleApp values (internal/appwatch):
	//   name                 executable base name or process name (comm)
	//   /abs/path            exact executable
	//   desktop:<app-id>     everything in that desktop app's systemd unit
	//   script:<name|path>   interpreter running that script (python3 x.py)
	RuleApp RuleType = "app"
)

var RuleTypes = []RuleType{RuleDomain, RuleCIDR, RuleCountry, RuleApp}

type Action string

const (
	ActionDirect Action = "direct" // route via the physical gateway
	ActionVPN    Action = "vpn"    // VPN only; blocked when it cannot leave via a VPN
)

type Rule struct {
	Type    RuleType `json:"type"`
	Value   string   `json:"value"`
	Action  Action   `json:"action"`
	Enabled bool     `json:"enabled"`
	Comment string   `json:"comment,omitempty"`
}

// Key identifies a rule; at most one rule per key may exist.
func (r Rule) Key() string { return string(r.Type) + ":" + r.Value }

// Normalize canonicalizes Value for its type and validates the rule.
func (r *Rule) Normalize() error {
	if r.Action != ActionDirect && r.Action != ActionVPN {
		return fmt.Errorf("rule %q: action must be %q or %q", r.Value, ActionDirect, ActionVPN)
	}
	var err error
	switch r.Type {
	case RuleDomain:
		r.Value, err = NormalizeDomain(r.Value)
	case RuleCIDR:
		r.Value, err = NormalizeCIDR(r.Value)
	case RuleCountry:
		r.Value, err = NormalizeCountry(r.Value)
	case RuleApp:
		r.Value, err = NormalizeApp(r.Value)
	default:
		return fmt.Errorf("rule %q: unknown type %q", r.Value, r.Type)
	}
	if err != nil {
		return fmt.Errorf("%s rule: %w", r.Type, err)
	}
	r.Comment = strings.TrimSpace(r.Comment)
	if len(r.Comment) > 200 {
		return errors.New("rule comment longer than 200 characters")
	}
	return nil
}
