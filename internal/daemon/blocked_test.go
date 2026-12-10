package daemon

import (
	"net/netip"
	"slices"
	"testing"

	"vpn-protector/internal/blocked"
	"vpn-protector/internal/config"
)

func TestVPNNetworkRules(t *testing.T) {
	cfg := config.Default()
	cfg.Rules = []config.Rule{
		{Type: config.RuleCIDR, Value: "149.154.160.0/20", Action: config.ActionVPN, Enabled: true},
		{Type: config.RuleCIDR, Value: "149.154.0.0/16", Action: config.ActionVPN, Enabled: false},
		{Type: config.RuleCIDR, Value: "149.154.167.0/24", Action: config.ActionDirect, Enabled: true},
		{Type: config.RuleCountry, Value: "NL", Action: config.ActionVPN, Enabled: true},
	}
	geo := func(cc string) []netip.Prefix {
		if cc == "NL" {
			return []netip.Prefix{netip.MustParsePrefix("149.154.164.0/22")}
		}
		return nil
	}
	got := vpnNetworkRules(cfg, netip.MustParseAddr("149.154.167.50"), geo)
	want := []blocked.RuleRef{{Type: "cidr", Value: "149.154.160.0/20"}, {Type: "country", Value: "NL"}}
	if !slices.Equal(got, want) {
		t.Errorf("got %v, want %v", got, want)
	}
	if got := vpnNetworkRules(cfg, netip.MustParseAddr("1.1.1.1"), geo); len(got) != 0 {
		t.Errorf("unrelated address: %v", got)
	}
}
