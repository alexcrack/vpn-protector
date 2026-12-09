//go:build integration

package integration

import (
	"context"
	"crypto/md5"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"vpn-protector/internal/config"
	"vpn-protector/internal/firewall"
	"vpn-protector/internal/geoip"
	"vpn-protector/internal/rules"
)

// fakeRegistry delegates the lab's net-direct prefixes to "XA" and the
// net-vpn prefixes to "XB".
const fakeRegistry = `2|test|1|4|19700101|20261209|+0000
test|*|ipv4|*|2|summary
test|XA|ipv4|203.0.113.0|256|20200101|allocated|a
test|XA|ipv6|2001:db8:200::|48|20200101|allocated|a
test|XB|ipv4|192.0.2.0|256|20200101|allocated|b
test|XB|ipv6|2001:db8:300::|48|20200101|assigned|b
`

func TestCountryRules(t *testing.T) {
	requireRoot(t)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasSuffix(r.URL.Path, ".md5") {
			fmt.Fprintf(w, "MD5 (delegated-test-extended-latest) = %x\n", md5.Sum([]byte(fakeRegistry)))
			return
		}
		fmt.Fprint(w, fakeRegistry)
	}))
	defer srv.Close()

	l := newLab(t)
	cfg := config.Default()
	cfg.GeoIP.Sources = []string{srv.URL + "/delegated-test-extended-latest"}
	cfg.Rules = []config.Rule{
		{Type: config.RuleCountry, Value: "xa", Action: config.ActionDirect, Enabled: true},
		{Type: config.RuleCountry, Value: "XB", Action: config.ActionVPN, Enabled: true},
	}
	must(t, cfg.Normalize())
	s := newStack(t, l, cfg)
	store := geoip.New(t.TempDir(), cfg.GeoIP.Sources, testLog)
	must(t, store.Load())

	apply := func(c *config.Config) []string {
		t.Helper()
		rs := rules.Compile(c)
		spec := firewall.SpecFrom(c, rs)
		missing := spec.AddCountries(rs, store.Lookup)
		must(t, s.fw.Apply(spec))
		return missing
	}

	l.vpnUp()
	s.sync()
	if missing := apply(cfg); fmt.Sprint(missing) != "[XA XB]" {
		t.Fatalf("missing before download: %v", missing)
	}
	l.check("no GeoIP data yet", expect{"unmatched": "vpn", "dns-direct": "vpn", "net-direct": "vpn", "dns-vpn": "vpn", "net-vpn": "vpn"})

	must(t, store.Refresh(context.Background()))
	if missing := apply(cfg); len(missing) != 0 {
		t.Fatalf("missing after download: %v", missing)
	}
	l.check("countries, VPN up", expect{"unmatched": "vpn", "dns-direct": "vpn", "net-direct": "isp", "dns-vpn": "vpn", "net-vpn": "vpn"})

	l.vpnDown()
	s.sync()
	l.check("countries, VPN down", expect{"unmatched": "isp", "dns-direct": "isp", "net-direct": "isp", "dns-vpn": "isp", "net-vpn": "blocked"})

	// A vpn CIDR inside a direct country: VPN wins (fails safe).
	l.vpnUp()
	s.sync()
	c := cfg.Clone()
	c.Rules = append(c.Rules,
		config.Rule{Type: config.RuleCIDR, Value: tNetDirect.v4.String() + "/32", Action: config.ActionVPN, Enabled: true},
		config.Rule{Type: config.RuleCIDR, Value: tNetDirect.v6.String() + "/128", Action: config.ActionVPN, Enabled: true})
	must(t, c.Normalize())
	apply(c)
	l.check("vpn CIDR inside direct country", expect{"unmatched": "vpn", "dns-direct": "vpn", "net-direct": "vpn", "dns-vpn": "vpn", "net-vpn": "vpn"})
	// With the VPN down, only an enforced VPN rule blocks: proves the CIDR
	// won over the country, not that the target merely followed the VPN.
	l.vpnDown()
	s.sync()
	l.check("vpn CIDR inside direct country, VPN down", expect{"unmatched": "isp", "dns-direct": "isp", "net-direct": "blocked", "dns-vpn": "isp", "net-vpn": "blocked"})
}
