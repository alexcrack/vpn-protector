package config

import (
	"errors"
	"fmt"
	"net"
	"net/netip"
	"net/url"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
)

// Normalize canonicalizes every list and validates all fields. All problems
// are reported at once.
func (c *Config) Normalize() error {
	var errs []error
	add := func(format string, a ...any) { errs = append(errs, fmt.Errorf(format, a...)) }

	switch c.Mode {
	case ModeVPNDefault, ModeDirectDefault:
	default:
		add("mode must be %q or %q", ModeVPNDefault, ModeDirectDefault)
	}

	seen := map[string]int{}
	rules := make([]Rule, 0, len(c.Rules))
	for i, r := range c.Rules {
		if err := r.Normalize(); err != nil {
			add("rules[%d]: %w", i, err)
			continue
		}
		if j, dup := seen[r.Key()]; dup {
			add("rules[%d]: duplicate of rules[%d] (%s)", i, j, r.Key())
			continue
		}
		seen[r.Key()] = i
		rules = append(rules, r)
	}
	c.Rules = rules

	list := func(name string, in []string, f func(string) (string, error)) []string {
		out := make([]string, 0, len(in))
		for _, v := range in {
			n, err := f(v)
			if err != nil {
				add("%s: %w", name, err)
				continue
			}
			if !slices.Contains(out, n) {
				out = append(out, n)
			}
		}
		return out
	}
	c.NeverTouch = list("never_touch", c.NeverTouch, NormalizeCIDR)
	c.VPNInterfaces = list("vpn_interfaces", c.VPNInterfaces, NormalizeIfPattern)
	c.IgnoreInterfaces = list("ignore_interfaces", c.IgnoreInterfaces, NormalizeIfPattern)
	c.DNS.Upstreams = list("dns.upstreams", c.DNS.Upstreams, NormalizeUpstream)
	c.GeoIP.Sources = list("geoip.sources", c.GeoIP.Sources, normalizeHTTPURL)

	if l, err := NormalizeHostPort(c.DNS.Listen, 0); err != nil {
		add("dns.listen: %w", err)
	} else {
		c.DNS.Listen = l
	}
	if len(c.DNS.Upstreams) == 0 {
		add("dns.upstreams: at least one upstream is required")
	}
	switch c.DNS.DirectRoute {
	case DNSRoutePhysical, DNSRouteVPN:
	default:
		add("dns.direct_route must be %q or %q", DNSRoutePhysical, DNSRouteVPN)
	}
	if c.GeoIP.RefreshHours < 1 {
		add("geoip.refresh_hours must be >= 1")
	}

	r := &c.Routing
	if r.FwMark == 0 || r.GuardMark == 0 || r.FwMark == r.GuardMark {
		add("routing.fwmark and routing.guard_mark must be non-zero and different")
	}
	switch {
	case r.Table <= 0, r.Table >= 1<<31-1, r.Table == 253, r.Table == 254, r.Table == 255:
		add("routing.table must be a free table id (not 0/253/254/255)")
	}
	if r.RulePriority <= 1 || r.RulePriority >= 32766 {
		add("routing.rule_priority must be in 2..32765 (priority-1 is used too)")
	}
	if r.IPTTLSeconds < 60 {
		add("routing.ip_ttl_seconds must be >= 60")
	}
	return errors.Join(errs...)
}

// NormalizeDomain lowercases and strips "*.", leading/trailing dots and
// whitespace: "*.Example.COM." -> "example.com". A single label ("by") is a
// valid entry and matches the whole TLD.
func NormalizeDomain(s string) (string, error) {
	s = strings.ToLower(strings.TrimSpace(s))
	s = strings.TrimPrefix(s, "*")
	s = strings.Trim(s, ".")
	if s == "" {
		return "", errors.New("empty domain")
	}
	if len(s) > 253 {
		return "", fmt.Errorf("domain too long: %q", s)
	}
	for _, label := range strings.Split(s, ".") {
		if label == "" || len(label) > 63 {
			return "", fmt.Errorf("invalid domain %q", s)
		}
		for _, r := range label {
			if !(r == '-' || r == '_' || (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9')) {
				return "", fmt.Errorf("invalid character %q in domain %q (use punycode for IDN, e.g. xn--p1ai)", r, s)
			}
		}
		if label[0] == '-' || label[len(label)-1] == '-' {
			return "", fmt.Errorf("invalid domain %q: label starts or ends with '-'", s)
		}
	}
	return s, nil
}

// NormalizeCIDR accepts "1.2.3.4", "1.2.3.0/24", "2001:db8::/32" and returns
// the masked prefix. IPv4-mapped IPv6 addresses are unmapped.
func NormalizeCIDR(s string) (string, error) {
	s = strings.TrimSpace(s)
	if !strings.Contains(s, "/") {
		a, err := netip.ParseAddr(s)
		if err != nil || a.Zone() != "" {
			return "", fmt.Errorf("invalid address %q", s)
		}
		a = a.Unmap()
		return netip.PrefixFrom(a, a.BitLen()).String(), nil
	}
	p, err := netip.ParsePrefix(s)
	if err != nil {
		return "", fmt.Errorf("invalid CIDR %q", s)
	}
	if p.Addr().Is4In6() {
		if p.Bits() < 96 {
			return "", fmt.Errorf("invalid CIDR %q", s)
		}
		p = netip.PrefixFrom(p.Addr().Unmap(), p.Bits()-96)
	}
	if p.Bits() == 0 {
		return "", fmt.Errorf("CIDR %q covers everything; use mode instead", s)
	}
	return p.Masked().String(), nil
}

// NormalizeCountry accepts an ISO 3166-1 alpha-2 code ("ru" -> "RU").
func NormalizeCountry(s string) (string, error) {
	s = strings.ToUpper(strings.TrimSpace(s))
	if len(s) != 2 || s[0] < 'A' || s[0] > 'Z' || s[1] < 'A' || s[1] > 'Z' {
		return "", fmt.Errorf("invalid country code %q (expected two letters, e.g. RU)", s)
	}
	return s, nil
}

// NormalizeApp accepts an executable base name / comm, or an absolute path.
// App rule prefixes (see RuleApp).
const (
	AppDesktopPrefix = "desktop:"
	AppScriptPrefix  = "script:"
)

func NormalizeApp(s string) (string, error) {
	s = strings.TrimSpace(s)
	if s == "" {
		return "", errors.New("empty app name")
	}
	if strings.ContainsAny(s, "\n\x00") || len(s) > 4096 {
		return "", fmt.Errorf("invalid app name %q", s)
	}
	if id, ok := strings.CutPrefix(s, AppDesktopPrefix); ok {
		id = strings.TrimSpace(id)
		if id == "" || strings.ContainsAny(id, "/ \t") {
			return "", fmt.Errorf("invalid desktop app ID %q (e.g. desktop:org.telegram.desktop)", id)
		}
		return AppDesktopPrefix + id, nil
	}
	if sc, ok := strings.CutPrefix(s, AppScriptPrefix); ok {
		sc = strings.TrimSpace(sc)
		if sc == "" {
			return "", errors.New("empty script name (e.g. script:myapp.py)")
		}
		if strings.Contains(sc, "/") {
			if !filepath.IsAbs(sc) {
				return "", fmt.Errorf("script path must be absolute: %q", sc)
			}
			sc = filepath.Clean(sc)
		}
		return AppScriptPrefix + sc, nil
	}
	if strings.Contains(s, "/") {
		if !filepath.IsAbs(s) {
			return "", fmt.Errorf("app path must be absolute: %q", s)
		}
		s = filepath.Clean(s)
	}
	return s, nil
}

// NormalizeHostPort requires an IP literal and fills in defPort when the port
// is missing (defPort 0 means a port is mandatory).
func NormalizeHostPort(s string, defPort int) (string, error) {
	s = strings.TrimSpace(s)
	host, port, err := net.SplitHostPort(s)
	if err != nil {
		if defPort == 0 {
			return "", fmt.Errorf("%q: expected IP:port", s)
		}
		host, port = strings.Trim(s, "[]"), strconv.Itoa(defPort)
	}
	a, err := netip.ParseAddr(host)
	if err != nil || a.Zone() != "" {
		return "", fmt.Errorf("%q: host must be an IP address", s)
	}
	p, err := strconv.ParseUint(port, 10, 16)
	if err != nil || p == 0 {
		return "", fmt.Errorf("%q: invalid port", s)
	}
	return netip.AddrPortFrom(a.Unmap(), uint16(p)).String(), nil
}

// NormalizeUpstream canonicalizes a DNS upstream:
//
//	1.1.1.1 | udp://1.1.1.1      -> udp://1.1.1.1:53
//	tls://1.1.1.1                -> tls://1.1.1.1:853
//	https://1.1.1.1/dns-query    -> https://1.1.1.1/dns-query
func NormalizeUpstream(s string) (string, error) {
	s = strings.TrimSpace(s)
	if !strings.Contains(s, "://") {
		s = "udp://" + s
	}
	u, err := url.Parse(s)
	if err != nil {
		return "", fmt.Errorf("invalid upstream %q", s)
	}
	if u.User != nil || u.RawQuery != "" || u.Fragment != "" {
		return "", fmt.Errorf("upstream %q: credentials, query and fragment are not allowed", s)
	}
	scheme := strings.ToLower(u.Scheme)
	switch scheme {
	case "udp", "tls":
		if u.Path != "" {
			return "", fmt.Errorf("upstream %q: path not allowed for %s", s, scheme)
		}
		def := 53
		if scheme == "tls" {
			def = 853
		}
		hp, err := NormalizeHostPort(u.Host, def)
		if err != nil {
			return "", fmt.Errorf("upstream: %w", err)
		}
		return scheme + "://" + hp, nil
	case "https":
		if _, err := netip.ParseAddr(strings.Trim(u.Hostname(), "[]")); err != nil {
			return "", fmt.Errorf("upstream %q: DoH host must be an IP address", s)
		}
		if u.Port() != "" {
			if _, err := NormalizeHostPort(u.Host, 0); err != nil {
				return "", fmt.Errorf("upstream: %w", err)
			}
		}
		if u.Path == "" {
			u.Path = "/dns-query"
		}
		u.Scheme = scheme
		return u.String(), nil
	}
	return "", fmt.Errorf("upstream %q: scheme must be udp, tls or https", s)
}

func normalizeHTTPURL(s string) (string, error) {
	s = strings.TrimSpace(s)
	u, err := url.Parse(s)
	if err != nil || (u.Scheme != "https" && u.Scheme != "http") || u.Host == "" {
		return "", fmt.Errorf("invalid URL %q", s)
	}
	return u.String(), nil
}

// NormalizeIfPattern validates an interface name or "prefix*" pattern.
func NormalizeIfPattern(s string) (string, error) {
	s = strings.TrimSpace(s)
	name := strings.TrimSuffix(s, "*")
	if name == "" || len(name) > 15 || strings.ContainsAny(name, " /*:") {
		return "", fmt.Errorf("invalid interface pattern %q (use a name or prefix*)", s)
	}
	return s, nil
}

// MatchIf reports whether an interface name matches any pattern.
func MatchIf(patterns []string, name string) bool {
	for _, p := range patterns {
		if prefix, ok := strings.CutSuffix(p, "*"); ok {
			if strings.HasPrefix(name, prefix) {
				return true
			}
		} else if p == name {
			return true
		}
	}
	return false
}
