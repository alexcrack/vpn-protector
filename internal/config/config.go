// Package config holds the persistent daemon configuration
// (/etc/vpn-protector/config.json): schema, defaults, validation and
// atomic persistence.
package config

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
)

const (
	DefaultPath = "/etc/vpn-protector/config.json"
	// DNSLinkName is the dummy link carrying the DNS proxy's address for
	// systemd-resolved (internal/resolved).
	DNSLinkName = "vpnprot0"
	// SchemaVersion is bumped on incompatible changes; Load migrates older files.
	SchemaVersion = 1
)

// Mode selects what happens to traffic no rule matches.
type Mode string

const (
	// ModeVPNDefault: unmatched traffic follows normal routing (the VPN when
	// it is up); rules with action "direct" bypass the VPN.
	ModeVPNDefault Mode = "vpn-default"
	// ModeDirectDefault: unmatched traffic goes via the physical gateway;
	// rules with action "vpn" use the VPN.
	ModeDirectDefault Mode = "direct-default"
)

// DNSRoute selects the path used to resolve domains with action "direct".
type DNSRoute string

const (
	// DNSRoutePhysical resolves direct domains via the physical uplink, so CDN
	// answers match the real location (the ISP sees those lookups).
	DNSRoutePhysical DNSRoute = "physical"
	// DNSRouteVPN resolves everything through the VPN.
	DNSRouteVPN DNSRoute = "vpn"
)

type Config struct {
	Version int  `json:"version"`
	Enabled bool `json:"enabled"`
	Mode    Mode `json:"mode"`

	Rules []Rule `json:"rules"`

	VPNOnly VPNOnly `json:"vpn_only"`
	DNS     DNS     `json:"dns"`
	GeoIP   GeoIP   `json:"geoip"`
	Routing Routing `json:"routing"`

	// NeverTouch: extra destination CIDRs that are never rerouted or blocked
	// (in addition to built-in loopback/private/CGNAT/link-local/multicast).
	NeverTouch []string `json:"never_touch"`

	// VPNInterfaces: interface name patterns (exact or "prefix*") treated as
	// VPN tunnels.
	VPNInterfaces []string `json:"vpn_interfaces"`
	// IgnoreInterfaces are never picked as the physical uplink.
	IgnoreInterfaces []string `json:"ignore_interfaces"`
}

// VPNOnly configures enforcement for apps and destinations with action "vpn".
type VPNOnly struct {
	// AllowLAN lets VPN-only apps reach private/link-local networks directly.
	AllowLAN bool `json:"allow_lan"`
}

type DNS struct {
	// Listen is the local proxy address systemd-resolved forwards to.
	Listen string `json:"listen"`
	// Upstreams, tried in order: "https://1.1.1.1/dns-query" (DoH),
	// "tls://1.1.1.1:853" (DoT), "udp://1.1.1.1:53" or a bare IP (plain).
	// Hosts must be IP literals so the proxy never depends on DNS itself.
	Upstreams   []string `json:"upstreams"`
	DirectRoute DNSRoute `json:"direct_route"`
	// FilterAAAAWithoutIPv6 drops AAAA answers for direct domains when the
	// physical uplink has no IPv6 default route.
	FilterAAAAWithoutIPv6 bool `json:"filter_aaaa_without_ipv6"`
	// Guard removes competing "~." routing domains from other links in
	// systemd-resolved so every query reaches the proxy.
	Guard bool `json:"guard"`
}

type GeoIP struct {
	RefreshHours int `json:"refresh_hours"`
	// Sources: RIR delegated-extended statistics files.
	Sources []string `json:"sources"`
}

type Routing struct {
	// FwMark marks packets routed via the physical gateway (table Table).
	FwMark uint32 `json:"fwmark"`
	// GuardMark marks VPN-only packets; postrouting drops them unless they
	// leave via a VPN interface or lo. Must differ from FwMark.
	GuardMark    uint32 `json:"guard_mark"`
	Table        int    `json:"table"`
	RulePriority int    `json:"rule_priority"`
	// IPTTLSeconds: how long a DNS-learned IP stays in a set after the last
	// lookup (well above DNS TTLs so long-lived connections survive).
	IPTTLSeconds int  `json:"ip_ttl_seconds"`
	IPv6         bool `json:"ipv6"`
	// SetRPFilter switches the physical interface's rp_filter to loose (2).
	SetRPFilter bool `json:"set_rp_filter"`
}

func Default() *Config {
	direct := func(t RuleType, v string) Rule { return Rule{Type: t, Value: v, Action: ActionDirect, Enabled: true} }
	return &Config{
		Version: SchemaVersion,
		Enabled: true,
		Mode:    ModeVPNDefault,
		Rules: []Rule{
			direct(RuleDomain, "by"),
			direct(RuleDomain, "ru"),
			direct(RuleDomain, "youtube.com"),
			direct(RuleDomain, "youtu.be"),
			direct(RuleDomain, "youtube-nocookie.com"),
			direct(RuleDomain, "googlevideo.com"),
			direct(RuleDomain, "ytimg.com"),
			direct(RuleDomain, "ggpht.com"),
		},
		VPNOnly: VPNOnly{AllowLAN: true},
		DNS: DNS{
			Listen:                "127.0.0.1:5300",
			Upstreams:             []string{"https://1.1.1.1/dns-query", "https://1.0.0.1/dns-query"},
			DirectRoute:           DNSRoutePhysical,
			FilterAAAAWithoutIPv6: true,
			Guard:                 true,
		},
		GeoIP: GeoIP{
			RefreshHours: 7 * 24,
			Sources: []string{
				"https://ftp.ripe.net/pub/stats/ripencc/delegated-ripencc-extended-latest",
				"https://ftp.arin.net/pub/stats/arin/delegated-arin-extended-latest",
				"https://ftp.apnic.net/stats/apnic/delegated-apnic-extended-latest",
				"https://ftp.lacnic.net/pub/stats/lacnic/delegated-lacnic-extended-latest",
				"https://ftp.afrinic.net/pub/stats/afrinic/delegated-afrinic-extended-latest",
			},
		},
		Routing: Routing{
			FwMark: 0x1, GuardMark: 0x2, Table: 100, RulePriority: 100,
			IPTTLSeconds: 6 * 3600, IPv6: true, SetRPFilter: true,
		},
		NeverTouch:       []string{},
		VPNInterfaces:    []string{"outline*", "tun*", "tap*", "wg*", "ppp*", "tailscale*", "nordlynx*", "proton*"},
		IgnoreInterfaces: []string{"lo", "docker*", "br-*", "veth*", "virbr*", "vnet*", "lxc*", "lxd*", "podman*", "cni*", "flannel*", "kube*"},
	}
}

// Load reads the config file; a missing file yields defaults.
func Load(path string) (*Config, error) {
	b, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return Default(), nil
	}
	if err != nil {
		return nil, err
	}
	c, err := Parse(b)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	return c, nil
}

// Parse decodes JSON on top of defaults (absent fields keep default values),
// then normalizes and validates. Unknown fields are rejected to catch typos.
func Parse(b []byte) (*Config, error) {
	c := Default()
	c.Version = 0 // a file without "version" is treated as the oldest schema
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.DisallowUnknownFields()
	if err := dec.Decode(c); err != nil {
		return nil, fmt.Errorf("parse config: %w", err)
	}
	if _, err := dec.Token(); err != io.EOF {
		return nil, errors.New("parse config: unexpected data after the JSON object")
	}
	if c.Version > SchemaVersion {
		return nil, fmt.Errorf("config version %d is newer than supported %d", c.Version, SchemaVersion)
	}
	c.Version = SchemaVersion // no migrations yet: v0 and v1 share the format
	if err := c.Normalize(); err != nil {
		return nil, err
	}
	return c, nil
}

// Marshal returns the canonical JSON form.
func (c *Config) Marshal() ([]byte, error) {
	b, err := json.MarshalIndent(c, "", "  ")
	if err != nil {
		return nil, err
	}
	return append(b, '\n'), nil
}

// Save writes the config atomically (temp file in the same dir + fsync + rename).
func (c *Config) Save(path string) error {
	b, err := c.Marshal()
	if err != nil {
		return err
	}
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dir, ".config-*.json")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name()) // no-op after a successful rename
	if _, err := tmp.Write(b); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Chmod(0o644); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmp.Name(), path); err != nil {
		return err
	}
	if d, err := os.Open(dir); err == nil {
		_ = d.Sync()
		d.Close()
	}
	return nil
}

// Clone returns a deep copy.
func (c *Config) Clone() *Config {
	b, err := json.Marshal(c)
	if err != nil {
		panic(err) // Config contains only JSON-safe types
	}
	n := &Config{}
	if err := json.Unmarshal(b, n); err != nil {
		panic(err)
	}
	return n
}

// UpsertRule adds a rule or replaces the existing rule with the same
// type+value. The rule is normalized first.
func (c *Config) UpsertRule(r Rule) (Rule, error) {
	if err := r.Normalize(); err != nil {
		return r, err
	}
	for i := range c.Rules {
		if c.Rules[i].Key() == r.Key() {
			c.Rules[i] = r
			return r, nil
		}
	}
	c.Rules = append(c.Rules, r)
	return r, nil
}

// RemoveRule deletes the rule with the given type+value. It reports whether a
// rule was removed.
func (c *Config) RemoveRule(t RuleType, value string) (bool, error) {
	probe := Rule{Type: t, Value: value, Action: ActionDirect}
	if err := probe.Normalize(); err != nil {
		return false, err
	}
	for i := range c.Rules {
		if c.Rules[i].Key() == probe.Key() {
			c.Rules = append(c.Rules[:i], c.Rules[i+1:]...)
			return true, nil
		}
	}
	return false, nil
}
