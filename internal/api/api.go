// Package api is the daemon's D-Bus interface (docs/PLAN.md §8): names,
// the JSON payload types shared by daemon and clients, the server side
// (Server, Backend) and a Go client (used by vpn-protectorctl).
//
// Payloads are JSON strings so the interface can grow without breaking the
// D-Bus signatures.
package api

import (
	"errors"
	"time"

	"github.com/godbus/dbus/v5"

	"vpn-protector/internal/appwatch"
	"vpn-protector/internal/blocked"
	"vpn-protector/internal/geoip"
	"vpn-protector/internal/vpnstate"
)

const (
	BusName   = "org.local.VpnProtector"
	Path      = dbus.ObjectPath("/org/local/VpnProtector")
	Interface = "org.local.VpnProtector"

	SignalStatusChanged = Interface + ".StatusChanged"
	SignalEvent         = Interface + ".Event"
	SignalConfigChanged = Interface + ".ConfigChanged"
	SignalBlocked       = Interface + ".Blocked"

	ErrNameInvalid        = Interface + ".Error.InvalidArgument"
	ErrNameFailed         = Interface + ".Error.Failed"
	ErrNameNotImplemented = Interface + ".Error.NotImplemented"
	ErrNameAccessDenied   = Interface + ".Error.AccessDenied"

	// Group: members (and root) may change settings; everyone may read.
	Group = "vpn-protector"
)

// Backend errors wrapping ErrInvalid are reported as InvalidArgument (the
// request was wrong); others as Failed (applying it went wrong).
var (
	ErrInvalid        = errors.New("invalid argument")
	ErrNotImplemented = errors.New("not implemented in this version")
	// ErrAccessDenied: the caller may read but not change settings.
	ErrAccessDenied = errors.New("not allowed to change settings: join the " + Group + " group (sudo adduser $USER " + Group + ", then log in again)")
)

// Blocked is the Blocked signal payload (see internal/blocked).
type Blocked = blocked.Report

// Status is the GetStatus / StatusChanged payload.
type Status struct {
	Version string    `json:"version"`
	Started time.Time `json:"started"`
	// Enabled and Mode mirror the config.
	Enabled bool   `json:"enabled"`
	Mode    string `json:"mode"`
	Rules   int    `json:"rules"`
	// Network is nil until the first network snapshot was analyzed.
	Network *vpnstate.State `json:"network"`
	DNS     DNSStatus       `json:"dns"`
	GeoIP   GeoIPStatus     `json:"geoip"`
	Apps    AppsStatus      `json:"apps"`
	// Problems are conditions that need the user's attention (resolved not
	// using the proxy, no uplink, …), in addition to Network.Warnings.
	Problems []string `json:"problems"`
}

type DNSStatus struct {
	Listen string `json:"listen"`
	// Server is what systemd-resolved queries (the proxy on the dummy
	// link Link); empty if the link could not be created.
	Server string `json:"server"`
	Link   string `json:"link"`
	// Resolved: systemd-resolved forwards to the proxy.
	Resolved      bool      `json:"resolved"`
	Guard         bool      `json:"guard"`
	Upstreams     []string  `json:"upstreams"`
	Queries       uint64    `json:"queries"`
	Failures      uint64    `json:"failures"`
	LastQuery     time.Time `json:"last_query"`
	LearnedDirect int       `json:"learned_direct"`
	LearnedVPN    int       `json:"learned_vpn"`
}

// AppsStatus describes app rules (internal/appwatch).
type AppsStatus struct {
	Rules int `json:"rules"` // enabled app rules
	// Watching: process starts are followed live (proc connector); without
	// it, processes are only found by periodic rescans.
	Watching bool `json:"watching"`
	appwatch.Stats
}

type GeoIPStatus struct {
	// Updated: download time of the oldest source in use (zero: incomplete).
	Updated     time.Time `json:"updated"`
	LastAttempt time.Time `json:"last_attempt"`
	// NextRefresh is zero when nothing is scheduled (no country rules).
	NextRefresh time.Time          `json:"next_refresh"`
	Refreshing  bool               `json:"refreshing"`
	Sources     []geoip.SourceInfo `json:"sources"`
	// Countries lists the countries used by enabled rules.
	Countries []CountryStatus `json:"countries"`
}

type CountryStatus struct {
	Code   string `json:"code"`
	Action string `json:"action"`
	V4     int    `json:"v4_prefixes"`
	V6     int    `json:"v6_prefixes"`
	// Missing: no data for this country, so its rule matches nothing.
	Missing bool `json:"missing"`
}
