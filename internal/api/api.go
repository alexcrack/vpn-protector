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

	"vpn-protector/internal/vpnstate"
)

const (
	BusName   = "org.local.VpnProtector"
	Path      = dbus.ObjectPath("/org/local/VpnProtector")
	Interface = "org.local.VpnProtector"

	SignalStatusChanged = Interface + ".StatusChanged"
	SignalEvent         = Interface + ".Event"
	SignalConfigChanged = Interface + ".ConfigChanged"

	ErrNameInvalid        = Interface + ".Error.InvalidArgument"
	ErrNameFailed         = Interface + ".Error.Failed"
	ErrNameNotImplemented = Interface + ".Error.NotImplemented"
)

// Backend errors wrapping ErrInvalid are reported as InvalidArgument (the
// request was wrong); others as Failed (applying it went wrong).
var (
	ErrInvalid        = errors.New("invalid argument")
	ErrNotImplemented = errors.New("not implemented in this version")
)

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
