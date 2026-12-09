package netwatch

import (
	"context"
	"log/slog"
	"sort"
	"sync"
	"time"

	"github.com/godbus/dbus/v5"

	"vpn-protector/internal/vpnstate"
)

const (
	nmBus        = "org.freedesktop.NetworkManager"
	nmPath       = dbus.ObjectPath("/org/freedesktop/NetworkManager")
	nmACPrefix   = "/org/freedesktop/NetworkManager/ActiveConnection"
	nmIface      = "org.freedesktop.NetworkManager"
	nmACIface    = "org.freedesktop.NetworkManager.Connection.Active"
	nmDevIface   = "org.freedesktop.NetworkManager.Device"
	propsIface   = "org.freedesktop.DBus.Properties"
	nmCallTimout = 2 * time.Second
)

// NMClient reads NetworkManager state over the system bus and reports
// changes. All methods tolerate NetworkManager being absent or restarting.
type NMClient struct {
	log  *slog.Logger
	mu   sync.Mutex
	conn *dbus.Conn
}

func NewNMClient(log *slog.Logger) *NMClient { return &NMClient{log: log} }

// connect (re)establishes the private system bus connection.
func (c *NMClient) connect() (*dbus.Conn, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.conn != nil && c.conn.Connected() {
		return c.conn, nil
	}
	conn, err := dbus.ConnectSystemBus()
	if err != nil {
		return nil, err
	}
	c.conn = conn
	return conn, nil
}

func (c *NMClient) Close() {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.conn != nil {
		c.conn.Close()
		c.conn = nil
	}
}

// Info returns the current NM state; Available=false when NM cannot be read.
func (c *NMClient) Info(ctx context.Context) vpnstate.NMInfo {
	conn, err := c.connect()
	if err != nil {
		return vpnstate.NMInfo{}
	}
	ctx, cancel := context.WithTimeout(ctx, nmCallTimout)
	defer cancel()

	root, err := getAll(ctx, conn, nmPath, nmIface)
	if err != nil {
		return vpnstate.NMInfo{}
	}
	info := vpnstate.NMInfo{Available: true, State: nmStateName(asUint(root["State"]))}
	acs, _ := root["ActiveConnections"].Value().([]dbus.ObjectPath)
	for _, ac := range acs {
		p, err := getAll(ctx, conn, ac, nmACIface)
		if err != nil {
			continue // vanished between calls
		}
		nc := vpnstate.NMConn{
			ID:       asString(p["Id"]),
			Type:     asString(p["Type"]),
			VPN:      asBool(p["Vpn"]),
			State:    acStateName(asUint(p["State"])),
			Default4: asBool(p["Default"]),
			Default6: asBool(p["Default6"]),
		}
		devs, _ := p["Devices"].Value().([]dbus.ObjectPath)
		for _, d := range devs {
			dp, err := getAll(ctx, conn, d, nmDevIface)
			if err != nil {
				continue
			}
			name := asString(dp["IpInterface"])
			if name == "" {
				name = asString(dp["Interface"])
			}
			if name != "" {
				nc.Devices = append(nc.Devices, name)
			}
		}
		info.Conns = append(info.Conns, nc)
	}
	sort.Slice(info.Conns, func(i, j int) bool { return info.Conns[i].ID < info.Conns[j].ID })
	return info
}

// Watch calls trigger whenever NM's global or active-connection state may have
// changed, and when NM (re)appears on the bus. It reconnects as needed and
// returns when ctx is done.
func (c *NMClient) Watch(ctx context.Context, trigger func()) {
	for ctx.Err() == nil {
		if err := c.watchOnce(ctx, trigger); err != nil && ctx.Err() == nil {
			c.log.Debug("NetworkManager watch interrupted", "err", err)
		}
		select {
		case <-ctx.Done():
		case <-time.After(5 * time.Second):
		}
	}
}

func (c *NMClient) watchOnce(ctx context.Context, trigger func()) error {
	// A dedicated connection so signal delivery doesn't share fate with calls.
	conn, err := dbus.ConnectSystemBus()
	if err != nil {
		return err
	}
	defer conn.Close()

	matches := [][]dbus.MatchOption{
		{dbus.WithMatchSender(nmBus), dbus.WithMatchObjectPath(nmPath)},
		{dbus.WithMatchSender(nmBus), dbus.WithMatchPathNamespace(nmACPrefix)},
		{dbus.WithMatchSender("org.freedesktop.DBus"), dbus.WithMatchMember("NameOwnerChanged"), dbus.WithMatchArg(0, nmBus)},
	}
	for _, m := range matches {
		if err := conn.AddMatchSignalContext(ctx, m...); err != nil {
			return err
		}
	}
	ch := make(chan *dbus.Signal, 32)
	conn.Signal(ch)
	trigger() // state may have changed while we were not subscribed
	for {
		select {
		case <-ctx.Done():
			return nil
		case sig, ok := <-ch:
			if !ok {
				return dbus.ErrClosed
			}
			if sig.Name == propsIface+".PropertiesChanged" || sig.Name == "org.freedesktop.DBus.NameOwnerChanged" ||
				sig.Name == nmIface+".StateChanged" || sig.Name == nmACIface+".StateChanged" {
				trigger()
			}
		}
	}
}

// SetUnmanaged tells NetworkManager to leave the interface alone (it would
// otherwise treat our dummy link as an external connection and may push its
// own DNS settings for it). Best effort: retries while NM discovers the
// device.
func (c *NMClient) SetUnmanaged(ctx context.Context, iface string) error {
	conn, err := c.connect()
	if err != nil {
		return err
	}
	var dev dbus.ObjectPath
	for i := 0; ; i++ {
		err = conn.Object(nmBus, nmPath).CallWithContext(ctx, nmIface+".GetDeviceByIpIface", 0, iface).Store(&dev)
		if err == nil || i == 20 || ctx.Err() != nil {
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	if err != nil {
		return err
	}
	return conn.Object(nmBus, dev).CallWithContext(ctx, "org.freedesktop.DBus.Properties.Set", 0,
		nmIface+".Device", "Managed", dbus.MakeVariant(false)).Err
}

func getAll(ctx context.Context, conn *dbus.Conn, path dbus.ObjectPath, iface string) (map[string]dbus.Variant, error) {
	var out map[string]dbus.Variant
	err := conn.Object(nmBus, path).CallWithContext(ctx, propsIface+".GetAll", 0, iface).Store(&out)
	return out, err
}

func asString(v dbus.Variant) string { s, _ := v.Value().(string); return s }
func asBool(v dbus.Variant) bool     { b, _ := v.Value().(bool); return b }
func asUint(v dbus.Variant) uint32   { u, _ := v.Value().(uint32); return u }

func nmStateName(s uint32) string {
	switch s {
	case 10:
		return "asleep"
	case 20:
		return "disconnected"
	case 30:
		return "disconnecting"
	case 40:
		return "connecting"
	case 50:
		return "connected-local"
	case 60:
		return "connected-site"
	case 70:
		return "connected-global"
	}
	return "unknown"
}

func acStateName(s uint32) string {
	switch s {
	case 1:
		return "activating"
	case 2:
		return "activated"
	case 3:
		return "deactivating"
	case 4:
		return "deactivated"
	}
	return "unknown"
}
