package api

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"

	"github.com/godbus/dbus/v5"

	"vpn-protector/internal/appwatch"
	"vpn-protector/internal/config"
	"vpn-protector/internal/events"
)

// ErrNotRunning: no daemon owns the bus name.
var ErrNotRunning = errors.New("vpn-protectord is not running (or its D-Bus policy is not installed)")

type Client struct {
	conn *dbus.Conn
	obj  dbus.BusObject
}

// NewClient uses an existing connection (system bus in production, a
// private bus in tests).
func NewClient(conn *dbus.Conn) *Client {
	return &Client{conn: conn, obj: conn.Object(BusName, Path)}
}

// Dial connects to the system bus.
func Dial() (*Client, error) {
	c, err := dbus.ConnectSystemBus()
	if err != nil {
		return nil, fmt.Errorf("connecting to the system D-Bus: %w", err)
	}
	return NewClient(c), nil
}

func (c *Client) Close() error { return c.conn.Close() }

// clientError turns D-Bus errors into readable ones.
func clientError(err error) error {
	var de dbus.Error
	if !errors.As(err, &de) {
		return err
	}
	msg := ""
	if len(de.Body) > 0 {
		msg, _ = de.Body[0].(string)
	}
	switch de.Name {
	case "org.freedesktop.DBus.Error.ServiceUnknown", "org.freedesktop.DBus.Error.NameHasNoOwner":
		return ErrNotRunning
	case ErrNameInvalid:
		return fmt.Errorf("%w: %s", ErrInvalid, trimPrefix(msg, ErrInvalid.Error()+": "))
	case ErrNameNotImplemented:
		return fmt.Errorf("%s", msg)
	case ErrNameFailed:
		return errors.New(msg)
	case ErrNameAccessDenied, "org.freedesktop.DBus.Error.AccessDenied":
		return ErrAccessDenied
	}
	return err
}

func trimPrefix(s, p string) string {
	if len(s) >= len(p) && s[:len(p)] == p {
		return s[len(p):]
	}
	return s
}

func (c *Client) call(ctx context.Context, method string, out any, args ...any) error {
	call := c.obj.CallWithContext(ctx, Interface+"."+method, 0, args...)
	if call.Err != nil {
		return clientError(call.Err)
	}
	if out == nil {
		return nil
	}
	var s string
	if err := call.Store(&s); err != nil {
		return err
	}
	if p, ok := out.(*string); ok {
		*p = s
		return nil
	}
	return json.Unmarshal([]byte(s), out)
}

func (c *Client) Status(ctx context.Context) (Status, error) {
	var s Status
	return s, c.call(ctx, "GetStatus", &s)
}

func (c *Client) Config(ctx context.Context) (*config.Config, error) {
	var s string
	if err := c.call(ctx, "GetConfig", &s); err != nil {
		return nil, err
	}
	return config.Parse([]byte(s))
}

// SetConfig sends raw JSON (validated by the daemon).
func (c *Client) SetConfig(ctx context.Context, cfgJSON []byte) error {
	return c.call(ctx, "SetConfig", nil, string(cfgJSON))
}

func (c *Client) SetEnabled(ctx context.Context, on bool) error {
	return c.call(ctx, "SetEnabled", nil, on)
}

func (c *Client) SetMode(ctx context.Context, m config.Mode) error {
	return c.call(ctx, "SetMode", nil, string(m))
}

func (c *Client) AddRule(ctx context.Context, r config.Rule) error {
	return c.call(ctx, "AddRule", nil, mustJSON(r))
}

func (c *Client) RemoveRule(ctx context.Context, t config.RuleType, value string) error {
	return c.call(ctx, "RemoveRule", nil, mustJSON(config.Rule{Type: t, Value: value}))
}

// RefreshGeoIP starts a download; watch Status().GeoIP for the result.
// Processes lists user-session processes (grouped by program) with their
// current placement.
func (c *Client) Processes(ctx context.Context) ([]appwatch.ProcInfo, error) {
	var s string
	if err := c.call(ctx, "ListProcesses", &s); err != nil {
		return nil, err
	}
	var out []appwatch.ProcInfo
	if err := json.Unmarshal([]byte(s), &out); err != nil {
		return nil, fmt.Errorf("decoding processes: %w", err)
	}
	return out, nil
}

// CanModify reports whether this user may change settings.
func (c *Client) CanModify(ctx context.Context) (bool, error) {
	call := c.obj.CallWithContext(ctx, Interface+".CanModify", 0)
	if call.Err != nil {
		return false, clientError(call.Err)
	}
	var ok bool
	return ok, call.Store(&ok)
}

func (c *Client) RefreshGeoIP(ctx context.Context) error {
	return c.call(ctx, "RefreshGeoIP", nil)
}

func (c *Client) Events(ctx context.Context, since uint64) ([]events.Event, error) {
	var evs []events.Event
	return evs, c.call(ctx, "GetEvents", &evs, since)
}

// Notification is one signal from the daemon. Exactly one field is set,
// except for daemon start/stop where only Owner changes.
type Notification struct {
	Status        *Status
	Event         *events.Event
	ConfigChanged bool
	Blocked       *Blocked
	// OwnerChanged: the daemon started (Running) or stopped.
	OwnerChanged bool
	Running      bool
}

// Watch delivers daemon signals until ctx is done. Subscribe before reading
// the initial state to avoid missing changes in between.
func (c *Client) Watch(ctx context.Context) (<-chan Notification, error) {
	opts := [][]dbus.MatchOption{
		{dbus.WithMatchInterface(Interface), dbus.WithMatchObjectPath(Path)},
		{dbus.WithMatchInterface("org.freedesktop.DBus"), dbus.WithMatchMember("NameOwnerChanged"), dbus.WithMatchArg(0, BusName)},
	}
	for _, o := range opts {
		if err := c.conn.AddMatchSignalContext(ctx, o...); err != nil {
			return nil, err
		}
	}
	raw := make(chan *dbus.Signal, 64)
	c.conn.Signal(raw)
	out := make(chan Notification, 64)
	go func() {
		defer close(out)
		defer func() {
			c.conn.RemoveSignal(raw)
			for _, o := range opts {
				_ = c.conn.RemoveMatchSignal(o...)
			}
		}()
		for {
			select {
			case <-ctx.Done():
				return
			case s, ok := <-raw:
				if !ok {
					return
				}
				n, ok := decodeSignal(s)
				if !ok {
					continue
				}
				select {
				case out <- n:
				case <-ctx.Done():
					return
				}
			}
		}
	}()
	return out, nil
}

func decodeSignal(s *dbus.Signal) (Notification, bool) {
	var n Notification
	str := func() string {
		if len(s.Body) > 0 {
			v, _ := s.Body[0].(string)
			return v
		}
		return ""
	}
	switch s.Name {
	case SignalStatusChanged:
		var st Status
		if json.Unmarshal([]byte(str()), &st) != nil {
			return n, false
		}
		n.Status = &st
	case SignalEvent:
		var e events.Event
		if json.Unmarshal([]byte(str()), &e) != nil {
			return n, false
		}
		n.Event = &e
	case SignalConfigChanged:
		n.ConfigChanged = true
	case SignalBlocked:
		var b Blocked
		if json.Unmarshal([]byte(str()), &b) != nil {
			return n, false
		}
		n.Blocked = &b
	case "org.freedesktop.DBus.NameOwnerChanged":
		if len(s.Body) != 3 {
			return n, false
		}
		name, _ := s.Body[0].(string)
		newOwner, _ := s.Body[2].(string)
		if name != BusName {
			return n, false
		}
		n.OwnerChanged, n.Running = true, newOwner != ""
	default:
		return n, false
	}
	return n, true
}
