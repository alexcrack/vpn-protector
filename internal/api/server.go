package api

import (
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"os/user"
	"slices"
	"strconv"

	"github.com/godbus/dbus/v5"
	"github.com/godbus/dbus/v5/introspect"

	"vpn-protector/internal/appwatch"
	"vpn-protector/internal/config"
	"vpn-protector/internal/events"
)

// Backend is what the daemon provides to the D-Bus layer.
type Backend interface {
	Status() Status
	Config() *config.Config
	// Update applies fn to a copy of the config, validates, applies and
	// persists it. who and what describe the change for the event log.
	Update(who, what string, fn func(*config.Config) error) error
	Events(since uint64) []events.Event
	// Processes lists user-session processes for the app picker.
	Processes() ([]appwatch.ProcInfo, error)
	// RefreshGeoIP starts a GeoIP download in the background; progress and
	// results are reported through events and StatusChanged.
	RefreshGeoIP() error
}

// Server exports the API object on a bus connection.
type Server struct {
	conn  *dbus.Conn
	b     Backend
	log   *slog.Logger
	allow Authorizer
}

// Authorizer decides whether a caller (by uid) may change settings.
type Authorizer func(uid uint32) bool

// GroupMember allows root and members of group (primary or supplementary,
// as listed in the user database: a new member needs no daemon restart,
// but the D-Bus policy only sees the group after a new login).
func GroupMember(group string) Authorizer {
	return func(uid uint32) bool {
		if uid == 0 {
			return true
		}
		g, err := user.LookupGroup(group)
		if err != nil {
			return false
		}
		u, err := user.LookupId(strconv.FormatUint(uint64(uid), 10))
		if err != nil {
			return false
		}
		if u.Gid == g.Gid {
			return true
		}
		ids, err := u.GroupIds()
		return err == nil && slices.Contains(ids, g.Gid)
	}
}

// ClaimError explains why the bus name could not be taken.
type ClaimError struct{ msg string }

func (e *ClaimError) Error() string { return e.msg }

// Claim requests the well-known name without queueing. It fails if another
// daemon instance owns it, or if the bus policy does not allow us to own it.
// Call it before touching the system: it is the single-instance guard.
func Claim(conn *dbus.Conn) error {
	reply, err := conn.RequestName(BusName, dbus.NameFlagDoNotQueue)
	if err != nil {
		var de dbus.Error
		if errors.As(err, &de) && de.Name == "org.freedesktop.DBus.Error.AccessDenied" {
			return &ClaimError{fmt.Sprintf("the D-Bus policy does not allow owning %s: install it with `make install-dbus-policy` (or run with --no-dbus)", BusName)}
		}
		return fmt.Errorf("requesting bus name %s: %w", BusName, err)
	}
	if reply != dbus.RequestNameReplyPrimaryOwner {
		return &ClaimError{fmt.Sprintf("%s is already owned: another vpn-protectord is running", BusName)}
	}
	return nil
}

// Export makes the API callable. The name must already be claimed. allow
// decides who may change settings (nil: root and the Group members); the
// D-Bus policy enforces the same, this is the second line.
func Export(conn *dbus.Conn, b Backend, log *slog.Logger, allow Authorizer) (*Server, error) {
	if allow == nil {
		allow = GroupMember(Group)
	}
	s := &Server{conn: conn, b: b, log: log, allow: allow}
	if err := conn.Export(methods{s}, Path, Interface); err != nil {
		return nil, err
	}
	if err := conn.Export(introspect.NewIntrospectable(node), Path, "org.freedesktop.DBus.Introspectable"); err != nil {
		return nil, err
	}
	return s, nil
}

func (s *Server) emit(name string, values ...any) {
	if err := s.conn.Emit(Path, name, values...); err != nil {
		s.log.Debug("emitting D-Bus signal", "signal", name, "err", err)
	}
}

// EmitStatus sends StatusChanged.
func (s *Server) EmitStatus(st Status) { s.emit(SignalStatusChanged, mustJSON(st)) }

// EmitEvent sends Event.
func (s *Server) EmitEvent(e events.Event) { s.emit(SignalEvent, mustJSON(e)) }

// EmitBlocked sends Blocked.
func (s *Server) EmitBlocked(r Blocked) { s.emit(SignalBlocked, mustJSON(r)) }

// EmitConfigChanged sends ConfigChanged.
func (s *Server) EmitConfigChanged() { s.emit(SignalConfigChanged) }

func mustJSON(v any) string {
	b, err := json.Marshal(v)
	if err != nil {
		panic(err) // payload types are JSON-safe
	}
	return string(b)
}

func toDBusError(err error) *dbus.Error {
	switch {
	case err == nil:
		return nil
	case errors.Is(err, ErrInvalid):
		return dbus.NewError(ErrNameInvalid, []any{err.Error()})
	case errors.Is(err, ErrNotImplemented):
		return dbus.NewError(ErrNameNotImplemented, []any{err.Error()})
	}
	return dbus.NewError(ErrNameFailed, []any{err.Error()})
}

func invalid(format string, a ...any) error {
	return fmt.Errorf("%w: %s", ErrInvalid, fmt.Sprintf(format, a...))
}

// methods holds the exported D-Bus methods (godbus exports every method of
// the value, so they live on their own type).
type methods struct{ s *Server }

func (m methods) uid(sender dbus.Sender) (uint32, error) {
	var uid uint32
	err := m.s.conn.BusObject().Call("org.freedesktop.DBus.GetConnectionUnixUser", 0, string(sender)).Store(&uid)
	return uid, err
}

// mayModify reports whether the caller may change settings.
func (m methods) mayModify(sender dbus.Sender) bool {
	uid, err := m.uid(sender)
	return err == nil && m.s.allow(uid)
}

// check returns AccessDenied unless the caller may change settings.
func (m methods) check(sender dbus.Sender) *dbus.Error {
	if m.mayModify(sender) {
		return nil
	}
	m.s.log.Warn("change refused: caller is not root or in the "+Group+" group", "by", m.who(sender))
	return dbus.NewError(ErrNameAccessDenied, []any{ErrAccessDenied.Error()})
}

func (m methods) CanModify(sender dbus.Sender) (bool, *dbus.Error) {
	return m.mayModify(sender), nil
}

// who describes the caller for the event log ("alex (uid 1000)").
func (m methods) who(sender dbus.Sender) string {
	uid, err := m.uid(sender)
	if err != nil {
		return string(sender)
	}
	id := strconv.FormatUint(uint64(uid), 10)
	if u, err := user.LookupId(id); err == nil {
		return u.Username + " (uid " + id + ")"
	}
	return "uid " + id
}

func (m methods) GetStatus() (string, *dbus.Error) {
	return mustJSON(m.s.b.Status()), nil
}

func (m methods) GetConfig() (string, *dbus.Error) {
	b, err := m.s.b.Config().Marshal()
	if err != nil {
		return "", toDBusError(err)
	}
	return string(b), nil
}

func (m methods) SetConfig(sender dbus.Sender, cfgJSON string) *dbus.Error {
	if err := m.check(sender); err != nil {
		return err
	}
	c, err := config.Parse([]byte(cfgJSON))
	if err != nil {
		return toDBusError(invalid("%v", err))
	}
	return toDBusError(m.s.b.Update(m.who(sender), "replaced the configuration", func(cur *config.Config) error {
		*cur = *c
		return nil
	}))
}

func (m methods) SetEnabled(sender dbus.Sender, on bool) *dbus.Error {
	if err := m.check(sender); err != nil {
		return err
	}
	what := "disabled rerouting"
	if on {
		what = "enabled rerouting"
	}
	return toDBusError(m.s.b.Update(m.who(sender), what, func(c *config.Config) error {
		c.Enabled = on
		return nil
	}))
}

func (m methods) SetMode(sender dbus.Sender, mode string) *dbus.Error {
	if err := m.check(sender); err != nil {
		return err
	}
	md := config.Mode(mode)
	if md != config.ModeVPNDefault && md != config.ModeDirectDefault {
		return toDBusError(invalid("mode must be %q or %q, not %q", config.ModeVPNDefault, config.ModeDirectDefault, mode))
	}
	return toDBusError(m.s.b.Update(m.who(sender), "set mode "+mode, func(c *config.Config) error {
		c.Mode = md
		return nil
	}))
}

// decodeRule parses a rule object; Enabled defaults to true.
func decodeRule(s string) (config.Rule, error) {
	r := config.Rule{Enabled: true}
	if err := json.Unmarshal([]byte(s), &r); err != nil {
		return r, invalid("rule: %v", err)
	}
	if err := r.Normalize(); err != nil {
		return r, invalid("%v", err)
	}
	return r, nil
}

func (m methods) AddRule(sender dbus.Sender, ruleJSON string) *dbus.Error {
	if err := m.check(sender); err != nil {
		return err
	}
	r, err := decodeRule(ruleJSON)
	if err != nil {
		return toDBusError(err)
	}
	return toDBusError(m.s.b.Update(m.who(sender), fmt.Sprintf("set rule %s → %s", r.Key(), r.Action), func(c *config.Config) error {
		_, err := c.UpsertRule(r)
		return err
	}))
}

func (m methods) RemoveRule(sender dbus.Sender, ruleJSON string) *dbus.Error {
	if err := m.check(sender); err != nil {
		return err
	}
	var r config.Rule
	if err := json.Unmarshal([]byte(ruleJSON), &r); err != nil {
		return toDBusError(invalid("rule: %v", err))
	}
	return toDBusError(m.s.b.Update(m.who(sender), fmt.Sprintf("removed rule %s:%s", r.Type, r.Value), func(c *config.Config) error {
		ok, err := c.RemoveRule(r.Type, r.Value)
		if err != nil {
			return invalid("%v", err)
		}
		if !ok {
			return invalid("no rule %s:%s", r.Type, r.Value)
		}
		return nil
	}))
}

func (m methods) ListProcesses() (string, *dbus.Error) {
	ps, err := m.s.b.Processes()
	if err != nil {
		return "", toDBusError(err)
	}
	return mustJSON(ps), nil
}

func (m methods) GetEvents(since uint64) (string, *dbus.Error) {
	return mustJSON(m.s.b.Events(since)), nil
}

func (m methods) RefreshGeoIP(sender dbus.Sender) *dbus.Error {
	if err := m.check(sender); err != nil {
		return err
	}
	m.s.log.Info("GeoIP refresh requested", "by", m.who(sender))
	return toDBusError(m.s.b.RefreshGeoIP())
}

func in(name, typ string) introspect.Arg {
	return introspect.Arg{Name: name, Type: typ, Direction: "in"}
}
func out(name, typ string) introspect.Arg {
	return introspect.Arg{Name: name, Type: typ, Direction: "out"}
}

var node = &introspect.Node{
	Name: string(Path),
	Interfaces: []introspect.Interface{
		introspect.IntrospectData,
		{
			Name: Interface,
			Methods: []introspect.Method{
				{Name: "GetStatus", Args: []introspect.Arg{out("status_json", "s")}},
				{Name: "GetConfig", Args: []introspect.Arg{out("config_json", "s")}},
				{Name: "SetConfig", Args: []introspect.Arg{in("config_json", "s")}},
				{Name: "SetEnabled", Args: []introspect.Arg{in("enabled", "b")}},
				{Name: "SetMode", Args: []introspect.Arg{in("mode", "s")}},
				{Name: "AddRule", Args: []introspect.Arg{in("rule_json", "s")}},
				{Name: "RemoveRule", Args: []introspect.Arg{in("rule_json", "s")}},
				{Name: "ListProcesses", Args: []introspect.Arg{out("processes_json", "s")}},
				{Name: "GetEvents", Args: []introspect.Arg{in("since_id", "t"), out("events_json", "s")}},
				{Name: "RefreshGeoIP"},
				{Name: "CanModify", Args: []introspect.Arg{out("allowed", "b")}},
			},
			Signals: []introspect.Signal{
				{Name: "StatusChanged", Args: []introspect.Arg{{Name: "status_json", Type: "s"}}},
				{Name: "Event", Args: []introspect.Arg{{Name: "event_json", Type: "s"}}},
				{Name: "ConfigChanged"},
				{Name: "Blocked", Args: []introspect.Arg{{Name: "report_json", Type: "s"}}},
			},
		},
	},
}
