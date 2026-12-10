// Package appwatch applies app rules (docs/PLAN.md §5.4): it watches process
// starts (netlink process connector, plus /proc scans), and labels matching
// processes for the firewall by placing them into a child cgroup of their
// own systemd unit, or — for desktop:<id> rules — by labeling the unit's
// cgroup itself.
package appwatch

import (
	"path"
	"slices"
	"strings"

	"vpn-protector/internal/config"
	"vpn-protector/internal/rules"
)

// Proc is what matching needs to know about a process.
type Proc struct {
	PID, PPID int
	UID       uint32
	Exe       string   // /proc/PID/exe target, " (deleted)" stripped
	Comm      string   // /proc/PID/comm
	Args      []string // /proc/PID/cmdline
	Cgroup    string   // cgroup v2 path, e.g. /user.slice/…/app-x.scope
}

// Matcher evaluates app rules.
type Matcher struct {
	names    map[string]rules.Verdict // exe base name or comm
	paths    map[string]rules.Verdict // absolute exe path
	scripts  map[string]rules.Verdict // script base name
	sPaths   map[string]rules.Verdict // absolute script path
	desktops map[string]rules.Verdict // desktop app ID
}

// NewMatcher builds a matcher from compiled rules (Set.Apps).
func NewMatcher(apps map[rules.Verdict][]string) *Matcher {
	m := &Matcher{
		names: map[string]rules.Verdict{}, paths: map[string]rules.Verdict{},
		scripts: map[string]rules.Verdict{}, sPaths: map[string]rules.Verdict{},
		desktops: map[string]rules.Verdict{},
	}
	put := func(mp map[string]rules.Verdict, k string, v rules.Verdict) {
		mp[k] = Combine(mp[k], v)
	}
	for v, list := range apps {
		for _, a := range list {
			switch {
			case strings.HasPrefix(a, config.AppDesktopPrefix):
				put(m.desktops, strings.TrimPrefix(a, config.AppDesktopPrefix), v)
			case strings.HasPrefix(a, config.AppScriptPrefix):
				s := strings.TrimPrefix(a, config.AppScriptPrefix)
				if strings.HasPrefix(s, "/") {
					put(m.sPaths, s, v)
				} else {
					put(m.scripts, s, v)
				}
			case strings.HasPrefix(a, "/"):
				put(m.paths, a, v)
			default:
				put(m.names, a, v)
			}
		}
	}
	return m
}

// Empty reports whether there are no app rules at all.
func (m *Matcher) Empty() bool {
	return len(m.names)+len(m.paths)+len(m.scripts)+len(m.sPaths)+len(m.desktops) == 0
}

// Combine: VPN wins over direct, direct over none.
func Combine(a, b rules.Verdict) rules.Verdict {
	if a == rules.VPN || b == rules.VPN {
		return rules.VPN
	}
	if a == rules.Direct || b == rules.Direct {
		return rules.Direct
	}
	return rules.None
}

// commLen is the kernel's TASK_COMM_LEN - 1.
const commLen = 15

// Match returns the verdict of the process's own exe/comm/script rules
// (desktop rules are matched per unit, see MatchUnit).
func (m *Matcher) Match(p Proc) rules.Verdict {
	v := rules.None
	if p.Exe != "" {
		v = Combine(v, m.paths[p.Exe])
		v = Combine(v, m.names[path.Base(p.Exe)])
	}
	if p.Comm != "" {
		for name, nv := range m.names {
			// comm is truncated to 15 bytes.
			if name == p.Comm || (len(name) > commLen && name[:commLen] == p.Comm) {
				v = Combine(v, nv)
			}
		}
	}
	if len(m.scripts)+len(m.sPaths) > 0 {
		if s := ScriptArg(p.Args); s != "" {
			v = Combine(v, m.sPaths[s])
			v = Combine(v, m.scripts[path.Base(s)])
		}
	}
	return v
}

// RulesFor returns the app rule values (as written in the config) that give
// p the verdict v: what a block report names as the cause. Desktop rules
// are not included (see MatchUnit).
func (m *Matcher) RulesFor(p Proc, v rules.Verdict) []string {
	var out []string
	add := func(mp map[string]rules.Verdict, k, value string) {
		if k != "" && mp[k] == v && !slices.Contains(out, value) {
			out = append(out, value)
		}
	}
	if p.Exe != "" {
		add(m.paths, p.Exe, p.Exe)
		add(m.names, path.Base(p.Exe), path.Base(p.Exe))
	}
	if p.Comm != "" {
		for name := range m.names {
			if name == p.Comm || (len(name) > commLen && name[:commLen] == p.Comm) {
				add(m.names, name, name)
			}
		}
	}
	if s := ScriptArg(p.Args); s != "" && len(m.scripts)+len(m.sPaths) > 0 {
		add(m.sPaths, s, config.AppScriptPrefix+s)
		add(m.scripts, path.Base(s), config.AppScriptPrefix+path.Base(s))
	}
	slices.Sort(out)
	return out
}

// Has reports whether the rule value (as in the config) still gives
// verdict v.
func (m *Matcher) Has(value string, v rules.Verdict) bool {
	switch {
	case strings.HasPrefix(value, config.AppDesktopPrefix):
		return m.desktops[strings.TrimPrefix(value, config.AppDesktopPrefix)] == v
	case strings.HasPrefix(value, config.AppScriptPrefix+"/"):
		return m.sPaths[strings.TrimPrefix(value, config.AppScriptPrefix)] == v
	case strings.HasPrefix(value, config.AppScriptPrefix):
		return m.scripts[strings.TrimPrefix(value, config.AppScriptPrefix)] == v
	case strings.HasPrefix(value, "/"):
		return m.paths[value] == v
	}
	return m.names[value] == v
}

// MatchUnit returns the verdict for a desktop app ID.
func (m *Matcher) MatchUnit(appID string) rules.Verdict {
	if appID == "" {
		return rules.None
	}
	return m.desktops[appID]
}

// optsWithValue are interpreter options whose value is a separate argument
// (so it is not mistaken for the script).
var optsWithValue = map[string]bool{
	"-c": false,                        // python -c CODE: no script; handled below
	"-W": true, "-X": true, "-Q": true, // python
	"-r": true, "--require": true, "--import": true, "--loader": true, // node
	"-cp": true, "-classpath": true, "--class-path": true, "-p": true, "--module-path": true, // java
	"-I": true, "-e": false, // perl/ruby: -e CODE has no script
}

// ScriptArg returns the script an interpreter runs: the first argument
// after argv[0] that is not an option ("python3 -u x.py" → "x.py",
// "python3 -m pkg" → "pkg", "java -jar app.jar" → "app.jar"). Inline code
// (-c / -e) has no script.
func ScriptArg(args []string) string {
	for i := 1; i < len(args); i++ {
		a := args[i]
		switch {
		case a == "-c" || a == "-e":
			return ""
		case a == "-m" || a == "-jar":
			if i+1 < len(args) {
				return args[i+1]
			}
			return ""
		case a == "--":
			if i+1 < len(args) {
				return args[i+1]
			}
			return ""
		case strings.HasPrefix(a, "-"):
			if optsWithValue[a] {
				i++
			}
		default:
			return a
		}
	}
	return ""
}

// Unit is the systemd unit a process belongs to, from its cgroup path.
type Unit struct {
	Dir   string // cgroup path of the unit, e.g. /user.slice/…/app-x.scope
	AppID string // desktop app ID, "" if the unit is not an app-* unit
}

// UnitOf finds the innermost app-*.scope/.service unit in a cgroup path
// (falling back to the innermost .scope/.service), ignoring our own
// vpnprot-* children. ok is false when the process is not in a unit.
func UnitOf(cgroup string) (Unit, bool) {
	parts := strings.Split(strings.Trim(cgroup, "/"), "/")
	for len(parts) > 0 && IsChild(parts[len(parts)-1]) {
		parts = parts[:len(parts)-1]
	}
	fallback := -1
	for i := len(parts) - 1; i >= 0; i-- {
		p := parts[i]
		if !strings.HasSuffix(p, ".scope") && !strings.HasSuffix(p, ".service") {
			continue
		}
		if id, ok := ParseAppUnit(p); ok {
			return Unit{Dir: "/" + strings.Join(parts[:i+1], "/"), AppID: id}, true
		}
		if fallback < 0 {
			fallback = i
		}
	}
	if fallback >= 0 {
		return Unit{Dir: "/" + strings.Join(parts[:fallback+1], "/")}, true
	}
	return Unit{}, false
}

// ParseAppUnit extracts the application ID from an XDG app unit name
// (systemd.io/DESKTOP_ENVIRONMENTS):
//
//	app[-<launcher>]-<ApplicationID>[@<RANDOM>].service
//	app[-<launcher>]-<ApplicationID>-<RANDOM>.scope
//
// "-" inside the ID is escaped as \x2d.
func ParseAppUnit(name string) (string, bool) {
	body, ok := strings.CutPrefix(name, "app-")
	if !ok {
		return "", false
	}
	switch {
	case strings.HasSuffix(body, ".service"):
		body = strings.TrimSuffix(body, ".service")
		if i := strings.IndexByte(body, '@'); i >= 0 {
			body = body[:i]
		}
	case strings.HasSuffix(body, ".scope"):
		body = strings.TrimSuffix(body, ".scope")
		i := strings.LastIndexByte(body, '-')
		if i < 0 {
			return "", false
		}
		body = body[:i]
	default:
		return "", false
	}
	// Unescaped dashes separate the optional launcher from the ID.
	if i := strings.LastIndexByte(body, '-'); i >= 0 {
		body = body[i+1:]
	}
	id := strings.ReplaceAll(body, `\x2d`, "-")
	return id, id != ""
}
