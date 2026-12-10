package appwatch

import (
	"testing"

	"vpn-protector/internal/rules"
)

func TestParseAppUnit(t *testing.T) {
	// Unit names seen on the dev machine plus spec examples.
	for name, want := range map[string]string{
		`app-org.kde.yakuake-14322.scope`:                                                  "org.kde.yakuake",
		`app-FFPWA\x2d01J7MYQMDXGT2E0X9746T4MBSD@f4ef698c081c49b8a62b89b52d1c76f7.service`: "FFPWA-01J7MYQMDXGT2E0X9746T4MBSD",
		`app-firefox_private@c95c3ec020b147c7b0657417d4205e04.service`:                     "firefox_private",
		`app-org.keepassxc.KeePassXC@autostart.service`:                                    "org.keepassxc.KeePassXC",
		`app-geoclue\x2ddemo\x2dagent@autostart.service`:                                   "geoclue-demo-agent",
		`app-org.qt\x2dproject.qtcreator@f400876a5c8b4a0c82db9e516a3a79fd.service`:         "org.qt-project.qtcreator",
		`app-flatpak-org.telegram.desktop-12345.scope`:                                     "org.telegram.desktop",
		`app-gnome-org.gnome.Terminal-4711.scope`:                                          "org.gnome.Terminal",
		`app-Viber@autostart.service`:                                                      "Viber",
	} {
		if got, ok := ParseAppUnit(name); !ok || got != want {
			t.Errorf("ParseAppUnit(%s) = %q %v, want %q", name, got, ok, want)
		}
	}
	for _, bad := range []string{"session-3.scope", "app.slice", "app-.scope", "dbus.service"} {
		if id, ok := ParseAppUnit(bad); ok {
			t.Errorf("ParseAppUnit(%s) = %q, want no match", bad, id)
		}
	}
}

func TestUnitOf(t *testing.T) {
	const base = "/user.slice/user-1000.slice/user@1000.service/app.slice"
	for cg, want := range map[string]Unit{
		base + "/app-org.kde.yakuake-14322.scope/tab(42419).scope":                        {base + "/app-org.kde.yakuake-14322.scope", "org.kde.yakuake"},
		base + "/app-org.kde.yakuake-14322.scope/tab(42419).scope/vpnprot-vpn":            {base + "/app-org.kde.yakuake-14322.scope", "org.kde.yakuake"},
		base + "/app-Viber@autostart.service/vpnprot-other.scope":                         {base + "/app-Viber@autostart.service", "Viber"},
		base + "/app-Viber@autostart.service/vpnprot-direct":                              {base + "/app-Viber@autostart.service", "Viber"},
		"/user.slice/user-1000.slice/session-3.scope":                                     {"/user.slice/user-1000.slice/session-3.scope", ""},
		"/user.slice/user-1000.slice/user@1000.service/session.slice/plasmashell.service": {"/user.slice/user-1000.slice/user@1000.service/session.slice/plasmashell.service", ""},
	} {
		if got, ok := UnitOf(cg); !ok || got != want {
			t.Errorf("UnitOf(%s) = %+v %v, want %+v", cg, got, ok, want)
		}
	}
	if _, ok := UnitOf("/user.slice/user-1000.slice"); ok {
		t.Error("slice is not a unit")
	}
}

func TestScriptArg(t *testing.T) {
	for _, c := range []struct {
		args []string
		want string
	}{
		{[]string{"/usr/bin/python3", "-m", "proton.vpn.daemon"}, "proton.vpn.daemon"},
		{[]string{"/usr/bin/python3", "/usr/share/unattended-upgrades/unattended-upgrade-shutdown", "--wait-for-signal"}, "/usr/share/unattended-upgrades/unattended-upgrade-shutdown"},
		{[]string{"node", "/usr/local/bin/azurite-blob", "--blobHost", "0.0.0.0"}, "/usr/local/bin/azurite-blob"},
		{[]string{"python3", "-u", "-W", "ignore", "app.py"}, "app.py"},
		{[]string{"java", "-Xmx1g", "-jar", "tool.jar", "x"}, "tool.jar"},
		{[]string{"node", "--require", "dotenv/config", "server.js"}, "server.js"},
		{[]string{"python3", "-c", "print(1)"}, ""},
		{[]string{"python3"}, ""},
	} {
		if got := ScriptArg(c.args); got != c.want {
			t.Errorf("ScriptArg(%q) = %q, want %q", c.args, got, c.want)
		}
	}
}

func TestMatch(t *testing.T) {
	m := NewMatcher(map[rules.Verdict][]string{
		rules.Direct: {"telegram-desktop", "/opt/viber/Viber", "script:azurite-blob", "desktop:org.kde.yakuake", "averyveryverylongname"},
		rules.VPN:    {"script:/opt/secret/run.py", "Viber", "desktop:org.telegram.desktop"},
	})
	for _, c := range []struct {
		name string
		p    Proc
		want rules.Verdict
	}{
		{"exe name", Proc{Exe: "/usr/bin/telegram-desktop", Comm: "telegram-deskto"}, rules.Direct},
		{"comm only (exe unreadable)", Proc{Comm: "telegram-deskto"}, rules.Direct},
		{"long comm truncated", Proc{Exe: "/x/y", Comm: "averyveryverylo"}, rules.Direct},
		{"path direct + name vpn: VPN wins", Proc{Exe: "/opt/viber/Viber"}, rules.VPN},
		{"script name", Proc{Exe: "/usr/bin/node", Args: []string{"node", "/usr/local/bin/azurite-blob"}}, rules.Direct},
		{"script path", Proc{Exe: "/usr/bin/python3.13", Args: []string{"python3", "/opt/secret/run.py"}}, rules.VPN},
		{"other script", Proc{Exe: "/usr/bin/python3.13", Args: []string{"python3", "/opt/other/run.py"}}, rules.None},
		{"no match", Proc{Exe: "/usr/bin/bash", Comm: "bash"}, rules.None},
	} {
		if got := m.Match(c.p); got != c.want {
			t.Errorf("%s: %v, want %v", c.name, got, c.want)
		}
	}
	if m.MatchUnit("org.kde.yakuake") != rules.Direct || m.MatchUnit("org.telegram.desktop") != rules.VPN || m.MatchUnit("") != rules.None {
		t.Error("MatchUnit")
	}
	if !NewMatcher(nil).Empty() || m.Empty() {
		t.Error("Empty")
	}
}
