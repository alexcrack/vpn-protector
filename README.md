<p align="center">
  <img src="tray/icons/vpn-protector.svg" width="112" height="112" alt="VPN Protector logo">
</p>

<h1 align="center">VPN Protector</h1>

<p align="center">
  <b>Split tunnelling and a per-app kill switch for Linux desktops,<br>
  working alongside the VPN client you already use.</b>
</p>

<p align="center">
  <a href="https://github.com/alexcrack/vpn-protector/actions/workflows/ci.yml"><img src="https://github.com/alexcrack/vpn-protector/actions/workflows/ci.yml/badge.svg?branch=master" alt="CI"></a>
  <a href="https://github.com/alexcrack/vpn-protector/releases"><img src="https://img.shields.io/github/v/release/alexcrack/vpn-protector?include_prereleases&sort=semver&label=release" alt="Latest release"></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-GPL--3.0--or--later-blue" alt="License: GPL-3.0-or-later"></a>
  <img src="https://img.shields.io/badge/Ubuntu%20%2F%20Kubuntu-26.04-E95420?logo=ubuntu&logoColor=white" alt="Ubuntu / Kubuntu 26.04">
  <img src="https://img.shields.io/github/go-mod/go-version/alexcrack/vpn-protector?logo=go&logoColor=white" alt="Go version">
  <img src="https://img.shields.io/badge/Qt-6-41CD52?logo=qt&logoColor=white" alt="Qt 6">
</p>

<p align="center">
  <a href="#install">Install</a> ·
  <a href="#screenshots">Screenshots</a> ·
  <a href="#features">Features</a> ·
  <a href="docs/troubleshooting.md">Troubleshooting</a> ·
  <a href="#building">Building</a>
</p>

<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/images/status-dark.png">
    <img src="docs/images/status-light.png" width="760" alt="The VPN Protector window: status page">
  </picture>
</p>

VPN Protector decides, in the kernel, which traffic leaves through the VPN and which goes
directly through your physical connection. It works **alongside** native VPN clients
(Outline, WireGuard, OpenVPN / NetworkManager VPNs, Tailscale exit nodes) and never
touches VPN keys or configs.

> [!NOTE]
> **Pre-alpha (0.8).** The daemon detects VPN and uplink state, runs the DNS proxy,
> enforces domain, CIDR, country and app rules and modes in the kernel (nftables, policy
> routing, cgroups), reports kill-switch blocks, and is controlled over D-Bus by
> `vpn-protectorctl` and the tray app. Packaged for Ubuntu / Kubuntu 26.04 (amd64).
> Design: [docs/PLAN.md](docs/PLAN.md).

## Install

Download `vpn-protector_*.deb` and `vpn-protector-tray_*.deb` from the latest
[release](https://github.com/alexcrack/vpn-protector/releases) (check them against
`SHA256SUMS`) and install both:

```sh
sudo apt install ./vpn-protector_*.deb ./vpn-protector-tray_*.deb
```

- The daemon starts right away and at every boot (`vpn-protectord.service`). It takes
  over system DNS through systemd-resolved and restores it when it stops.
- You are added to the `vpn-protector` group, which may change settings. **Log out and
  back in** for that to take effect. Other users join with
  `sudo adduser <user> vpn-protector`; everyone can see the status.
- The tray app starts at your next login; start it now from the menu (VPN Protector).
- Out of the box: VPN by default, with `.by`, `.ru`, `youtube.com` and a few others
  direct. Change it in the tray's Rules and Settings or with `vpn-protectorctl`.

**Upgrade:** install the newer `.deb`s the same way; the daemon restarts and keeps your
settings (`/etc/vpn-protector/config.json`).

**Uninstall:** `sudo apt remove vpn-protector vpn-protector-tray` stops the daemon, which
restores DNS and routing. `sudo apt purge vpn-protector` also deletes the settings and
the GeoIP cache.

Problems? See [docs/troubleshooting.md](docs/troubleshooting.md) and
`man vpn-protectord`, `man vpn-protectorctl`.

## Screenshots

<table>
  <tr>
    <th></th>
    <th>Light</th>
    <th>Dark</th>
  </tr>
  <tr>
    <td><b>Status</b></td>
    <td><img src="docs/images/status-light.png" width="400" alt="Status page, light theme"></td>
    <td><img src="docs/images/status-dark.png" width="400" alt="Status page, dark theme"></td>
  </tr>
  <tr>
    <td><b>Rules</b></td>
    <td><img src="docs/images/rules-light.png" width="400" alt="Rules page, light theme"></td>
    <td><img src="docs/images/rules-dark.png" width="400" alt="Rules page, dark theme"></td>
  </tr>
  <tr>
    <td><b>Settings</b></td>
    <td><img src="docs/images/settings-light.png" width="400" alt="Settings page, light theme"></td>
    <td><img src="docs/images/settings-dark.png" width="400" alt="Settings page, dark theme"></td>
  </tr>
  <tr>
    <td><b>Log</b></td>
    <td><img src="docs/images/log-light.png" width="400" alt="Log page, light theme"></td>
    <td><img src="docs/images/log-dark.png" width="400" alt="Log page, dark theme"></td>
  </tr>
</table>

The window follows the desktop's colour scheme.

## Features

- **Two modes:**
  - **vpn-default:** everything goes through the VPN, and listed traffic goes direct.
  - **direct-default:** everything goes direct, and listed traffic goes through the VPN.
- **Rules by domain, IP/CIDR, country or app.**
  - Domains match by suffix: `ru` covers every `*.ru` host.
  - Countries come from official RIR registry data, refreshed weekly.
  - Apps are detected automatically and placed in their own cgroup.
- **VPN-only apps (kill switch):** a protected app can only send traffic through a VPN
  interface, optionally plus the LAN. If the VPN is down, its traffic is dropped.
- **VPN-only destinations:** these are never sent outside the VPN.
- **Live VPN status:** state comes from NetworkManager (D-Bus) and rtnetlink.
- **KDE tray app (Qt6):** status, rules, app picker, settings, live log and
  notifications.
- **CLI:** `vpn-protectorctl`.
- **No runtime shell-outs:** the daemon uses nftables and routing over Netlink, and
  systemd-resolved and NetworkManager over D-Bus.
- **Encrypted upstream DNS:** DoH or DoT, with plain DNS as an option.

## Components

| Binary | Language | Runs as |
|---|---|---|
| `vpn-protectord` | Go | root with limited capabilities (systemd service) |
| `vpn-protectorctl` | Go | user |
| `vpn-protector-tray` | C++ / QML (Qt 6) | user (desktop session, autostart) |

They talk over the system D-Bus as `org.local.VpnProtector`.

## Building

To build the packages yourself (Kubuntu / Ubuntu 26.04 with the build dependencies from
`debian/control`, e.g. `sudo apt build-dep ./` or `mk-build-deps -i debian/control`):

```sh
make deb              # .debs into build/deb, checked with lintian if installed
make deb SNAPSHOT=1   # same, versioned 0.8.0~git<date>.<sha>
```

CI checks every push and pull request; pushes to master also build snapshot `.deb`s
(workflow artifacts), and a `vX.Y.Z` tag that matches `debian/changelog` publishes a
GitHub Release.

### Development

Requirements: Go ≥ 1.26; for the tray app Qt ≥ 6.8 (Base, DBus, Svg, Declarative,
Quick Controls 2, Shapes), CMake ≥ 3.21 and Ninja
(`sudo apt install qt6-base-dev qt6-declarative-dev qt6-svg-dev qml6-module-qtquick-shapes
qml6-module-qtquick-dialogs cmake ninja-build`).

```sh
make            # gofmt check, go vet, unit tests, build into ./bin
make test-race  # unit tests with the race detector
make tray-test  # build the tray app into tray/build and run its tests
```

Useful daemon flags available now (none of them need root or change anything):

```sh
./bin/vpn-protectord --print-default-config > config.json
./bin/vpn-protectord --config config.json --check-config

./bin/vpn-protectord --dry-run                  # VPN / uplink / egress status
./bin/vpn-protectord --dry-run --watch          # print again on every network change
./bin/vpn-protectord --dry-run --json           # machine-readable status
./bin/vpn-protectord --dry-run --dump-snapshot  # raw links/routes/NM state for bug reports
./bin/vpn-protectord --dry-run --ruleset        # nftables ruleset that would be installed
```

`--dry-run` reads `/etc/vpn-protector/config.json` if it exists, and uses the
defaults otherwise (`--config` points it elsewhere).

Root-only integration tests build a throw-away lab of three network namespaces. One
namespace hosts the code under test; the other two stand in for the ISP and the VPN
server. Your own network is not touched:

```sh
make test-integration                # builds as you, runs the test binary with sudo
make test-integration RUN=TestAppRules
```

#### Running the tray app

```sh
sudo adduser $USER vpn-protector   # once (log out and in again): allows changing settings
make tray && tray/build/app/vpn-protector-tray
```

Everyone can see the status; members of the `vpn-protector` group (and root) can change
rules and settings. Left click on the tray icon opens the window; a second start raises
the running instance. `--hidden` starts in the tray only (autostart uses it).

#### Running the daemon (manual test)

The daemon takes over system DNS while it runs: it points systemd-resolved at its
proxy. Ctrl-C restores everything. The D-Bus API needs the bus policy installed once
(`make uninstall-dbus-policy` removes it). Without the policy, run the daemon with
`--no-dbus` instead.

```sh
make install-dbus-policy
./bin/vpn-protectord --print-default-config > /tmp/vp.json
sudo ./bin/vpn-protectord --config /tmp/vp.json --log-level debug
```

In another terminal, send `ipinfo.io` directly and compare it with a VPN-routed IP echo
service:

```sh
./bin/vpn-protectorctl status
./bin/vpn-protectorctl add domain ipinfo.io direct --comment "test"
./bin/vpn-protectorctl log -f &          # live events
resolvectl status vpnprot0               # DNS server 192.0.0.8:5300, domain ~.
./bin/vpn-protectorctl add country BY direct   # first country rule: GeoIP downloads (~45 MB)
./bin/vpn-protectorctl geoip             # data age, sources, prefixes per country
curl -s https://ipinfo.io/ip; echo       # your ISP address (direct)
curl -s https://api.ipify.org; echo      # the VPN exit address
sudo nft list set inet vpn_protector dst_direct4   # learned addresses
sudo nft list table inet vpn_protector             # whole ruleset
```

App rules:

```sh
./bin/vpn-protectorctl apps firefox      # running programs, app IDs, current routing
./bin/vpn-protectorctl add app desktop:firefox_work vpn   # a KDE menu app, all its processes
./bin/vpn-protectorctl add app curl vpn  # by program name (or /path, or script:x.py)
curl -s https://ipinfo.io/ip; echo       # now the VPN address, despite the domain rule
cat /proc/self/cgroup                    # a shell isn't moved; `cat` with a rule would be
systemd-cgls --user-unit app.slice       # vpnprot-vpn / vpnprot-direct children
```

Browsers with built-in "Secure DNS" (DoH) bypass the system resolver. Turn it off,
otherwise domain rules don't apply to them.

The daemon hooks into systemd-resolved through a dummy interface, `vpnprot0`
(192.0.0.8). resolved uses it as the DNS server for everything (`~.`), the way VPN
clients set up DNS. Changes made with `vpn-protectorctl` are validated, applied, then
saved to the config file in canonical form (if saving fails, the change is undone).
`SIGHUP` re-reads a hand-edited file. Either way, already learned addresses are
reclassified immediately.

If the daemon was killed with `SIGKILL`, it cleans up the leftovers on its next start.
Until then DNS points at the dead proxy: this is fail-closed by design, and under
systemd the daemon restarts within a second. Manual cleanup:

```sh
sudo ip link del vpnprot0                 # resolved forgets the DNS settings with it
sudo nft delete table inet vpn_protector
sudo ip rule flush protocol 186; sudo ip -6 rule flush protocol 186
sudo ip route flush table 100;   sudo ip -6 route flush table 100
```

Child cgroups (`…/vpnprot-direct`, `…/vpnprot-vpn`) left by a killed daemon are harmless
labels; the next start takes them over and cleans them up.

If you ran a version before the dummy link, its `/run/systemd/resolved.conf.d` drop-in
is removed on the next start. Its global `~.` domain stays until
`sudo systemctl restart systemd-resolved`.

## Configuration

The config lives in `/etc/vpn-protector/config.json`, written atomically by the
daemon. Example rules:

```json
{
  "mode": "vpn-default",
  "rules": [
    { "type": "domain",  "value": "youtube.com",      "action": "direct", "enabled": true },
    { "type": "domain",  "value": "vk.ru",            "action": "vpn",    "enabled": true },
    { "type": "country", "value": "BY",               "action": "direct", "enabled": true },
    { "type": "cidr",    "value": "203.0.113.0/24",   "action": "direct", "enabled": true },
    { "type": "app",     "value": "telegram-desktop", "action": "vpn",    "enabled": true }
  ]
}
```

App rules match a program name (`telegram-desktop`), an executable path
(`/opt/foo/bin/foo`), a desktop app (`desktop:org.telegram.desktop`: everything started
as that app from the menu) or a script run by an interpreter (`script:myapp.py`). They
apply to processes in user sessions only, never to system services. A matching process
is put into a child cgroup of its own systemd unit: a label for the firewall, with no
resource limits or sandboxing. Its child processes follow it. When a running app becomes
VPN-only, its open connections are closed once, so that it reconnects through the VPN.

Precedence, highest first:

1. never-touch destinations (LAN, loopback, CGNAT, …)
2. VPN-only apps
3. direct apps
4. VPN-only destinations
5. direct destinations
6. the mode default

Full details are in [docs/PLAN.md §4](docs/PLAN.md).

## Known limitations

- **Browser DNS-over-HTTPS** ("Secure DNS" in Firefox and Chrome) bypasses the system
  resolver, so domain rules don't apply to those browsers. Turn it off in the browser
  settings. CIDR, country and app rules still apply.
- Apps are detected as they start, but placing them takes about 2 ms (up to 10 ms),
  so traffic sent in that window can slip past their rules (apps rarely send anything that early).
- App rules protect you from mistakes, not from yourself: a user can move their own
  process out of its labeled cgroup (the next rescan, within 30 s, moves it back).

## Layout

```
cmd/vpn-protectord     daemon
cmd/vpn-protectorctl   CLI
internal/config        config schema, validation, atomic persistence
internal/rules         domain matcher, compiled rule set, precedence (Decide)
internal/vpnstate      VPN / uplink / egress detection from a snapshot (pure logic)
internal/netwatch      snapshot collection (rtnetlink, NetworkManager D-Bus), change watcher
internal/firewall      nftables table: classification, guard, masquerade (+ interpreter test)
internal/routing       policy rules, table 100, rp_filter
internal/dnsproxy      DNS proxy, DoH/DoT/plain upstream pools
internal/learn         DNS-learned addresses: lifetime, reclassification
internal/appwatch      app rules: process events, cgroup placement, socket closing
internal/geoip         RIR statistics: download, MD5 check, cache, parsing
internal/resolved      systemd-resolved: proxy link (vpnprot0), "~." guard
internal/events        event history (GetEvents, live log)
internal/api           D-Bus API: names, payloads, server, client
internal/daemon        wiring: apply, watch, reload, D-Bus backend, cleanup
internal/blocked       kill-switch block reports: NFLOG, sock_diag, cgroup paths
dist/dbus              system bus policy
dist/systemd           systemd service (hardened, bounded capabilities)
dist/man               man pages
debian/                Debian packaging (vpn-protector, vpn-protector-tray)
.github/workflows      CI, package builds, releases
tray/VpnProtector      tray app: C++ models + QML views (QML module VpnProtector)
tray/app               tray app executable (single instance, tray icon)
tray/tests             Qt Test: policy, models, QML load
test/integration       root-only tests in network namespaces
internal/buildinfo     version stamping
docs/PLAN.md           design and milestones
docs/images            screenshots
```

## License

GPL-3.0-or-later. See [LICENSE](LICENSE).
