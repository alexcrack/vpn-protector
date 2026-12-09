# vpn-protector — Design Plan

Status: **draft for review** · Target: Kubuntu 26.04 (kernel 7.x, systemd 259, Plasma 6)

## 1. Goals

1. Split tunneling around native VPN clients (Outline, WireGuard, OpenVPN/NM VPNs,
   Tailscale exit node), without ever touching their keys/configs.
2. Two switchable modes:
   - **vpn-default**: everything via VPN, listed things go **direct** (physical gateway).
   - **direct-default**: everything direct, listed things go **via VPN**.
3. Rules target **domains**, **IP/CIDR ranges**, **countries (GeoIP)** and **apps**.
4. Per-app **VPN-only** (kill switch): protected apps can egress only via VPN interfaces
   (+ optional LAN), always — not only after a "VPN down" event.
5. Observe VPN state (connected/disconnected), show it in a KDE tray app with a window
   (status, rules, apps, settings, live log), notifications on changes.
6. No shell scripts / CLI wrappers at runtime: Netlink (nftables, rtnetlink, proc connector)
   and D-Bus only.

Non-goals: being a VPN client; handling browser DNS-over-HTTPS (documented: user must
disable "Secure DNS" in browsers, otherwise domain rules don't apply to them —
CIDR/GeoIP/app rules still do).

## 2. Components

| Component | Language | Runs as | Role |
|---|---|---|---|
| `vpn-protectord` | Go | root, restricted capabilities, systemd | Everything that touches the kernel/system |
| `vpn-protectorctl` | Go | user | CLI over D-Bus: status, rules, log, debugging |
| `vpn-protector-tray` | C++ / Qt6 Widgets | user, KDE autostart | Tray icon (SNI), window, notifications |

Communication: system D-Bus, name `org.local.VpnProtector`, object `/org/local/VpnProtector`.

```
                 ┌──────────────── vpn-protectord ────────────────┐
 NM (D-Bus) ───▶ │ netwatch ─▶ reconcile loop ─▶ routing (rtnl)    │
 rtnetlink ────▶ │               │            ─▶ firewall (nft)    │
 proc connector ▶│ appwatch ─────┘            ─▶ resolved (D-Bus)  │
                 │ dnsproxy (127.0.0.1:5300) ─▶ firewall sets      │
                 │ geoip (RIR files, weekly) ─▶ firewall sets      │
                 │ api (D-Bus service) ◀──▶ config store / event log│
                 └─────────────────────────────────────────────────┘
                        ▲ system D-Bus ▲
             vpn-protector-tray   vpn-protectorctl
```

## 3. Repository layout

```
go.mod                         module vpn-protector
cmd/vpn-protectord/            daemon main (flags, signal handling, wiring)
cmd/vpn-protectorctl/          CLI
internal/config/               schema, load/save (atomic), validation, migration
internal/rules/                domain matcher, verdict precedence
internal/netwatch/             rtnetlink + NetworkManager subscriptions, debounce
internal/vpnstate/             VPN + physical uplink detection (pure logic, unit-tested)
internal/routing/              table/rule/rp_filter management
internal/firewall/             nftables table, sets, chains (google/nftables)
internal/dnsproxy/             UDP/TCP server, DoH/DoT/plain upstreams, set feeding
internal/resolved/             runtime drop-in, reload, "~." guard
internal/geoip/                RIR delegated-stats download/parse/cache
internal/appwatch/             proc connector + /proc scan, cgroup placement
internal/api/                  D-Bus names, JSON types, server + Go client
internal/eventlog/             ring buffer of events
internal/buildinfo/            version injected at link time
tray/                          CMake Qt6 project (C++)
dist/                          systemd unit, D-Bus policy, autostart .desktop, default config
debian/ or packaging/          .deb build (staged tree + dpkg-deb via Makefile)
test/integration/              root-only netns tests (build tag `integration`)
Makefile                       build, test, test-integration (sudo), deb
```

## 4. Rule model and precedence

Unified rule list (replaces separate bypass/exception lists):

```json
{ "type": "domain|cidr|country|app", "value": "youtube.com", "action": "direct|vpn",
  "enabled": true, "comment": "" }
```

- domain: suffix match on whole labels (`ru` matches `ya.ru`); most specific entry wins;
  tie → `vpn`.
- app: exe base name, `comm`, or absolute exe path.
- country: ISO code (`RU`, `BY`).

Precedence per packet (first match wins):

1. Never-touch destinations: loopback, RFC1918, CGNAT 100.64/10 (Tailscale), link-local,
   multicast, ULA → normal routing, never marked.
2. App `vpn` (VPN-only / kill switch) → never marked; blocked if not leaving via VPN iface.
3. App `direct` → marked direct.
4. Destination `vpn` (domain-learned IP / CIDR / country) → not marked; blocked if VPN down.
5. Destination `direct` → marked direct.
6. Mode default: vpn-default → not marked; direct-default → marked direct.

"Blocked if VPN down" for `vpn` destinations applies in both modes (a VPN-listed
destination never leaves unprotected).

`enabled=false` turns rerouting off (nothing is marked direct) but keeps VPN-only
enforcement for `vpn` apps and destinations — disabling split tunneling never opens a
leak. Reference implementation: `rules.Decide` (unit-tested; the nftables generator is
tested against it).

## 5. Kernel design

### 5.1 nftables — table `inet vpn_protector` (recreated atomically at start, deleted on stop)

Sets:
- `dst_direct4/6`, `dst_vpn4/6` — dynamic, learned from DNS; expiry managed by daemon
  (`ip_ttl`, default 6 h, refreshed on each lookup).
- `net_direct4/6`, `net_vpn4/6` — interval sets: CIDR rules + GeoIP prefixes.
- `local4/6` — never-touch ranges (constant).
- `cg_direct`, `cg_vpn` — type `cgroupsv2`, cgroup ids of app cgroups.

Chains:
- `route_out` — `type route hook output priority mangle`: implements precedence 1–6, sets
  `meta mark = DIRECT` (only if mark is 0 — don't clobber WireGuard/Tailscale marks) and
  copies it to `ct mark`; restores `meta mark` from `ct mark` for existing connections
  (connections stay on their path even after a set entry expires).
  `socket cgroupv2 level N` lookups are generated for levels 1..10 against `cg_*` sets
  (ids are unique inodes, so one set serves all levels).
- `nat_post` — `type nat hook postrouting priority srcnat`: `meta mark DIRECT masquerade`.
  **Required**: the source address was chosen by the VPN route at connect() time.
- `guard_post` — `type filter hook postrouting priority filter` (postrouting because the
  final oif is only known there): for `cg_vpn` sockets and `vpn` destinations, drop if
  oif is not `lo`, not a VPN interface pattern, and (if `allow_lan`) dst not private.

### 5.2 Policy routing (rtnetlink)
- Physical uplink = lowest-metric default route in `main` whose link is not a VPN/ignored
  pattern (handles Outline's `default dev outline0 metric 50` + Wi-Fi `metric 600`).
- Table `100`: `default via <gw> dev <phys> onlink` (v4, and v6 if present).
- Rules (v4+v6): `fwmark DIRECT lookup 100 priority 100`.
- `rp_filter=2` on the physical iface (original value restored on stop/uplink change).
- Recomputed on every rtnetlink/NM event (debounced ~300 ms).

### 5.3 VPN detection
A link counts as "VPN up" if it matches VPN patterns (`outline*`, `tun*`, `tap*`, `wg*`,
`ppp*`, `tailscale*`, …), is up, **and** carries a default-ish route (`/0` or `/1`) in any
table. Tailscale therefore only counts when an exit node is active (default in table 52).
NM active connections of type `vpn`/`wireguard` enrich status with connection names.
Links NM attributes to `wireguard` connections count as VPNs even when their names don't match
a pattern. For plugin VPNs (`vpn` type) NM reports the *parent* device, so they only enrich
status. (Outline on the dev machine is such a plugin connection, so its connect/disconnect
events arrive via NM.)
"Egress" = `ip route get 1.1.1.1` / `2606:4700:4700::1111` without a mark, i.e. where
ordinary traffic leaves right now; warnings flag egress through unknown interfaces.
Changes: rtnetlink link/addr/route subscriptions (all tables) + NM signals, debounced
(250 ms quiet, 1 s max) plus a 30 s resync; resubscribes after netlink errors.

### 5.4 Per-app placement (cgroup v2)
- Detect process starts via proc connector (`PROC_EVENT_EXEC`), plus a periodic `/proc`
  scan as fallback/initial sync.
- Match by exe path / base name / comm.
- Move the process into a dedicated child cgroup **inside its own systemd scope**
  (`…/app-foo-123.scope/vpn-protector-vpn/`) and add that cgroup's id to `cg_vpn` /
  `cg_direct`. Children inherit the cgroup; the systemd scope still owns it.
- Fallback when the scope has controllers enabled (no-internal-process rule): match the
  scope cgroup itself; reported as a warning in status.
- Known limit: packets sent between exec and placement (~ms) are not covered; documented.

## 6. DNS

- Proxy on `127.0.0.1:5300` UDP+TCP (5353 is avahi/mDNS).
- Upstreams: DoH (default `https://1.1.1.1/dns-query`, `https://1.0.0.1/dns-query`), DoT
  (`tls://1.1.1.1:853`), or plain; IP-literal URLs only (no bootstrap recursion).
- For a matched domain, all A/AAAA records in the answer (incl. CNAME chain targets) are
  added to the right set **before** the reply is returned.
- Setting `bypass_dns_route = physical|vpn`: whether lookups of `direct` domains are sent
  with `SO_MARK=DIRECT` (correct CDN geolocation) or through the VPN (no ISP visibility).
- AAAA answers for `direct` domains are dropped when the uplink has no IPv6.
- systemd-resolved integration (dynamic, by the daemon):
  - writes `/run/systemd/resolved.conf.d/50-vpn-protector.conf`
    (`DNS=127.0.0.1:5300`, `Domains=~.`) and reloads resolved via systemd D-Bus;
  - guard: removes competing `~.` routing domains from other links via `resolve1`
    `SetLinkDomains`, re-applied on NM changes, originals restored on stop;
  - **clean stop** removes the drop-in and reloads; **crash** leaves it → fail closed;
    `Restart=always`, `RestartSec=1`. `/run` is cleared on reboot.

## 7. GeoIP
- Source: RIR delegated-extended stats (RIPE NCC, ARIN, APNIC, LACNIC, AFRINIC) + `.md5`
  verification; IPv4 ranges converted to minimal CIDRs, IPv6 as given.
- Cached in `/var/lib/vpn-protector/geoip/`; refreshed weekly and on demand; the last good
  cache is used when offline. Only countries referenced by rules are loaded into sets.

## 8. D-Bus API (`org.local.VpnProtector`)

JSON payloads (strings) for forward compatibility.

| Method | Signature | Notes |
|---|---|---|
| `GetStatus` | `() → s` | VPN links/connections, uplink, mode, enabled, DNS health, counts, warnings |
| `GetConfig` / `SetConfig` | `() → s` / `(s)` | full config, validated |
| `SetEnabled` | `(b)` | |
| `SetMode` | `(s)` | `vpn-default` / `direct-default` |
| `AddRule` / `RemoveRule` | `(s rule_json)` | |
| `ListProcesses` | `() → s` | for the app picker |
| `GetEvents` | `(t since_id) → s` | live log backfill |
| `RefreshGeoIP` | `()` | |
| signals | `StatusChanged(s)`, `Event(s)`, `ConfigChanged()` | |

Access: any user (D-Bus policy `context="default"` allows send); ownership root only.

Config: `/etc/vpn-protector/config.json` (atomic writes). State: `/var/lib/vpn-protector/`.

## 9. Tray app (Qt6 Widgets, C++)
- `QSystemTrayIcon` (KDE StatusNotifierItem); icon states: VPN up (green) / VPN down (amber) /
  bypass disabled (grey) / kill switch actively blocking (red badge) / daemon unreachable (crossed).
- Left click → window; tabs: **Status**, **Rules** (domains/CIDRs/countries, action column),
  **Apps** (picker: running processes + installed `.desktop` apps), **Settings**, **Log**.
- QtDBus on the system bus; notifications via `org.freedesktop.Notifications` (no KF6
  dependency) — VPN connect/disconnect, kill-switch blocks (rate-limited).
- English only. Autostart via `/etc/xdg/autostart/vpn-protector-tray.desktop`.

## 10. systemd unit (sketch)
`Type=dbus`, `BusName=org.local.VpnProtector`, `After=network-pre.target dbus.service`,
`Before=network-online.target`, `Restart=always`, `RestartSec=1`.
Capabilities: `CAP_NET_ADMIN CAP_NET_RAW CAP_DAC_OVERRIDE CAP_SYS_PTRACE` (rtnl/nft/SO_MARK,
cgroup.procs + /proc/sys writes, reading other users' `/proc/PID/exe`).
`ProtectSystem=strict`, `ReadWritePaths=/etc/vpn-protector /var/lib/vpn-protector
/run/systemd/resolved.conf.d /sys/fs/cgroup`, `ProtectHome=yes`, `PrivateTmp=yes`.

## 11. Testing
- Unit (no root, run by Claude): config, rule matching/precedence, uplink/VPN detection from
  synthetic route tables, DNS proxy against fake upstreams + fake set sink, RIR parsing,
  nft rule generation (assert on generated expressions), D-Bus API with a private bus.
- Integration (`make test-integration`, **run by you with sudo**): netns with veth "phys" and
  a fake "vpn" link; asserts routing decisions (`route get … mark`), masquerade, set
  feeding, guard drops, cgroup placement. Output pasted back for analysis.
- Read-only live check on your machine (no root): `vpn-protectord --dry-run` prints detected
  uplink/VPN state and the nft ruleset it would install.

## 12. Milestones
1. ✅ **M0** Repo skeleton, Makefile, config + rules (with tests).
2. ✅ **M1** VPN/uplink detection + netwatch, `--dry-run` status on the real machine.
3. **M2** Routing + nftables (marking, masquerade, guard) + integration tests.
4. **M3** DNS proxy (DoH/DoT/plain) + resolved integration/guard.
5. **M4** D-Bus API + `vpn-protectorctl`.
6. **M5** GeoIP.
7. **M6** App watcher + cgroup placement (app direct / VPN-only).
8. **M7** Qt6 tray app.
9. **M8** .deb packaging, docs (README, troubleshooting, browser DoH note).

## 13. Risks / open items
- Systemd may dislike foreign child cgroups in scopes in edge cases → verify on M6; fallback
  to scope matching.
- Outline/NM may re-add `~.` to links continuously → guard reacts to events; verify in M3.
- Direct-default mode marks almost all traffic: the never-touch set must cover every local
  overlay (Docker, Tailscale, libvirt); configurable extra ranges.
- DoH in browsers bypasses domain rules (docs only, by decision).
