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
dist/                          systemd unit, D-Bus policy, sysusers, man pages
debian/                        debhelper packaging: vpn-protector + vpn-protector-tray (§14)
.github/workflows/             CI (checks, integration, tray, .debs) and tag releases (§14)
test/integration/              root-only netns tests (build tag `integration`)
Makefile                       build, test, test-integration (sudo), tray, deb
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

1. Packet already carries a mark (WireGuard, Tailscale, SO_MARK users) → untouched.
2. App `vpn` (VPN-only / kill switch) → never rerouted; must leave via a VPN interface or
   `lo`, except LAN destinations when `allow_lan` is on.
3. LAN / never-touch destinations: loopback, RFC1918, CGNAT 100.64/10 (Tailscale),
   link-local, multicast, ULA, `never_touch` → normal routing, never marked.
4. App `direct` → direct.
5. Destination `vpn` (domain-learned IP / CIDR / country) → must leave via VPN.
6. Destination `direct` → direct.
7. Mode default: vpn-default → normal routing; direct-default → direct.

"Must leave via VPN" for `vpn` destinations applies in both modes (a VPN-listed
destination never leaves unprotected).

`enabled=false` turns rerouting off (steps 4, 6, 7) but keeps VPN-only enforcement for
`vpn` apps and destinations — disabling split tunneling never opens a leak.
Reference implementation: `rules.Decide`. The generated nftables expressions are checked
against it by an interpreter test over all 672 combinations of mode × enabled × allow_lan ×
app × destination kind × family × pre-marked.

## 5. Kernel design

### 5.1 nftables — table `inet vpn_protector` (rebuilt atomically, deleted on stop)

Two marks (configurable): **direct** `0x1` (routed via table 100) and **guard** `0x2`
(VPN-only). The kernel allows the `socket cgroupv2` expression only in prerouting/input/
output, but the egress interface is only final in postrouting — so classification happens
in output and the guard mark carries the verdict to postrouting.

Sets:
- `lan4/6` — never-touch ranges (interval).
- `net_direct4/6`, `net_vpn4/6` — CIDR rules + GeoIP prefixes (interval; overlapping and
  adjacent prefixes are merged, the kernel rejects overlaps; elements are sent in chunks
  within one transaction — tested with 30 000 prefixes).
- `dst_direct4/6`, `dst_vpn4/6` — DNS-learned addresses; expiry managed by the daemon.
- `cg_direct`, `cg_vpn` — `cgroupsv2` ids of app cgroups.

Chains:
- `route_out` — `type route hook output priority mangle`: precedence steps 1–7.
  Established direct connections stay direct via `ct mark` even after their address
  expired from a DNS set. `socket cgroupv2 level 1..10` lookups against the `cg_*` sets
  (ids are unique inodes, so one set serves all levels).
- `vpn_app`, `direct`, `guard` — regular chains setting the marks.
- `guard_post` — `type filter hook postrouting priority filter`: guard-marked packets are
  dropped unless `oifname` is `lo` or matches `vpn_interfaces` (local senders get EPERM).
- `nat_post` — `type nat hook postrouting priority srcnat`: `meta mark 0x1 masquerade`.
  **Required**: the source address was chosen by the VPN route at connect() time.

Every rule carries its nft text as a comment (`sudo nft list table inet vpn_protector`);
`vpn-protectord --dry-run --ruleset` prints the same ruleset without root.
Updates of dynamic sets skip already present / absent elements, so a delete never fails
a transaction; dynamic contents survive rebuilds.

### 5.2 Policy routing (rtnetlink)
- Physical uplink = lowest-metric default route in `main` whose link is not a VPN/ignored
  pattern (handles Outline's `default dev outline0 metric 50` + Wi-Fi `metric 600`).
- Table `100`: `default via <gw> dev <phys> onlink` (v4, and v6 if present).
- Rules (v4+v6), tagged with rtnetlink protocol 186 so restarts after a crash find them:
  - `fwmark 0x1 lookup main suppress_prefixlength 1 priority 99` (v6: `4`) — specific routes
    in `main` (LAN, subnets pushed by a VPN, the VPN server's host route) stay authoritative
    for direct traffic; only default-ish routes are skipped. Important in direct-default.
  - `fwmark 0x1 lookup 100 priority 100`.
- `rp_filter=2` on the physical iface when the effective value max(all, dev) is strict;
  the original is restored on stop/uplink change (after a crash it stays loose — harmless).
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
App rule values (`internal/appwatch`):

| value | matches |
|---|---|
| `telegram-desktop` | executable base name, or `comm` (15-byte truncation handled) |
| `/opt/foo/bin/foo` | exact executable path |
| `desktop:org.telegram.desktop` | everything in that desktop app's systemd unit (`app-…-<id>-N.scope` / `app-<id>@….service`, XDG unit naming; `\x2d` unescaped) |
| `script:myapp.py`, `script:/opt/x/run.py` | interpreter running that script: first non-option argument (`-m mod`, `-jar x.jar` handled; `-c`/`-e` have none) |

- Scope: only processes in user sessions (`/user.slice/`); system services are never
  moved, even if a name matches.
- Process starts: proc connector (`PROC_EVENT_EXEC`, `PROC_EVENT_COMM`; event mask on
  kernels ≥ 6.6, 8 MB receive buffer; `ENOBUFS` → full rescan) plus a `/proc` rescan
  every 30 s and on every rule change.
- Exe/comm/script rules: the process is moved into `<its own cgroup>/vpnprot-<direct|vpn>`
  (created without controllers — a label only, no limits — and chowned to the parent's
  owner like systemd delegation, so the user's systemd can still stop and remove it).
  The child's id is added to `cg_direct`/`cg_vpn` *before* the process enters it.
  Children inherit; a child's own rule can only tighten (VPN wins). Rescan verdict:
  own rule ∪ parent's verdict when the parent is in the same unit cgroup; an already
  placed process (e.g. an orphaned helper) keeps its placement while a process of the
  same unit still matches that rule.
- `desktop:` rules label the unit's own cgroup (no processes are moved); the nft
  `socket cgroupv2 level N` lookups for N = 1..10 match all descendants, including
  sockets created before the rule.
- Sockets keep the cgroup they were created in, and established direct connections
  stay direct (`ct mark`). So when a running process becomes VPN-only, its TCP
  (non-listening) and non-loopback UDP sockets are destroyed (`SOCK_DESTROY`, like
  `ss -K`); the app reconnects through the VPN. Sockets created between exec and
  placement are covered by the same rule.
- Daemon stop: processes are moved back, children removed. After a crash, the next start
  adopts leftover children (ids back into the sets, so the apps' existing sockets keep
  matching), then the first rescan corrects or removes them.
- Known limits: packets sent between exec and placement are not covered: the exec event
  arrives in ~0.15 ms; the move itself (cgroup migration, RCU-synchronized) brings the
  total to ~1.5–2 ms, up to ~10 ms when cold (integration test, kernel 7.0), unless cgroup2 is mounted with `favordynmods` (a system-wide
  choice we leave to the admin). Apps almost never send anything that early
  (decision: accept and document); a user can move their own process out of the child
  (not a security boundary; undone at the next rescan); processes nested deeper than
  10 cgroup levels are refused and reported in status.
- `ListProcesses` (D-Bus) / `vpn-protectorctl apps`: user-session processes grouped by
  program with app ID, script, user, PIDs and current routing — the app picker's data.

## 6. DNS

- Proxy on `127.0.0.1:5300` UDP+TCP (5353 is avahi/mDNS). Replies are truncated to the
  client's UDP size (TC bit → resolved retries over TCP); upstream UDP answers with TC are
  re-asked over TCP.
- Upstreams: DoH (default `https://1.1.1.1/dns-query`, `https://1.0.0.1/dns-query`, pooled
  HTTP/2, RFC 8484 POST with ID 0), DoT (`tls://1.1.1.1:853`, one connection per query), or
  plain; IP-literal hosts only (certificates are verified against the IP). Tried in order,
  starting with the last one that answered; SERVFAIL/REFUSED count as failures.
- The verdict comes from the query name, or — for unlisted names — from a CNAME target in
  the answer (`www.example.com CNAME edge.googlevideo.com` → direct). All A/AAAA records are
  learned into the right set **before** the reply is returned, so the application's first
  packet is already classified. If learning a `vpn` answer fails, the proxy answers
  SERVFAIL (fail closed); a failed `direct` learn only means the traffic stays in the VPN.
- `dns.direct_route = physical|vpn`: lookups of `direct` domains go through a second
  upstream pool whose sockets carry `SO_MARK=fwmark` (→ table 100 → physical uplink, correct
  CDN geolocation), or through the VPN like everything else.
- AAAA answers for `direct` domains are dropped when the uplink has no IPv6 (re-evaluated
  on every network change).
- Learned addresses (`internal/learn`): lifetime `max(ip_ttl, DNS TTL)` from the last lookup,
  expired every minute. Each address remembers up to 16 names that produced it, so a rules
  change **reclassifies** existing addresses immediately. An address shared by a `direct`
  and a `vpn` name (CDN frontends) is treated as `vpn`. Moves between sets remove before
  adding (never in both). Inherent limit of DNS-based routing: an unlisted name sharing an
  IP with a `direct` name follows that IP.
- systemd-resolved integration (`internal/resolved`, rtnetlink + D-Bus only):
  - a dummy link `vpnprot0` with `192.0.0.8/32` (RFC 7600 "IPv4 dummy address"), scope
    *site* (resolved needs a non-link-scope address to use a link for DNS; the kernel
    never picks a site-scope address as source for Internet traffic), `noprefixroute`,
    marked unmanaged in NetworkManager. The proxy listens on `192.0.0.8:<port>` as well as
    `dns.listen`; `192.0.0.8` is in the built-in never-touch set;
  - over D-Bus: `SetLinkDNSEx` (192.0.0.8:port), `SetLinkDomains` (`~.`),
    `SetLinkDefaultRoute`, LLMNR/mDNS/DoT off; started when resolved's `ScopesMask` shows a
    DNS scope on the link. Re-asserted on every network event if someone changed it
    (only when different: writing flushes resolved's cache);
  - guard: links carrying the route-only `~.` (on the dev machine: `outline0`, set by the
    NM Outline plugin) tie with ours and resolved would query both. The guard removes `~.`
    via `SetLinkDomains` on every network event and restores the original domains on stop
    (unless someone changed them meanwhile);
  - start order: link → proxy listening → resolved configured; stop order: guard restore
    → link deleted (resolved forgets its settings) → proxy stopped. **Crash** leaves the link
    with nothing listening → fail closed; `Restart=always`, `RestartSec=1`; the next start
    recreates the link. Reboot removes it;
  - *rejected:* a `/run/systemd/resolved.conf.d` drop-in. systemd-resolved 259 keeps global
    `Domains=` across reloads even after the file is removed or the list is explicitly
    reset (verified live), so it could not be undone without restarting resolved.

## 7. GeoIP
- Source: RIR delegated-extended stats (RIPE NCC, ARIN, APNIC, LACNIC, AFRINIC), ~45 MB in
  total. Each file is checked against its `.md5` (formats differ: the 32-hex token is
  used), with one retry if the file changed between the two downloads, and must parse as a
  stats file (a captive-portal page that "verifies" is rejected).
- Parsing: only `allocated`/`assigned` IPv4/IPv6 records with a two-letter code. IPv4
  ranges (counts are often not powers of two) → minimal CIDRs, then merged per country;
  IPv6 prefixes as given, contained ones dropped. Full parse of all five files ~0.4 s
  (RU ≈ 8.7k v4 prefixes, US ≈ 30k).
- Cache: `/var/lib/vpn-protector/geoip/` (`--state-dir`), one file per source +
  `meta.json`. A source that fails keeps its last good copy; the others are updated.
- Schedule: nothing is downloaded while no enabled rule uses a country. Otherwise
  immediately if a source has no data, then when the oldest source is
  `geoip.refresh_hours` old (default 168). After a failed attempt, retry no sooner than
  1 h later. `RefreshGeoIP` / `vpn-protectorctl geoip refresh` forces a download.
- Firewall: the prefixes of countries in rules go into the same interval sets as CIDR
  rules (`net_direct*`, `net_vpn*`); precedence is unchanged (a `vpn` CIDR or domain inside
  a `direct` country stays VPN). Countries without data match nothing until the data
  arrives, and `status` reports them.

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
| `CanModify` | `() → b` | whether the caller may change things (tray greys out controls) |
| signals | `StatusChanged(s)`, `Event(s)`, `ConfigChanged()`, `Blocked(s)` (M7) | |

Access (M7): reading (`GetStatus`, `GetConfig`, `ListProcesses`, `GetEvents`,
`CanModify`, signals) is open to every local user. Changing (`SetConfig`, `SetEnabled`,
`SetMode`, `AddRule`, `RemoveRule`, `RefreshGeoIP`) needs root or membership in the
`vpn-protector` group. Enforced twice: by the D-Bus policy (per-member allow rules,
`<policy group="vpn-protector">`) and by the daemon itself (caller's uid → supplementary
groups from `/etc/group`; `AccessDenied` error), so a broken or stale policy file cannot
open it up. Ownership root only (`dist/dbus/org.local.VpnProtector.conf`). The group is
created by `make install-dbus-policy` (later the .deb); adding yourself needs a re-login.

Implementation notes (M4):
- The daemon claims the bus name (`DoNotQueue`) **before** touching the system: the
  claim is the single-instance guard. `--no-dbus` skips it for development.
- Config mutations: clone → change → validate → apply → save atomically; if saving fails,
  the previous config is re-applied. The event log records who made the change
  (`GetConnectionUnixUser`).
- Errors: `org.local.VpnProtector.Error.InvalidArgument` (bad request),
  `.Failed` (applying failed), `.NotImplemented`.
- `RefreshGeoIP` only starts the download (it can take minutes); progress and results
  arrive as events and `StatusChanged`.
- Events: info and above, ring of 1000, IDs restart at 1 when the daemon restarts (clients
  watch `NameOwnerChanged`). `StatusChanged` fires on network state and config changes,
  not on DNS counter changes (poll `GetStatus` for those).

Config: `/etc/vpn-protector/config.json` (atomic writes). State: `/var/lib/vpn-protector/`.

## 9. Tray app (Qt 6 Quick, C++ + QML)
`tray/`, CMake, Qt 6 (Quick, QuickControls2, DBus, Widgets for `QSystemTrayIcon`/menu) — no
KDE Frameworks dependency. Own modern look instead of strict Breeze: Qt Quick Controls 2
Basic style, customised in a small QML theme (Inter-like system sans, rounded cards,
pill/segmented controls, indigo accent `#4f46e5`, green/amber/red state colours, direct =
blue, VPN only = violet). Light and dark variants, picked from the system palette.
English only.
Autostart via `/etc/xdg/autostart/vpn-protector-tray.desktop` (installed in M8).
Design and mockups: agreed with the user before coding (see the mockup artifact).

**Split:** C++ holds all logic — D-Bus client, list models (rules, processes, menu apps,
log), status object, notifications, tray icon, settings; QML is views only. Logic is
tested with Qt Test, views with Qt Quick Test (offscreen).

**Process:** single instance (session-bus name `org.local.VpnProtector.Tray`; a second
start raises the window). Closing the window hides it; Quit only from the tray menu.

**Icon:** a shield with a lightning bolt (bundled SVG). App icon: white shield, indigo bolt
on an indigo rounded square. **Tray icon** (`QSystemTrayIcon` → KDE StatusNotifierItem):
outline shield + bolt in the panel's text colour plus a coloured state mark: VPN up / VPN down / rerouting
disabled / blocking right now (`Blocked` in the last minute) / daemon unreachable.
Tooltip: VPN, uplink, mode, problem count.
Left click → window (remembers last tab and size). Right-click menu: status line,
**Enabled** (checkable), **Add domain…** (domain + direct/VPN), **Open log**, Open
window, Quit.

**Window** (sidebar navigation with the VPN state at its foot; shortcuts Ctrl+1..5, Ctrl+N add rule, Del remove, Ctrl+F filter):
- **Status** — summary card (VPN up/down, enabled, mode, problems with fix hints) +
  collapsible details (uplink, egress, DNS counters, GeoIP, app cgroups); refreshed on
  `StatusChanged` (+ every 5 s while visible, for DNS counters).
- **Rules** — read-only table (type, value, action, enabled checkbox, comment) with a
  filter box; Add / Edit open a dialog (type, value, action, comment; the daemon's
  validation error shown inline); Remove; Export / Import JSON (import: merge or
  replace); country rules show GeoIP data state.
- **Apps** — *Menu apps* (`.desktop` files from XDG data dirs, with icons;
  `NoDisplay`/`Hidden` skipped; desktop file ID = systemd unit app ID → `desktop:<id>`)
  and *Running* (`ListProcesses`, grouped → program name / path / `script:`). Each row
  has a selector Default · Direct · VPN only that adds/removes the rule at once, and
  shows its live routing.
- **Settings** — cards (Routing, DNS, Country data, Notifications), applied instantly (each change is one `SetConfig`; errors inline,
  the control reverts): mode, enabled, allow LAN for VPN-only apps, DNS upstreams,
  direct-DNS route, GeoIP refresh interval + "refresh now"; tray-only (QSettings,
  `~/.config/vpn-protector/tray.conf`): notification checkboxes.
- **Log** — daemon ring buffer only (`GetEvents` backfill + `Event` signal), level
  filter, search, Copy / Save as….

Controls are disabled with a hint ("add yourself to the vpn-protector group") when
`CanModify` is false. The daemon going away (`NameOwnerChanged`) shows "daemon not
running" everywhere and reconnects automatically.

**Notifications** (`org.freedesktop.Notifications` over the session bus), each with a
checkbox in Settings (all on by default); clicking one opens the window:
- VPN connected / disconnected (with "N VPN-only apps are now blocked").
- Problems: a new entry in `Status.problems`; daemon stopped / started — action
  **Open status**.
- Kill-switch blocks: from the `Blocked` signal, at most one per app/destination per
  minute — actions **Route direct** (adds a direct rule for that app/domain) and
  **Open rules**.

**Blocked signal (daemon side).** `guard_post` logs before dropping:
`limit rate 10/second burst 20 log group 7801` (NFLOG, header only). The daemon reads
group 7801 over nfnetlink_log (Netlink, no shell), takes the packet's 5-tuple, finds the
socket with sock_diag and its cgroup id (`INET_DIAG_CGROUP_ID`), and attributes it:
our app label → app (desktop app ID or program name); otherwise a VPN-only destination
(name from the DNS learner if known, else the address). It aggregates per app /
destination and emits `Blocked({"kind":"app|destination","name":…,"count":…,"since":…})`
at most once per second each; also logged as an event (rate-limited).

**Testing:** Qt Test (offscreen) for C++ — status/config JSON parsing, models,
`.desktop` parsing, icon state logic, notification rate limiting; Qt Quick Test for views; Go unit + integration
tests for policy/group checks and NFLOG attribution; live test on the desktop.

## 10. systemd unit (`dist/systemd/vpn-protectord.service`, M8)
`Type=dbus`, `BusName=org.local.VpnProtector`, `After=network-pre.target dbus.service
systemd-resolved.service`, `Wants=network-pre.target`, `Before=network-online.target`,
`Restart=on-failure`, `RestartSec=1`, `ExecStart=/usr/sbin/vpn-protectord`; stopping it runs
the daemon's cleanup (table, rules, routes, cgroups, DNS link removed).
Runs as root with a bounded set: `CapabilityBoundingSet=CAP_NET_ADMIN CAP_NET_RAW
CAP_DAC_OVERRIDE CAP_DAC_READ_SEARCH CAP_SYS_PTRACE` (rtnl/nft/NFLOG/proc connector/
SOCK_DESTROY/SO_MARK; cgroup.procs + /proc/sys writes; open_by_handle_at for block reports;
reading other users' `/proc/PID/exe`).
Hardening: `ProtectSystem=strict`, `ConfigurationDirectory=vpn-protector`,
`StateDirectory=vpn-protector`, `ReadWritePaths=/sys/fs/cgroup`, `ProtectHome=read-only`
(script paths under /home are read), `PrivateTmp=yes`, `NoNewPrivileges=yes`,
`RestrictAddressFamilies=AF_UNIX AF_NETLINK AF_INET AF_INET6`, `LockPersonality=yes`,
`MemoryDenyWriteExecute=yes`, `RestrictRealtime=yes`, `SystemCallArchitectures=native`.
Not set (would break it): `ProtectKernelTunables` (rp_filter writes), `ProtectControlGroups`,
`PrivateNetwork`, `ProtectProc=invisible` (needs every process). Each option is checked in
the live test; anything that breaks a feature is dropped and noted here.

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
3. ✅ **M2** Routing + nftables (marking, masquerade, guard) + integration tests.
4. ✅ **M3** DNS proxy (DoH/DoT/plain) + resolved integration/guard.
5. ✅ **M4** D-Bus API + `vpn-protectorctl`.
6. ✅ **M5** GeoIP.
7. ✅ **M6** App watcher + cgroup placement (app direct / VPN-only).
8. ✅ **M7** Qt6 tray app (+ group-based access, kill-switch block reports).
9. **M8** CI workflows, .deb packaging (§14), license, docs (README, troubleshooting,
   browser DoH note, man pages); first release v0.8.0.

## 13. Risks / open items
- Foreign child cgroups in systemd units: verified live in M6 (systemd 259) — units with a
  `vpnprot-vpn` child start, stop and are removed normally, no journal complaints.
  `desktop:` rules (unit labeling, nothing moved) remain the fallback.
- Outline/NM may re-add `~.` to links continuously → guard reacts to events; verify in M3.
- Direct-default mode marks almost all traffic: the never-touch set must cover every local
  overlay (Docker, Tailscale, libvirt); configurable extra ranges.
- DoH in browsers bypasses domain rules (docs only, by decision).

## 14. Packaging and CI (M8)
Decisions (agreed with the user): debhelper; two binary packages; amd64 only; GitHub
Releases only (no APT repo); GPL-3.0-or-later; maintainer Alexey Avramchik
<a13xcrack@gmail.com>; first release v0.8.0.

**Source package** `vpn-protector` (`debian/`, `debhelper-compat (= 13)`, format `3.0 (native)`):
- Build-Depends: `golang-go (>= 2:1.26~)`, `cmake`, `ninja-build`, `qt6-base-dev`,
  `qt6-declarative-dev`, `qt6-svg-dev`, the QML modules the tests load, `xauth`-free (tests
  run offscreen).
- Not archive-grade on purpose: Go modules are downloaded during the build (CI has network;
  no vendoring). `GOTOOLCHAIN=auto` fetches the go.mod toolchain if the distro Go is older.
- `debian/rules`: `make build` with `VERSION=<package version>` for the Go binaries; the tray
  via dh's cmake buildsystem in `tray/` with `-DVPN_PROTECTOR_VERSION=<package version>`
  (overrides the CMake project version shown in About); `dh_auto_test` runs `go test ./...`
  and ctest with `QT_QPA_PLATFORM=offscreen`.
- `debian/changelog`: one entry per release, written in the release commit; CI snapshot
  builds rewrite it on the fly to `0.8.0~git<YYYYMMDD>.<sha>` (sorts before 0.8.0).

**Binary package `vpn-protector`** (Architecture: amd64; Depends: `${shlibs:Depends}`,
`${misc:Depends}`, `systemd`, `systemd-resolved`, `dbus`; Recommends: `network-manager`):
- `/usr/sbin/vpn-protectord`, `/usr/bin/vpn-protectorctl`
- `/usr/lib/systemd/system/vpn-protectord.service` (§10): enabled and started on install,
  restarted on upgrade, stopped on remove (`dh_installsystemd`).
- `/usr/share/dbus-1/system.d/org.local.VpnProtector.conf` (dbus-daemon reloads it itself).
- `/usr/lib/sysusers.d/vpn-protector.conf`: system group `vpn-protector` (`dh_installsysusers`).
- postinst (configure, first install only): adds the installing user — `$SUDO_USER`, else the
  user of `$PKEXEC_UID` — to the group if it is a regular user (uid ≥ 1000), and prints that
  a re-login is needed; otherwise prints `sudo adduser $USER vpn-protector`.
- No config file is shipped: the daemon runs on its built-in defaults (VPN by default, the
  current default rules) and writes `/etc/vpn-protector/config.json` itself on the first
  change, so it is not a dpkg conffile (no upgrade prompts). postrm `purge` removes
  `/etc/vpn-protector` and `/var/lib/vpn-protector`.
- Man pages `vpn-protectord(8)`, `vpn-protectorctl(1)` (hand-written roff in `dist/man/`).
- `/usr/share/doc/vpn-protector/`: README, troubleshooting, copyright (DEP-5).

**Binary package `vpn-protector-tray`** (Depends: `${shlibs:Depends}`, `${misc:Depends}`,
`vpn-protector (= ${binary:Version})`, the QML runtime modules it imports —
`qml6-module-qtquick`, `-qtquick-controls`, `-qtquick-layouts`, `-qtquick-shapes`,
`-qtquick-dialogs`, `-qtquick-effects`, `-qtqml-workerscript`, `-qtquick-templates`,
`-qtquick-window`):
- `/usr/bin/vpn-protector-tray`, `/usr/share/applications/vpn-protector-tray.desktop`,
  `/usr/share/icons/hicolor/scalable/apps/vpn-protector.svg`
- `/etc/xdg/autostart/vpn-protector-tray.desktop` (`Exec=vpn-protector-tray --hidden`;
  the Settings toggle overrides it per user).

**Local build:** `make deb` → `dpkg-buildpackage -us -uc -b` into `build/deb/` (needs the
Build-Depends, i.e. Kubuntu 26.04 with the Qt dev packages); `lintian` is run and must be
clean apart from documented overrides.

**CI** (`.github/workflows/`; third-party actions pinned to commit SHAs; least-privilege
`permissions:`):
- `ci.yml` on push and pull request:
  - `go` (ubuntu-24.04, setup-go from go.mod): gofmt check, `go vet`, `go test`, `go test -race`.
  - `integration` (ubuntu-24.04): `make test-integration` (sudo, network namespaces). If a
    test depends on something the hosted runner lacks, it skips with a reason instead of
    failing; the job runs everything else.
  - `tray` (container `ubuntu:26.04`; GitHub has no 26.04 runner, 24.04 has Qt 6.4 < 6.8):
    configure, build, ctest offscreen.
  - `deb` (container `ubuntu:26.04`, after the others; pushes to master only, not PRs):
    snapshot `.deb`s + lintian; installs
    them in the container (`apt install ./*.deb`, maintainer scripts must succeed without a
    running systemd) and uploads them as workflow artifacts.
- `release.yml` on tags `v*`: checks that the tag equals the `debian/changelog` version,
  builds the `.deb`s the same way (shared reusable workflow), creates the GitHub Release
  with the changelog entry as notes, attaches the `.deb`s and `SHA256SUMS`.

**License:** `LICENSE` = GPL-3.0 text; README and About page state GPL-3.0-or-later.

**Docs:** README — install / upgrade / uninstall from the release `.deb`s, group access,
first steps; `docs/troubleshooting.md` — no DNS, VPN not detected, app not matched, view-only
tray, how to collect logs (`journalctl -u vpn-protectord`, Copy system info), cleanup after a
crash; browser DoH note (Firefox/Chrome secure DNS bypasses domain rules: turn it off or use
CIDR/country rules).

**Verification:** CI green on the PR; you install the snapshot `.deb`s from the PR artifacts
on Kubuntu 26.04 (replacing the dev daemon), check the service starts hardened, the group,
the tray autostart, upgrade and `apt purge` cleanup; then the v0.8.0 tag produces the release.
