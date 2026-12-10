# Troubleshooting

## Collecting information

When something does not work, these show what the daemon sees and does:

```sh
systemctl status vpn-protectord            # is it running, last log lines
journalctl -u vpn-protectord -b            # the daemon's log since boot
vpn-protectorctl status                    # VPN, uplink, DNS, problems
vpn-protectorctl log -f                    # live events
vpn-protectord --dry-run                   # what it detects (no root, changes nothing)
```

For a bug report, also attach the tray's **About → Copy system info** and, if
VPN or uplink detection is wrong, `vpn-protectord --dry-run --dump-snapshot`
(it contains your interface names and addresses: review it before sharing).

## The tray says "View only" / "not allowed to change settings"

Changing settings needs membership in the `vpn-protector` group:

```sh
sudo adduser $USER vpn-protector
```

Then log out and back in. The package adds the user who installed it, but
other users must be added this way.

## The tray says "The daemon is not running"

```sh
sudo systemctl start vpn-protectord
journalctl -u vpn-protectord -b -n 50
```

The tray reconnects by itself once the daemon is up.

## No internet or names don't resolve

The daemon answers DNS for the whole system through systemd-resolved (link
`vpnprot0`) and resolves upstream over DNS-over-HTTPS.

- `vpn-protectorctl status` shows DNS failures and problems; `resolvectl
  status vpnprot0` should list the proxy address.
- If your network blocks the default upstreams (1.1.1.1 / 1.0.0.1), add
  another DoH server in **Settings → DNS** and remove the blocked ones.
- To rule the daemon out, stop it: `sudo systemctl stop vpn-protectord`. It
  restores the previous DNS and routing when it stops.

## The VPN is not detected

`vpn-protectord --dry-run` lists the VPN interfaces it found and why others
were ignored. VPNs are detected from NetworkManager and from the routing
table (tun/WireGuard links with a default route). A WireGuard tunnel that only
routes some networks ("is up but has no default route") is not treated as
the VPN.

## A domain rule has no effect

- **Browsers with secure DNS bypass domain rules.** Firefox and Chrome can
  resolve names themselves over DNS-over-HTTPS, so the daemon never sees the
  name. Turn it off — Firefox: *Settings → Privacy & Security → DNS over
  HTTPS → Off*; Chrome/Chromium: *Settings → Privacy and security →
  Security → Use secure DNS → off* — or use network (CIDR) or country rules
  for those sites.
- Connections opened before the rule keep their route; reload the page or
  restart the app.
- Some apps connect to fixed IP addresses without DNS (Telegram, for
  example). Use an app rule for them.

## An app rule does not match

`vpn-protectorctl apps` lists running programs with their app IDs and how
they are routed. Use the value shown there:

- apps started from the menu: `desktop:<app-id>` (also covers their helper
  processes);
- other programs: the program name or the full path of the executable;
- Python, Node and other interpreted programs: `script:<name>`.

## A VPN-only app has no network

That is the kill switch: while the VPN is down, VPN-only apps can only reach
the local network (if **Settings → Allow the local network** is on).
Reconnect the VPN or route the app direct.

## After a crash

The daemon removes what it installed when it stops, and cleans up leftovers
of a crashed run when it starts again:

```sh
sudo systemctl restart vpn-protectord
```

If you need everything gone without starting it again, stop the service and
remove the pieces by hand:

```sh
sudo systemctl stop vpn-protectord
sudo nft delete table inet vpn_protector
sudo ip rule del priority 99;  sudo ip rule del priority 100
sudo ip -6 rule del priority 99; sudo ip -6 rule del priority 100
sudo ip link del vpnprot0
```

## Uninstalling

`sudo apt remove vpn-protector vpn-protector-tray` stops the daemon (which
restores DNS and routing) and removes the programs. `apt purge` also deletes
`/etc/vpn-protector` and `/var/lib/vpn-protector`.
