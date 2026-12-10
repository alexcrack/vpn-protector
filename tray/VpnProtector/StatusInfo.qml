pragma Singleton
import QtQuick

// Texts and colours derived from the daemon status (JSON from GetStatus).
QtObject {
    function dotColor(state) {
        return state === "vpn-up" ? Theme.green
             : state === "vpn-down" ? Theme.amber
             : state === "blocking" ? Theme.red
             : state === "daemon-down" ? Theme.red : Theme.grey
    }
    function shortState(state) {
        return state === "vpn-up" ? "VPN up"
             : state === "vpn-down" ? "VPN down"
             : state === "blocking" ? "Blocking"
             : state === "daemon-down" ? "Daemon not running" : "Rerouting off"
    }
    function vpnNames(st) {
        const out = []
        const vpns = st && st.network && st.network.vpns ? st.network.vpns : []
        for (const v of vpns)
            if (v.active)
                out.push(v.name)
        return out
    }
    function vpnActive(st) { return !!(st && st.network && st.network.vpn_active) }
    function modeText(st) { return st && st.mode === "vpn-default" ? "VPN by default" : "Direct by default" }
    function footLine(running, st) {
        if (!running)
            return "Reconnects automatically"
        const names = vpnNames(st)
        return (names.length ? names.join(", ") : "no VPN") + " · " + modeText(st).toLowerCase()
    }
    function uplink(st) {
        const n = st && st.network ? st.network : null
        const u = n ? (n.uplink4 || n.uplink6) : null
        if (!u)
            return "none"
        return u.gateway ? u.name + " via " + u.gateway : u.name
    }
    // The large card on the Status page.
    function headline(state) {
        return state === "vpn-up" ? "Protected — VPN is up"
             : state === "vpn-down" ? "VPN is down"
             : state === "blocking" ? "VPN is down — blocking VPN-only traffic"
             : state === "daemon-down" ? "The daemon is not running"
             : "Rerouting is off"
    }
    function subline(state, st) {
        const names = vpnNames(st)
        switch (state) {
        case "vpn-up": return (names.length ? names.join(", ") + " is connected. " : "") + "VPN-only apps and sites go through it."
        case "vpn-down":
        case "blocking": return "Direct traffic works. VPN-only apps and sites are blocked until the VPN is back."
        case "daemon-down": return "This window reconnects as soon as vpn-protectord starts."
        }
        return "All traffic follows the normal routes. The kill switch is inactive."
    }
    // The Status page's summary: green while protected, red otherwise.
    function stateColor(state) {
        return state === "vpn-up" ? Theme.green : state === "disabled" ? Theme.grey : Theme.red
    }
    function stateTint(state) {
        return state === "vpn-up" ? Theme.greenSoft : state === "disabled" ? Theme.greySoft : Theme.redSoft
    }
    // A hint on how to fix a problem reported by the daemon.
    function hint(problem) {
        if (problem.indexOf("VPN is not connected") === 0)
            return "Reconnect the VPN in its client, or route the blocked apps direct."
        if (problem.indexOf("systemd-resolved") >= 0)
            return "Restart vpn-protectord; check `resolvectl status` for the vpnprot0 link."
        if (problem.indexOf("GeoIP") >= 0 || problem.indexOf("country") >= 0)
            return "Refresh the country data in Settings."
        if (problem.indexOf("uplink") >= 0)
            return "Check the network connection."
        if (problem.indexOf("process starts") >= 0)
            return "The daemon needs CAP_NET_ADMIN for the process connector."
        return ""
    }
    function relTime(iso) {
        if (!iso || iso.indexOf("0001-") === 0)
            return "never"
        const s = (Date.now() - new Date(iso).getTime()) / 1000
        if (s < 0) {
            const f = -s
            if (f < 3600) return "in " + Math.max(1, Math.round(f / 60)) + " min"
            if (f < 172800) return "in " + Math.round(f / 3600) + " h"
            return "in " + Math.round(f / 86400) + " days"
        }
        if (s < 90) return "just now"
        if (s < 3600) return Math.round(s / 60) + " min ago"
        if (s < 172800) return Math.round(s / 3600) + " h ago"
        return Math.round(s / 86400) + " days ago"
    }
    function number(n) { return Number(n || 0).toLocaleString(Qt.locale(), "f", 0) }
}
