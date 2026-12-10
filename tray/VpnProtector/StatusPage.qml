pragma ComponentBehavior: Bound
import QtQuick
import QtQuick.Controls.Basic
import QtQuick.Layouts

// Status: summary card, problems with fix hints, tiles and details.
Page {
    id: page
    signal openPage(string key)
    function focusSearch() {}
    background: null
    padding: 26
    topPadding: 22

    readonly property var st: Backend.daemon.status
    readonly property var cfg: Backend.daemon.config
    readonly property string state: Backend.iconState
    readonly property bool running: Backend.daemon.running

    // DNS counters change without a signal: poll while visible.
    Timer {
        interval: 5000
        repeat: true
        running: page.visible && page.Window.window && page.Window.window.visible && page.running
        onTriggered: Backend.daemon.refreshStatus()
    }

    function appRules(action) {
        const out = []
        for (const r of (cfg.rules || []))
            if (r.type === "app" && r.action === action && r.enabled)
                out.push(Backend.appName(r.value))
        return out
    }

    ColumnLayout {
        anchors.fill: parent
        spacing: 16

        RowLayout {
            Layout.fillWidth: true
            ColumnLayout {
                spacing: 2
                Text { text: "Status"; font.pixelSize: 22; font.weight: Font.Bold; color: Theme.text }
                Text { text: "Live state of routing, DNS and the kill switch"; color: Theme.muted }
            }
            Item { Layout.fillWidth: true }
            Text {
                visible: page.running
                text: page.st.version ? "vpn-protectord " + page.st.version : ""
                font.pixelSize: 12
                color: Theme.subtle
            }
        }

        GlowCard {
            // Lit green while protected, red when VPN-only traffic is
            // blocked or the daemon is gone; plain when rerouting is off.
            Layout.fillWidth: true
            padding: 18
            lit: page.state !== "disabled"
            glow: page.state === "vpn-up" ? Theme.green : Theme.red
            RowLayout {
                width: parent.width
                spacing: 18
                StatusBadge {
                    state: page.state
                    animate: page.visible && !!page.Window.window && page.Window.window.visible
                }
                ColumnLayout {
                    Layout.fillWidth: true
                    spacing: 6
                    Text {
                        text: StatusInfo.headline(page.state)
                        font.pixelSize: 18
                        font.weight: Font.DemiBold
                        color: Theme.text
                    }
                    Text {
                        Layout.fillWidth: true
                        text: StatusInfo.subline(page.state, page.st)
                        wrapMode: Text.Wrap
                        color: Theme.muted
                    }
                    Flow {
                        Layout.fillWidth: true
                        spacing: 6
                        visible: page.running
                        Pill { text: StatusInfo.modeText(page.st) }
                        Pill { text: (page.st.rules || 0) + " rules" }
                        Pill { text: "Uplink " + StatusInfo.uplink(page.st) }
                    }
                }
                ColumnLayout {
                    spacing: 4
                    Toggle {
                        Layout.alignment: Qt.AlignHCenter
                        checked: page.st.enabled !== false
                        enabled: page.running && Backend.daemon.canModify
                        Accessible.name: "Rerouting enabled"
                        onToggled: {
                            Backend.daemon.setEnabled(checked)
                            checked = Qt.binding(() => page.st.enabled !== false)
                        }
                    }
                    Text { Layout.alignment: Qt.AlignHCenter; text: "Rerouting"; font.pixelSize: 12; color: Theme.muted }
                }
            }
        }

        Banner {
            visible: page.running && !Backend.daemon.canModify
            text: "View only. To make changes, join the <b>vpn-protector</b> group: <tt>sudo adduser $USER vpn-protector</tt>, then log out and back in."
        }
        Banner {
            visible: !page.running
            kind: "error"
            text: "Start the daemon with <tt>sudo systemctl start vpn-protectord</tt>."
        }
        Repeater {
            model: page.running ? (page.st.problems || []) : []
            delegate: Banner {
                required property string modelData
                kind: modelData.indexOf("VPN is not connected") === 0 ? "warn" : "error"
                text: modelData + (StatusInfo.hint(modelData) ? "<br/><font size=\"2\">" + StatusInfo.hint(modelData) + "</font>" : "")
                linkText: modelData.indexOf("GeoIP") >= 0 || modelData.indexOf("country") >= 0 ? "Open settings" : ""
                onLinkActivated: page.openPage("settings")
            }
        }

        GridLayout {
            Layout.fillWidth: true
            columns: 4
            columnSpacing: 12
            rowSpacing: 12
            Repeater {
                model: [
                    { k: "VPN", v: StatusInfo.vpnActive(page.st) ? StatusInfo.vpnNames(page.st).join(", ") : "down",
                      s: StatusInfo.vpnActive(page.st) ? "connected" : "no VPN route" },
                    { k: "Uplink", v: (page.st.network && (page.st.network.uplink4 || page.st.network.uplink6) || {}).name || "none",
                      s: StatusInfo.uplink(page.st) },
                    { k: "DNS queries", v: StatusInfo.number(page.st.dns ? page.st.dns.queries : 0),
                      s: (page.st.dns ? StatusInfo.number(page.st.dns.failures) : 0) + " failed" },
                    { k: "Blocked", v: StatusInfo.number(Backend.blockedLastHour),
                      s: Backend.recentBlocks.length ? Backend.recentBlocks.slice(0, 2).join(", ") : "packets, last hour" }
                ]
                delegate: Card {
                    id: tile
                    required property var modelData
                    Layout.fillWidth: true
                    Layout.preferredWidth: 1
                    padding: 14
                    ColumnLayout {
                        width: parent.width
                        spacing: 4
                        Text { text: tile.modelData.k; font.pixelSize: 12; color: Theme.muted }
                        Text {
                            Layout.fillWidth: true
                            text: page.running ? tile.modelData.v : "—"
                            font.pixelSize: 17
                            font.weight: Font.DemiBold
                            color: Theme.text
                            elide: Text.ElideRight
                        }
                        Text {
                            Layout.fillWidth: true
                            text: page.running ? tile.modelData.s : ""
                            font.pixelSize: 12
                            color: Theme.subtle
                            elide: Text.ElideRight
                        }
                    }
                }
            }
        }

        GridLayout {
            Layout.fillWidth: true
            columns: 2
            columnSpacing: 12
            visible: page.running
            Card {
                Layout.fillWidth: true
                Layout.preferredWidth: 1
                Layout.alignment: Qt.AlignTop
                padding: 14
                ColumnLayout {
                    width: parent.width
                    spacing: 8
                    Text { text: "DNS and country data"; font.pixelSize: 14; font.weight: Font.DemiBold; color: Theme.text }
                    KeyValue { k: "Proxy"; v: (page.st.dns ? page.st.dns.listen : "") + (page.st.dns && page.st.dns.guard ? " · guard on" : "") }
                    KeyValue { k: "systemd-resolved"; v: page.st.dns && page.st.dns.resolved ? "uses the proxy" : "not hooked"; warn: !(page.st.dns && page.st.dns.resolved) }
                    KeyValue { k: "Learned addresses"; v: page.st.dns ? page.st.dns.learned_direct + " direct · " + page.st.dns.learned_vpn + " VPN" : "" }
                    KeyValue {
                        k: "GeoIP"
                        v: page.st.geoip ? (page.st.geoip.refreshing ? "downloading…" : "updated " + StatusInfo.relTime(page.st.geoip.updated)) : ""
                    }
                }
            }
            Card {
                Layout.fillWidth: true
                Layout.preferredWidth: 1
                Layout.alignment: Qt.AlignTop
                padding: 14
                ColumnLayout {
                    width: parent.width
                    spacing: 8
                    Text { text: "Apps"; font.pixelSize: 14; font.weight: Font.DemiBold; color: Theme.text }
                    KeyValue { k: "VPN only"; v: page.appRules("vpn").join(", ") || "none" }
                    KeyValue { k: "Direct"; v: page.appRules("direct").join(", ") || "none" }
                    KeyValue {
                        k: "Process watcher"
                        v: page.st.apps ? (page.st.apps.watching ? "running" : "rescans only") + " · " + (page.st.apps.cgroups || 0) + " app groups" : ""
                        warn: !!page.st.apps && !page.st.apps.watching
                    }
                }
            }
        }
        Item { Layout.fillHeight: true }
    }

    component KeyValue: RowLayout {
        property string k
        property string v
        property bool warn: false
        Layout.fillWidth: true
        spacing: 12
        Text { text: parent.k; color: Theme.muted; font.pixelSize: 13 }
        Text {
            Layout.fillWidth: true
            horizontalAlignment: Text.AlignRight
            text: parent.v
            elide: Text.ElideLeft
            color: parent.warn ? Theme.amberText : Theme.text
            font.pixelSize: 13
        }
    }
}
