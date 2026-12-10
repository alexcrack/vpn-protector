pragma ComponentBehavior: Bound
import QtQuick
import QtQuick.Controls.Basic
import QtQuick.Layouts

// Settings: daemon settings (applied at once over D-Bus) and tray-only
// settings (notifications, autostart).
Page {
    id: page
    background: null
    padding: 26
    topPadding: 22
    readonly property var cfg: Backend.daemon.config
    readonly property var st: Backend.daemon.status
    readonly property bool canEdit: Backend.daemon.running && Backend.daemon.canModify
    function focusSearch() {}

    function upstreams() { return (cfg.dns && cfg.dns.upstreams) || [] }

    ScrollView {
        anchors.fill: parent
        contentWidth: availableWidth
        ColumnLayout {
            width: parent.width
            spacing: 14
            ColumnLayout {
                spacing: 2
                Text { text: "Settings"; font.pixelSize: 22; font.weight: Font.Bold; color: Theme.text }
                Text { text: "Changes apply immediately"; color: Theme.muted }
            }
            Banner {
                visible: Backend.daemon.running && !Backend.daemon.canModify
                text: "View only — join the <b>vpn-protector</b> group to change settings."
            }

            Section {
                title: "Routing"
                Row1 {
                    label: "Default route"
                    hint: "Where traffic without a matching rule goes."
                    Segmented {
                        enabled: page.canEdit
                        options: [{ text: "Direct", value: "direct-default" }, { text: "VPN", value: "vpn-default" }]
                        value: page.cfg.mode || "direct-default"
                        onActivated: (v) => Backend.daemon.updateConfig("mode", v)
                    }
                }
                Row1 {
                    label: "Allow the local network for VPN-only apps"
                    hint: "Printers, NAS and the router stay reachable while the VPN is down."
                    Toggle {
                        enabled: page.canEdit
                        checked: !!(page.cfg.vpn_only && page.cfg.vpn_only.allow_lan)
                        onToggled: { Backend.daemon.updateConfig("vpn_only.allow_lan", checked); checked = Qt.binding(() => !!(page.cfg.vpn_only && page.cfg.vpn_only.allow_lan)) }
                    }
                }
            }

            Section {
                title: "DNS"
                Row1 {
                    label: "Resolve direct domains"
                    hint: "Through the physical uplink (recommended) or through the VPN."
                    Segmented {
                        enabled: page.canEdit
                        options: [{ text: "Physical", value: "physical" }, { text: "VPN", value: "vpn" }]
                        value: (page.cfg.dns && page.cfg.dns.direct_route) || "physical"
                        onActivated: (v) => Backend.daemon.updateConfig("dns.direct_route", v)
                    }
                }
                ColumnLayout {
                    Layout.fillWidth: true
                    spacing: 6
                    Text { text: "DNS-over-HTTPS servers"; color: Theme.text; font.pixelSize: 13 }
                    Repeater {
                        model: page.upstreams()
                        delegate: RowLayout {
                            id: upRow
                            required property string modelData
                            required property int index
                            Layout.fillWidth: true
                            Field { Layout.fillWidth: true; mono: true; text: upRow.modelData; readOnly: true }
                            AppButton {
                                text: "Remove"
                                enabled: page.canEdit && page.upstreams().length > 1
                                onClicked: {
                                    const u = page.upstreams().slice()
                                    u.splice(upRow.index, 1)
                                    Backend.daemon.updateConfig("dns.upstreams", u)
                                }
                            }
                        }
                    }
                    RowLayout {
                        Layout.fillWidth: true
                        Field {
                            id: newUpstream
                            Layout.fillWidth: true
                            mono: true
                            enabled: page.canEdit
                            placeholderText: "https://dns.example/dns-query"
                            invalid: text.length > 0 && !/^https:\/\/[^\s\/]+\/\S*$/.test(text)
                            onAccepted: addUp.clicked()
                        }
                        AppButton {
                            id: addUp
                            text: "Add"
                            enabled: page.canEdit && newUpstream.text.length > 0 && !newUpstream.invalid
                            onClicked: {
                                Backend.daemon.updateConfig("dns.upstreams", page.upstreams().concat([newUpstream.text.trim()]))
                                newUpstream.text = ""
                            }
                        }
                    }
                }
            }

            Section {
                title: "Country data"
                Row1 {
                    label: "Refresh every"
                    hint: page.st.geoip ? "Updated " + StatusInfo.relTime(page.st.geoip.updated) + " · next " + StatusInfo.relTime(page.st.geoip.next_refresh) : ""
                    Segmented {
                        enabled: page.canEdit
                        options: [{ text: "Day", value: 24 }, { text: "Week", value: 168 }, { text: "Month", value: 720 }]
                        value: (page.cfg.geoip && page.cfg.geoip.refresh_hours) || 168
                        onActivated: (v) => Backend.daemon.updateConfig("geoip.refresh_hours", v)
                    }
                    AppButton {
                        text: page.st.geoip && page.st.geoip.refreshing ? "Refreshing…" : "Refresh now"
                        enabled: page.canEdit && !(page.st.geoip && page.st.geoip.refreshing)
                        onClicked: Backend.daemon.refreshGeoIP()
                    }
                }
            }

            Section {
                title: "Notifications"
                Row1 { label: "VPN connected or disconnected"; Toggle { checked: Backend.settings.notifyVpn; onToggled: Backend.settings.notifyVpn = checked } }
                Row1 { label: "Problems"; hint: "DNS hook lost, no uplink, missing country data…"; Toggle { checked: Backend.settings.notifyProblems; onToggled: Backend.settings.notifyProblems = checked } }
                Row1 { label: "Kill-switch blocks"; hint: "At most one per app or site a minute."; Toggle { checked: Backend.settings.notifyBlocks; onToggled: Backend.settings.notifyBlocks = checked } }
            }

            Section {
                title: "Tray"
                Row1 { label: "Start with the desktop session"; Toggle { checked: Backend.settings.autostart; onToggled: Backend.settings.autostart = checked } }
            }

            Section {
                title: "Advanced"
                Row1 {
                    label: "Configuration file"
                    hint: "/etc/vpn-protector/config.json — copy the current settings as JSON."
                    AppButton {
                        text: "Copy JSON"
                        enabled: Backend.daemon.running
                        onClicked: { Backend.copyText(Backend.daemon.configJson()); Backend.toast("Copied the configuration", false) }
                    }
                }
            }
            Item { Layout.preferredHeight: 8 }
        }
    }

    component Section: Card {
        id: sec
        property string title
        default property alias rows: col.data
        Layout.fillWidth: true
        padding: 18
        ColumnLayout {
            id: col
            width: parent.width
            spacing: 14
            Text { text: sec.title; font.pixelSize: 15; font.weight: Font.DemiBold; color: Theme.text }
        }
    }
    component Row1: RowLayout {
        id: r
        property string label
        property string hint
        default property alias controls: ctl.data
        Layout.fillWidth: true
        spacing: 16
        ColumnLayout {
            Layout.fillWidth: true
            spacing: 2
            Text { Layout.fillWidth: true; text: r.label; color: Theme.text; font.pixelSize: 13; wrapMode: Text.Wrap }
            Text { Layout.fillWidth: true; visible: r.hint.length > 0; text: r.hint; color: Theme.subtle; font.pixelSize: 12; wrapMode: Text.Wrap }
        }
        Row { id: ctl; spacing: 8 }
    }
}
