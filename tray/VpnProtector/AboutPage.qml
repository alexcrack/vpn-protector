import QtQuick
import QtQuick.Controls.Basic
import QtQuick.Layouts

// About: what the app is, versions, how it works, data sources, and a
// "Copy system info" button for bug reports.
Page {
    id: page
    background: null
    padding: 26
    topPadding: 22
    function focusSearch() {}

    ScrollView {
        anchors.fill: parent
        contentWidth: availableWidth
        ColumnLayout {
            width: parent.width
            spacing: 14

            GlowCard {
                Layout.fillWidth: true
                padding: 24
                glow: Theme.accent
                RowLayout {
                    width: parent.width
                    spacing: 20
                    Rectangle {
                        implicitWidth: 76; implicitHeight: 76; radius: 20
                        color: Theme.accent
                        ShieldIcon { anchors.centerIn: parent; width: 52; height: 52; shieldColor: "#ffffff"; boltColor: Theme.accent }
                    }
                    ColumnLayout {
                        Layout.fillWidth: true
                        spacing: 4
                        Text { text: "VPN Protector"; font.pixelSize: 24; font.weight: Font.Bold; color: Theme.text }
                        Text {
                            Layout.fillWidth: true
                            wrapMode: Text.Wrap
                            text: "Split tunnelling and a per-app kill switch that work alongside your VPN client."
                            color: Theme.muted
                            font.pixelSize: 14
                        }
                        Flow {
                            Layout.fillWidth: true
                            Layout.topMargin: 6
                            spacing: 6
                            Pill { text: "Tray " + Backend.version; tint: Theme.accentSoft; fg: Theme.accentText }
                            Pill {
                                text: Backend.daemon.running && Backend.daemon.status.version
                                      ? "Daemon " + Backend.daemon.status.version : "Daemon not running"
                            }
                            Pill { text: "Qt " + Backend.qtVersion }
                        }
                    }
                }
            }

            Card {
                Layout.fillWidth: true
                padding: 18
                ColumnLayout {
                    width: parent.width
                    spacing: 10
                    Text { text: "How it works"; font.pixelSize: 15; font.weight: Font.DemiBold; color: Theme.text }
                    Repeater {
                        model: [
                            "It never touches VPN keys or configs: your VPN client connects as usual.",
                            "vpn-protectord decides in the kernel (nftables, policy routing, cgroups) which traffic leaves through the VPN and which goes direct.",
                            "Domain rules work through its local DNS proxy, which resolves over encrypted DNS (DoH).",
                            "VPN-only apps and sites are blocked while the VPN is down, so they never leak outside it."
                        ]
                        delegate: RowLayout {
                            id: point
                            required property string modelData
                            Layout.fillWidth: true
                            spacing: 10
                            Rectangle { Layout.alignment: Qt.AlignTop; Layout.topMargin: 7; implicitWidth: 6; implicitHeight: 6; radius: 3; color: Theme.accent }
                            Text { Layout.fillWidth: true; text: point.modelData; wrapMode: Text.Wrap; color: Theme.text; font.pixelSize: 13 }
                        }
                    }
                }
            }

            Card {
                Layout.fillWidth: true
                padding: 18
                ColumnLayout {
                    width: parent.width
                    spacing: 8
                    Text { text: "Data and components"; font.pixelSize: 15; font.weight: Font.DemiBold; color: Theme.text }
                    Info { k: "Country data"; v: "Regional Internet Registries' delegation statistics (AFRINIC, APNIC, ARIN, LACNIC, RIPE NCC)" }
                    Info { k: "Daemon"; v: "Go · nftables and routing over Netlink · NetworkManager and systemd-resolved over D-Bus" }
                    Info { k: "Tray app"; v: "Qt " + Backend.qtVersion + " · C++ and QML" }
                    Info { k: "License"; v: "GNU General Public License, version 3 or later" }
                    Info { k: "Settings"; v: "/etc/vpn-protector/config.json (daemon) · ~/.config/vpn-protector/tray.conf (tray)" }
                }
            }

            Card {
                Layout.fillWidth: true
                padding: 18
                RowLayout {
                    width: parent.width
                    spacing: 16
                    ColumnLayout {
                        Layout.fillWidth: true
                        spacing: 2
                        Text { text: "Reporting a problem?"; font.pixelSize: 15; font.weight: Font.DemiBold; color: Theme.text }
                        Text {
                            Layout.fillWidth: true
                            wrapMode: Text.Wrap
                            text: "Copy the versions and the current state, and attach the log (Log → Save as…)."
                            color: Theme.subtle
                            font.pixelSize: 12
                        }
                    }
                    AppButton {
                        text: "Copy system info"
                        onClicked: { Backend.copyText(Backend.systemInfo()); Backend.toast("Copied the system info", false) }
                    }
                }
            }
            Item { Layout.preferredHeight: 8 }
        }
    }

    component Info: RowLayout {
        id: info
        property string k
        property string v
        Layout.fillWidth: true
        spacing: 16
        Text { Layout.preferredWidth: 120; Layout.alignment: Qt.AlignTop; text: info.k; color: Theme.muted; font.pixelSize: 13 }
        Text { Layout.fillWidth: true; text: info.v; wrapMode: Text.Wrap; color: Theme.text; font.pixelSize: 13 }
    }
}
