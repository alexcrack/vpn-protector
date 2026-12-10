pragma ComponentBehavior: Bound
import QtQuick
import QtQuick.Controls.Basic
import QtQuick.Layouts

// Apps: menu apps or running programs, each with a Default / Direct /
// VPN only selector that writes an app rule.
Page {
    id: page
    property bool active: false
    onActiveChanged: Backend.appsVisible = active
    background: null
    padding: 26
    topPadding: 22
    readonly property var model: Backend.apps
    readonly property bool canEdit: Backend.daemon.running && Backend.daemon.canModify

    function focusSearch() { search.forceActiveFocus() }
    function setRoute(ruleValue, route) {
        if (route === "")
            Backend.daemon.removeRule("app", ruleValue)
        else
            Backend.daemon.addRule({ type: "app", value: ruleValue, action: route, enabled: true })
    }

    ColumnLayout {
        anchors.fill: parent
        spacing: 14

        RowLayout {
            Layout.fillWidth: true
            ColumnLayout {
                spacing: 2
                Text { text: "Apps"; font.pixelSize: 22; font.weight: Font.Bold; color: Theme.text }
                Text {
                    text: "Default follows the mode (" + StatusInfo.modeText(Backend.daemon.status).toLowerCase() + "). VPN only is blocked while the VPN is down."
                    color: Theme.muted
                }
            }
            Item { Layout.fillWidth: true }
        }

        RowLayout {
            Layout.fillWidth: true
            spacing: 10
            Field {
                id: search
                Layout.fillWidth: true
                placeholderText: "Search apps (Ctrl+F)"
                onTextChanged: page.model.search = text
                Keys.onEscapePressed: text = ""
            }
            Segmented {
                options: [{ text: "Menu apps", value: false }, { text: "Running", value: true }]
                value: page.model.running
                onActivated: (v) => page.model.running = v
            }
        }

        Card {
            Layout.fillWidth: true
            Layout.fillHeight: true
            padding: 0
            clip: true
            ListView {
                id: list
                anchors.fill: parent
                model: page.model
                clip: true
                reuseItems: true
                ScrollBar.vertical: ScrollBar {}
                delegate: Rectangle {
                    id: row
                    required property string name
                    required property string detail
                    required property string iconName
                    required property string ruleValue
                    required property string route
                    required property string live
                    required property bool liveVpn
                    width: list.width
                    height: 56
                    color: hover.hovered ? Theme.divider : "transparent"
                    HoverHandler { id: hover }
                    RowLayout {
                        anchors.fill: parent
                        anchors.leftMargin: 16
                        anchors.rightMargin: 16
                        spacing: 12
                        Item {
                            Layout.preferredWidth: 28
                            Layout.preferredHeight: 28
                            Image {
                                id: appIcon
                                anchors.fill: parent
                                source: row.iconName ? "image://icon/" + encodeURIComponent(row.iconName) : ""
                                sourceSize: Qt.size(56, 56)
                                asynchronous: true
                            }
                            // No icon: a tile with the first letter.
                            Rectangle {
                                anchors.fill: parent
                                visible: appIcon.status !== Image.Ready || appIcon.implicitWidth <= 1
                                radius: 7
                                color: Theme.greySoft
                                Text {
                                    anchors.centerIn: parent
                                    text: row.name.charAt(0).toUpperCase()
                                    font.pixelSize: 14
                                    font.weight: Font.DemiBold
                                    color: Theme.muted
                                }
                            }
                        }
                        ColumnLayout {
                            Layout.fillWidth: true
                            spacing: 2
                            Text { Layout.fillWidth: true; text: row.name; color: Theme.text; font.pixelSize: 13; font.weight: Font.Medium; elide: Text.ElideRight }
                            Text { Layout.fillWidth: true; text: row.detail; color: Theme.subtle; font.pixelSize: 12; elide: Text.ElideMiddle }
                        }
                        Text {
                            Layout.preferredWidth: 150
                            horizontalAlignment: Text.AlignRight
                            text: row.live
                            color: row.live === "not running" ? Theme.disabledText : row.liveVpn ? Theme.vpn : Theme.muted
                            font.pixelSize: 12
                            elide: Text.ElideRight
                        }
                        Segmented {
                            small: true
                            enabled: page.canEdit
                            options: [{ text: "Default", value: "" }, { text: "Direct", value: "direct" }, { text: "VPN only", value: "vpn" }]
                            colors: ({ "direct": Theme.direct, "vpn": Theme.vpn })
                            value: row.route
                            onActivated: (v) => page.setRoute(row.ruleValue, v)
                        }
                    }
                    Rectangle { anchors.bottom: parent.bottom; x: 16; width: parent.width - 32; height: 1; color: Theme.divider }
                }
                Text {
                    anchors.centerIn: parent
                    visible: list.count === 0
                    text: page.model.running && !Backend.daemon.running ? "The daemon is not running." : "No apps found."
                    color: Theme.subtle
                }
            }
        }
        Text {
            Layout.fillWidth: true
            wrapMode: Text.Wrap
            text: page.model.running
                  ? "A running program's rule matches it by program name (or script name for Python, Node and other interpreters)."
                  : "A menu app's rule matches everything started from its menu entry, including helper processes."
            color: Theme.subtle
            font.pixelSize: 12
        }
    }
}
