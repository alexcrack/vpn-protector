pragma ComponentBehavior: Bound
import QtQuick
import QtQuick.Controls.Basic
import QtQuick.Layouts

// The settings window: sidebar navigation and five pages. Closing hides
// it; the tray icon keeps running (Quit is in the tray menu).
ApplicationWindow {
    id: win
    width: 960
    height: 640
    minimumWidth: 780
    minimumHeight: 520
    visible: false
    title: "VPN Protector"
    color: Theme.bg
    font.family: Theme.font
    font.pixelSize: Theme.fontSize

    readonly property var pages: [
        { key: "status", title: "Status", icon: "M3 12h4l2.5-6 5 12 2.5-6H21" },
        { key: "rules", title: "Rules", icon: "M8 6h12M8 12h12M8 18h12M4 6h.01M4 12h.01M4 18h.01" },
        { key: "apps", title: "Apps", icon: "M4 4h6v6H4zM14 4h6v6h-6zM4 14h6v6H4zM14 14h6v6h-6z" },
        { key: "settings", title: "Settings", icon: "M4 7h10M18 7h2M4 17h4M12 17h8M16 5v4M10 15v4" },
        { key: "log", title: "Log", icon: "M5 4h14v16H5zM8 9h8M8 13h8M8 17h5" },
        { key: "about", title: "About", icon: "M12 3a9 9 0 1 0 0 18a9 9 0 1 0 0-18zM12 11v6M12 7.5v.5" }
    ]
    property int page: Math.max(0, Math.min(pages.length - 1, Backend.settings.lastPage))
    onPageChanged: Backend.settings.lastPage = page

    function showPage(key) {
        for (let i = 0; i < pages.length; ++i)
            if (pages[i].key === key)
                page = i
    }

    onClosing: (close) => { close.accepted = false; win.hide() }

    Connections {
        target: Backend
        function onShowWindow(page) {
            if (page)
                win.showPage(page)
            win.show()
            win.raise()
            win.requestActivate()
        }
        function onAddDomainRequested() {
            win.show()
            win.raise()
            win.requestActivate()
            addDomain.open()
        }
        function onToast(message, error) { toast.show(message, error) }
    }

    Shortcut { sequence: "Ctrl+1"; onActivated: win.page = 0 }
    Shortcut { sequence: "Ctrl+2"; onActivated: win.page = 1 }
    Shortcut { sequence: "Ctrl+3"; onActivated: win.page = 2 }
    Shortcut { sequence: "Ctrl+4"; onActivated: win.page = 3 }
    Shortcut { sequence: "Ctrl+5"; onActivated: win.page = 4 }
    Shortcut { sequence: "Ctrl+6"; onActivated: win.page = 5 }
    Shortcut { sequence: "Ctrl+N"; enabled: Backend.daemon.canModify; onActivated: { win.page = 1; rulesPage.addRule() } }
    Shortcut { sequences: [StandardKey.Find]; onActivated: stack.children[win.page].focusSearch() }
    Shortcut { sequence: "Ctrl+W"; onActivated: win.hide() }

    RowLayout {
        anchors.fill: parent
        spacing: 0

        Rectangle {
            Layout.fillHeight: true
            Layout.preferredWidth: 208
            color: Theme.sidebar
            Rectangle { anchors.right: parent.right; width: 1; height: parent.height; color: Theme.border }

            ColumnLayout {
                anchors.fill: parent
                anchors.margins: 12
                anchors.topMargin: 16
                spacing: 2

                RowLayout {
                    Layout.leftMargin: 8
                    Layout.bottomMargin: 16
                    spacing: 10
                    ShieldIcon { implicitWidth: 30; implicitHeight: 30 }
                    Text {
                        text: "VPN Protector"
                        font.pixelSize: 15
                        font.weight: Font.Bold
                        color: Theme.text
                    }
                }
                Repeater {
                    model: win.pages
                    delegate: NavItem {
                        required property var modelData
                        required property int index
                        Layout.fillWidth: true
                        text: modelData.title
                        iconPath: modelData.icon
                        active: win.page === index
                        onClicked: win.page = index
                    }
                }
                Item { Layout.fillHeight: true }

                // VPN state at the foot of the sidebar.
                Rectangle {
                    Layout.fillWidth: true
                    implicitHeight: foot.implicitHeight + 24
                    radius: 10
                    color: Theme.surface
                    border.color: Theme.border
                    ColumnLayout {
                        id: foot
                        anchors.fill: parent
                        anchors.margins: 12
                        spacing: 4
                        RowLayout {
                            spacing: 8
                            Rectangle {
                                implicitWidth: 8; implicitHeight: 8; radius: 4
                                color: StatusInfo.dotColor(Backend.iconState)
                            }
                            Text {
                                text: StatusInfo.shortState(Backend.iconState)
                                font.pixelSize: 13
                                font.weight: Font.DemiBold
                                color: Theme.text
                            }
                        }
                        Text {
                            Layout.fillWidth: true
                            text: StatusInfo.footLine(Backend.daemon.running, Backend.daemon.status)
                            font.pixelSize: 12
                            color: Theme.muted
                            elide: Text.ElideRight
                        }
                    }
                }
            }
        }

        StackLayout {
            id: stack
            Layout.fillWidth: true
            Layout.fillHeight: true
            currentIndex: win.page
            StatusPage { onOpenPage: (key) => win.showPage(key) }
            RulesPage { id: rulesPage }
            AppsPage { active: win.visible && win.page === 2 }
            SettingsPage {}
            LogPage {}
            AboutPage {}
        }
    }

    AddDomainDialog { id: addDomain }

    // Short messages at the bottom ("vk.com is now routed direct").
    Rectangle {
        id: toast
        property bool error: false
        function show(message, isError) {
            toastText.text = message
            error = isError
            opacity = 1
            hideTimer.restart()
        }
        anchors.horizontalCenter: parent.horizontalCenter
        anchors.bottom: parent.bottom
        anchors.bottomMargin: 20
        width: Math.min(toastText.implicitWidth + 32, win.width - 80)
        height: toastText.implicitHeight + 20
        radius: 10
        color: error ? Theme.redSoft : (Theme.dark ? "#2f333c" : "#111827")
        opacity: 0
        visible: opacity > 0
        Behavior on opacity { NumberAnimation { duration: 180 } }
        Text {
            id: toastText
            anchors.centerIn: parent
            width: parent.width - 32
            wrapMode: Text.Wrap
            horizontalAlignment: Text.AlignHCenter
            color: toast.error ? Theme.redText : "#ffffff"
            font.pixelSize: 13
        }
        Timer { id: hideTimer; interval: 4000; onTriggered: toast.opacity = 0 }
    }
}
