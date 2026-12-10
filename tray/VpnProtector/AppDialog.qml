import QtQuick
import QtQuick.Controls.Basic
import QtQuick.Layouts

// A modal dialog in the app's style: title, content and a button row.
Popup {
    id: d
    property string title
    default property alias content: body.data
    property alias buttons: btns.data
    parent: Overlay.overlay
    anchors.centerIn: parent
    width: 480
    modal: true
    focus: true
    padding: 22
    closePolicy: Popup.CloseOnEscape
    Overlay.modal: Rectangle { color: Qt.rgba(0.05, 0.07, 0.1, Theme.dark ? 0.6 : 0.35) }
    background: Rectangle { color: Theme.surface; radius: 14; border.color: Theme.border }
    enter: Transition { NumberAnimation { property: "opacity"; from: 0; to: 1; duration: 120 } }

    contentItem: ColumnLayout {
        spacing: 16
        Text { text: d.title; font.pixelSize: 17; font.weight: Font.DemiBold; color: Theme.text }
        ColumnLayout { id: body; Layout.fillWidth: true; spacing: 12 }
        Row {
            id: btns
            Layout.alignment: Qt.AlignRight
            Layout.topMargin: 4
            spacing: 8
        }
    }
}
