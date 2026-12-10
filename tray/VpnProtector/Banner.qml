import QtQuick
import QtQuick.Layouts

// An inline message: kind "info", "warn" or "error"; optional link.
Rectangle {
    id: b
    property string kind: "info"
    property alias text: msg.text
    property string linkText: ""
    signal linkActivated()
    readonly property color fg: kind === "error" ? Theme.redText : kind === "warn" ? Theme.amberText : Theme.accentText
    color: kind === "error" ? Theme.redSoft : kind === "warn" ? Theme.amberSoft : Theme.accentSoft
    radius: 10
    implicitHeight: lay.implicitHeight + 20
    Layout.fillWidth: true

    RowLayout {
        id: lay
        anchors.fill: parent
        anchors.margins: 10
        anchors.leftMargin: 14
        anchors.rightMargin: 14
        spacing: 12
        Text {
            id: msg
            Layout.fillWidth: true
            wrapMode: Text.Wrap
            textFormat: Text.StyledText
            font.family: Theme.font
            font.pixelSize: Theme.fontSize
            color: b.fg
        }
        Text {
            visible: b.linkText.length > 0
            text: b.linkText
            font.family: Theme.font
            font.pixelSize: Theme.fontSize
            font.weight: Font.DemiBold
            font.underline: linkArea.containsMouse
            color: b.fg
            MouseArea {
                id: linkArea
                anchors.fill: parent
                hoverEnabled: true
                cursorShape: Qt.PointingHandCursor
                onClicked: b.linkActivated()
            }
            Accessible.role: Accessible.Link
            Accessible.name: b.linkText
        }
    }
}
