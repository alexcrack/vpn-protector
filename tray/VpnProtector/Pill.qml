import QtQuick

// A small rounded label.
Rectangle {
    property alias text: t.text
    property color fg: Theme.muted
    property color tint: Theme.greySoft
    property bool bold: false
    implicitWidth: t.implicitWidth + 20
    implicitHeight: t.implicitHeight + 6
    radius: height / 2
    color: tint
    Text {
        id: t
        anchors.centerIn: parent
        font.family: Theme.font
        font.pixelSize: 12
        font.weight: parent.bold ? Font.DemiBold : Font.Medium
        color: parent.fg
    }
}
