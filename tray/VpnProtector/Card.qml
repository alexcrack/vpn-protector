import QtQuick

// A white rounded panel.
Rectangle {
    id: card
    default property alias content: inner.data
    property int padding: 16
    color: Theme.surface
    border.color: Theme.border
    radius: Theme.radius
    implicitHeight: inner.childrenRect.height + 2 * padding
    implicitWidth: inner.childrenRect.width + 2 * padding

    Item {
        id: inner
        anchors.fill: parent
        anchors.margins: card.padding
    }
}
