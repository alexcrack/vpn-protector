import QtQuick
import QtQuick.Controls.Basic

Button {
    id: b
    property bool primary: false
    property bool danger: false
    font.family: Theme.font
    font.pixelSize: Theme.fontSize
    font.weight: Font.Medium
    leftPadding: 14
    rightPadding: 14
    topPadding: 7
    bottomPadding: 7
    hoverEnabled: true

    contentItem: Text {
        text: b.text
        font: b.font
        color: !b.enabled ? Theme.disabledText : b.primary ? "#ffffff" : b.danger ? Theme.red : Theme.text
        horizontalAlignment: Text.AlignHCenter
        verticalAlignment: Text.AlignVCenter
        elide: Text.ElideRight
    }
    background: Rectangle {
        implicitHeight: 32
        radius: Theme.smallRadius
        color: !b.enabled ? Theme.greySoft
             : b.primary ? (b.down ? Qt.darker(Theme.accent, 1.15) : b.hovered ? Qt.lighter(Theme.accent, 1.08) : Theme.accent)
             : (b.down ? Theme.segBg : b.hovered ? Theme.divider : Theme.surface)
        border.color: b.primary && b.enabled ? Theme.accent : Theme.inputBorder
        border.width: 1
    }
}
