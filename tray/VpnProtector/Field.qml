import QtQuick
import QtQuick.Controls.Basic

TextField {
    id: f
    property bool mono: false
    property bool invalid: false
    font.family: mono ? Theme.mono : Theme.font
    font.pixelSize: mono ? 12 : Theme.fontSize
    color: Theme.text
    placeholderTextColor: Theme.subtle
    selectionColor: Theme.accent
    selectedTextColor: "#ffffff"
    leftPadding: 12
    rightPadding: 12
    topPadding: 7
    bottomPadding: 7
    background: Rectangle {
        implicitHeight: 32
        implicitWidth: 200
        radius: Theme.smallRadius
        color: f.enabled ? Theme.input : Theme.greySoft
        border.color: f.invalid ? Theme.red : f.activeFocus ? Theme.accent : Theme.inputBorder
        border.width: f.activeFocus || f.invalid ? 1.5 : 1
    }
}
