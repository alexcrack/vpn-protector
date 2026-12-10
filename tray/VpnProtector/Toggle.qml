import QtQuick
import QtQuick.Controls.Basic

// A switch: pill track, white knob.
Switch {
    id: s
    property bool small: false
    hoverEnabled: true
    padding: 0
    indicator: Rectangle {
        implicitWidth: s.small ? 32 : 40
        implicitHeight: s.small ? 18 : 22
        x: s.leftPadding
        y: (s.height - height) / 2
        radius: height / 2
        color: !s.enabled ? Theme.greySoft : s.checked ? Theme.accent : Theme.inputBorder
        opacity: s.enabled ? 1 : 0.7
        Rectangle {
            width: parent.height - 4
            height: width
            radius: width / 2
            y: 2
            x: s.checked ? parent.width - width - 2 : 2
            color: "#ffffff"
            Behavior on x { NumberAnimation { duration: 120 } }
        }
    }
    contentItem: Text {
        text: s.text
        visible: s.text.length > 0
        leftPadding: s.indicator.width + 8
        font.family: Theme.font
        font.pixelSize: Theme.fontSize
        color: s.enabled ? Theme.text : Theme.disabledText
        verticalAlignment: Text.AlignVCenter
    }
}
