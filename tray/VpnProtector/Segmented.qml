pragma ComponentBehavior: Bound
import QtQuick
import QtQuick.Controls.Basic

// Segmented control: options [{text, value}], value is the selected one.
// Emits activated(value) on user clicks only.
Rectangle {
    id: seg
    property var options: []
    property var value
    property bool small: false
    property bool fill: false
    // Optional per-value text colours for the selected segment.
    property var colors: ({})
    signal activated(var value)

    implicitWidth: row.implicitWidth + 6
    implicitHeight: row.implicitHeight + 6
    radius: Theme.smallRadius + 2
    color: Theme.segBg

    Row {
        id: row
        x: 3; y: 3
        width: seg.fill ? seg.width - 6 : implicitWidth
        Repeater {
            model: seg.options
            delegate: AbstractButton {
                id: opt
                required property var modelData
                readonly property bool selected: seg.value === modelData.value
                width: seg.fill ? row.width / seg.options.length : implicitWidth
                implicitWidth: label.implicitWidth + (seg.small ? 20 : 26)
                implicitHeight: seg.small ? 24 : 28
                enabled: seg.enabled
                hoverEnabled: true
                Accessible.role: Accessible.RadioButton
                Accessible.name: modelData.text
                Accessible.checked: selected
                onClicked: if (!selected) seg.activated(modelData.value)
                background: Rectangle {
                    radius: Theme.smallRadius
                    color: opt.selected ? Theme.segActive : opt.hovered && opt.enabled ? Qt.rgba(0.5, 0.5, 0.5, 0.08) : "transparent"
                    border.color: opt.selected && Theme.dark ? Theme.border : "transparent"
                    layer.enabled: false
                }
                contentItem: Text {
                    id: label
                    text: opt.modelData.text
                    font.family: Theme.font
                    font.pixelSize: seg.small ? 12 : 13
                    font.weight: opt.selected ? Font.DemiBold : Font.Medium
                    color: !opt.enabled ? Theme.disabledText
                         : opt.selected ? (seg.colors[opt.modelData.value] !== undefined ? seg.colors[opt.modelData.value] : Theme.text)
                         : Theme.subtle
                    horizontalAlignment: Text.AlignHCenter
                    verticalAlignment: Text.AlignVCenter
                }
            }
        }
    }
}
