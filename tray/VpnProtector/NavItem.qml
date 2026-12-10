import QtQuick
import QtQuick.Controls.Basic
import QtQuick.Shapes

// Sidebar entry: icon (SVG path, 24×24 stroke) and label.
AbstractButton {
    id: n
    property string iconPath
    property bool active: false
    property string shortcutHint: ""
    implicitHeight: 36
    hoverEnabled: true
    Accessible.role: Accessible.PageTab
    Accessible.name: text

    background: Rectangle {
        radius: Theme.smallRadius
        color: n.active ? Theme.accentSoft : n.hovered ? Theme.divider : "transparent"
    }
    contentItem: Row {
        leftPadding: 12
        spacing: 10
        Shape {
            width: 18; height: 18
            anchors.verticalCenter: parent.verticalCenter
            preferredRendererType: Shape.CurveRenderer
            transform: Scale { xScale: 0.75; yScale: 0.75 }
            ShapePath {
                strokeColor: n.active ? Theme.accentText : Theme.muted
                strokeWidth: 2.2
                fillColor: "transparent"
                capStyle: ShapePath.RoundCap
                joinStyle: ShapePath.RoundJoin
                PathSvg { path: n.iconPath }
            }
        }
        Text {
            anchors.verticalCenter: parent.verticalCenter
            text: n.text
            font.family: Theme.font
            font.pixelSize: 14
            font.weight: n.active ? Font.DemiBold : Font.Normal
            color: n.active ? Theme.accentText : Theme.text
        }
    }
}
