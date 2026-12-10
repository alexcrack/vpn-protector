import QtQuick
import QtQuick.Shapes

// The shield with a lightning bolt (same paths as the tray icon).
Item {
    id: icon
    property color shieldColor: Theme.accent
    property color boltColor: "#ffffff"
    property bool outline: false
    property bool slashed: false
    implicitWidth: 24
    implicitHeight: 24

    Shape {
        anchors.fill: parent
        preferredRendererType: Shape.CurveRenderer
        transform: Scale { xScale: icon.width / 24; yScale: icon.height / 24 }
        ShapePath {
            fillColor: icon.outline ? "transparent" : icon.shieldColor
            strokeColor: icon.outline ? icon.shieldColor : "transparent"
            strokeWidth: icon.outline ? 1.8 : 0
            joinStyle: ShapePath.RoundJoin
            PathSvg { path: "M12 2.5l8 3v6c0 5-3.5 8.6-8 10-4.5-1.4-8-5-8-10v-6z" }
        }
        ShapePath {
            fillColor: icon.boltColor
            strokeColor: "transparent"
            PathSvg { path: "M13.3 6.2L8.4 13h3.2l-1 4.8 4.9-6.9h-3.3z" }
        }
        ShapePath {
            strokeColor: icon.slashed ? icon.shieldColor : "transparent"
            strokeWidth: 2
            capStyle: ShapePath.RoundCap
            fillColor: "transparent"
            PathSvg { path: "M4 4L20 20" }
        }
    }
}
