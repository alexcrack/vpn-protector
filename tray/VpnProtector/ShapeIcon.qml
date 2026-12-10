import QtQuick
import QtQuick.Shapes

// A 24×24 stroke icon from an SVG path, drawn at 16 px.
Shape {
    id: icon
    property string path
    property color color: Theme.muted
    property real size: 16
    width: size; height: size
    preferredRendererType: Shape.CurveRenderer
    transform: Scale { xScale: icon.size / 24; yScale: icon.size / 24 }
    ShapePath {
        strokeColor: icon.color
        strokeWidth: 2
        fillColor: "transparent"
        capStyle: ShapePath.RoundCap
        joinStyle: ShapePath.RoundJoin
        PathSvg { path: icon.path }
    }
}
