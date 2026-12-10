import QtQuick
import QtQuick.Effects

// A card lit from two corners: a radial glow of `glow` from the top left
// and a weaker one of `glow2` from the bottom right, over the surface
// colour, with a tinted border and a soft shadow.
Item {
    id: card
    property color glow: Theme.accent
    property color glow2: glow
    property real glowStrength: Theme.dark ? 0.22 : 0.16
    property real glow2Strength: Theme.dark ? 0.16 : 0.12
    property bool lit: true
    property int padding: 16
    default property alias content: inner.data

    implicitHeight: inner.childrenRect.height + 2 * padding
    implicitWidth: inner.childrenRect.width + 2 * padding

    RectangularShadow {
        anchors.fill: bg
        radius: bg.radius
        offset.y: 10
        blur: 28
        spread: -10
        color: Qt.rgba(0.06, 0.09, 0.13, Theme.dark ? 0.6 : 0.22)
        visible: card.lit
    }

    Rectangle {
        id: bg
        anchors.fill: parent
        radius: Theme.radius
        color: Theme.surface
    }

    Canvas {
        id: canvas
        anchors.fill: parent
        visible: card.lit
        // Repaint when anything that affects the picture changes.
        property var key: [card.glow, card.glow2, card.glowStrength, card.glow2Strength, Theme.surface, width, height]
        onKeyChanged: requestPaint()
        onPaint: {
            const ctx = getContext("2d")
            const w = width, h = height, r = Theme.radius
            ctx.reset()
            ctx.beginPath()
            ctx.roundedRect(0, 0, w, h, r, r)
            ctx.clip()
            // CSS radial-gradient(120% 140% at <corner>, c, transparent 55%):
            // an ellipse with radii 1.2·w × 1.4·h, faded out at 55 %.
            const corner = (cx, cy, c, a) => {
                ctx.save()
                ctx.translate(cx, cy)
                ctx.scale(1.2 * w, 1.4 * h)
                const g = ctx.createRadialGradient(0, 0, 0, 0, 0, 1)
                g.addColorStop(0, Qt.rgba(c.r, c.g, c.b, a))
                g.addColorStop(0.55, Qt.rgba(c.r, c.g, c.b, 0))
                ctx.fillStyle = g
                ctx.fillRect(-1, -1, 2, 2)
                ctx.restore()
            }
            corner(0, 0, card.glow, card.glowStrength)
            corner(w, h, card.glow2, card.glow2Strength)
        }
    }

    Rectangle {
        anchors.fill: parent
        radius: Theme.radius
        color: "transparent"
        border.color: card.lit ? Qt.tint(Theme.border, Qt.rgba(card.glow.r, card.glow.g, card.glow.b, 0.45)) : Theme.border
    }

    Item {
        id: inner
        anchors.fill: parent
        anchors.margins: card.padding
    }
}
