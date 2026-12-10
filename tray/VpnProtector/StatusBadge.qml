import QtQuick
import QtQuick.Effects

// The shield on the Status page. While protected, a soft glow breathes
// behind it and a light glint sweeps across the shield every few seconds
// (the glint needs GPU rendering; the software renderer just omits it).
Rectangle {
    id: badge
    property string state
    // Animate only while someone can see it.
    property bool animate: true
    readonly property bool shining: state === "vpn-up" && animate
    readonly property int shieldSize: 60

    implicitWidth: 88
    implicitHeight: 88
    radius: 22
    color: StatusInfo.stateTint(state)

    // Glow behind the shield.
    Rectangle {
        id: glow
        anchors.centerIn: parent
        width: badge.shieldSize + 8
        height: width
        radius: width / 2
        color: StatusInfo.stateColor(badge.state)
        opacity: 0
        visible: badge.shining
        SequentialAnimation on opacity {
            running: badge.shining
            loops: Animation.Infinite
            NumberAnimation { from: 0.06; to: 0.22; duration: 1400; easing.type: Easing.InOutSine }
            NumberAnimation { from: 0.22; to: 0.06; duration: 1400; easing.type: Easing.InOutSine }
        }
        SequentialAnimation on scale {
            running: badge.shining
            loops: Animation.Infinite
            NumberAnimation { from: 0.92; to: 1.08; duration: 1400; easing.type: Easing.InOutSine }
            NumberAnimation { from: 1.08; to: 0.92; duration: 1400; easing.type: Easing.InOutSine }
        }
    }

    ShieldIcon {
        id: shield
        anchors.centerIn: parent
        width: badge.shieldSize
        height: badge.shieldSize
        shieldColor: StatusInfo.stateColor(badge.state)
        opacity: badge.state === "disabled" || badge.state === "daemon-down" ? 0.6 : 1
        slashed: badge.state === "daemon-down"
    }

    // The glint: a diagonal light band, masked to the shield's shape.
    ShieldIcon {
        id: mask
        anchors.fill: shield
        boltColor: "transparent"
        visible: false
        layer.enabled: true
    }
    Item {
        id: band
        anchors.fill: shield
        visible: false
        layer.enabled: true
        clip: true
        Rectangle {
            id: streak
            width: band.width * 0.45
            height: band.height * 2
            y: -band.height / 2
            x: -width * 1.5
            rotation: 25
            gradient: Gradient {
                orientation: Gradient.Horizontal
                GradientStop { position: 0.0; color: "#00ffffff" }
                GradientStop { position: 0.5; color: "#b3ffffff" }
                GradientStop { position: 1.0; color: "#00ffffff" }
            }
        }
    }
    MultiEffect {
        anchors.fill: shield
        source: band
        maskEnabled: true
        maskSource: mask
        visible: badge.shining
    }
    SequentialAnimation {
        running: badge.shining
        loops: Animation.Infinite
        PauseAnimation { duration: 900 }
        NumberAnimation {
            target: streak; property: "x"
            from: -streak.width * 1.5; to: band.width + streak.width * 0.5
            duration: 1300; easing.type: Easing.InOutSine
        }
        PauseAnimation { duration: 2400 }
    }
}
