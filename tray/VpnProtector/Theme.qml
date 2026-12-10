pragma Singleton
import QtQuick

// Colours and metrics of the tray window (docs/PLAN.md §9): a light and a
// dark variant, following the desktop's colour scheme.
QtObject {
    // The colour scheme when the platform reports one, else the palette's
    // brightness.
    readonly property SystemPalette palette: SystemPalette {}
    readonly property bool dark: Application.styleHints.colorScheme === Qt.ColorScheme.Dark
                                 || (Application.styleHints.colorScheme === Qt.ColorScheme.Unknown
                                     && palette.window.hslLightness < 0.5)

    readonly property color bg: dark ? "#111317" : "#f4f5f7"
    readonly property color sidebar: dark ? "#15171c" : "#f9fafb"
    readonly property color surface: dark ? "#1a1d23" : "#ffffff"
    readonly property color border: dark ? "#2a2e36" : "#e5e7eb"
    readonly property color divider: dark ? "#23262d" : "#f1f2f4"
    readonly property color input: dark ? "#14161a" : "#ffffff"
    readonly property color inputBorder: dark ? "#363b45" : "#d1d5db"
    readonly property color text: dark ? "#e5e7eb" : "#111827"
    readonly property color muted: dark ? "#a1a6b0" : "#4b5563"
    readonly property color subtle: dark ? "#8a909b" : "#6b7280"
    readonly property color disabledText: dark ? "#5d626c" : "#9ca3af"

    readonly property color accent: dark ? "#6366f1" : "#4f46e5"
    readonly property color accentSoft: dark ? "#23264a" : "#eef2ff"
    readonly property color accentText: dark ? "#c7d2fe" : "#3730a3"
    readonly property color selection: dark ? "#20233d" : "#f5f7ff"

    readonly property color green: dark ? "#22c55e" : "#16a34a"
    readonly property color greenSoft: dark ? "#12301f" : "#dcfce7"
    readonly property color greenText: dark ? "#86efac" : "#15803d"
    readonly property color amber: dark ? "#f59e0b" : "#d97706"
    readonly property color amberSoft: dark ? "#3a2a0c" : "#fef3c7"
    readonly property color amberText: dark ? "#fcd34d" : "#78350f"
    readonly property color red: dark ? "#f87171" : "#dc2626"
    readonly property color redSoft: dark ? "#3b1717" : "#fee2e2"
    readonly property color redText: dark ? "#fca5a5" : "#991b1b"
    readonly property color grey: dark ? "#9ca3af" : "#6b7280"
    readonly property color greySoft: dark ? "#25282e" : "#f3f4f6"

    // Routes: direct is always blue, VPN only always violet.
    readonly property color direct: dark ? "#7dd3fc" : "#075985"
    readonly property color directSoft: dark ? "#0c2a3a" : "#e0f2fe"
    readonly property color vpn: dark ? "#c4b5fd" : "#5b21b6"
    readonly property color vpnSoft: dark ? "#2a1f45" : "#ede9fe"

    readonly property color segBg: dark ? "#22252c" : "#e9ebef"
    readonly property color segActive: dark ? "#353943" : "#ffffff"

    readonly property int radius: 12
    readonly property int smallRadius: 8
    readonly property string font: Qt.fontFamilies().indexOf("Inter") >= 0 ? "Inter" : Qt.application.font.family
    readonly property string mono: "monospace"
    readonly property int fontSize: 13
}
