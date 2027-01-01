pragma Singleton

import QtQuick

QtObject {
    // Exact nullplane.dev Obsidian / Ultramarine / Archival Alabaster Palette
    readonly property color obsidian: "#060812"
    readonly property color railBg: "#05070f"
    readonly property color deepSurface: "#0a0e1e"
    readonly property color glass: "#780a0f22"
    readonly property color glassHover: "#a8101730"
    readonly property color pillTrack: "#cc04060e"

    // Luminous Archival Alabaster & Refined Neutral Inks
    readonly property color alabaster: "#f6f4ec"
    readonly property color alabasterPure: "#ffffff"
    readonly property color alabasterSoft: "#d4ddf4"
    readonly property color muted: "#8c98b8"
    readonly property color dim: "#5c6886"

    // Brand Cobalt Accents (1:1 with nullplane.dev #3b63ff)
    readonly property color cobalt: "#3b63ff"
    readonly property color cobaltBright: "#5e82ff"
    readonly property color cobaltIce: "#9bb6ff"
    readonly property color cobaltGlass: "#243b63ff"
    readonly property color cobaltRim: "#5c8aa8ff"

    // Architectural Hairlines
    readonly property color hairline: "#1ef6f4ec"
    readonly property color hairlineSoft: "#10f6f4ec"
    readonly property color hairlineStrong: "#34f6f4ec"
    readonly property color navActiveFill: "#14f6f4ec"

    // Radii
    readonly property int radiusSm: 8
    readonly property int radiusMd: 12
    readonly property int radiusLg: 14
    readonly property int radiusPill: 999
}
