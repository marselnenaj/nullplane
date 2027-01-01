import QtQuick
import QtQuick.Controls
import QtQuick.Layouts

ApplicationWindow {
    id: root
    width: 1160
    height: 760
    minimumWidth: 960
    minimumHeight: 640
    visible: true
    color: Theme.obsidian
    title: "Nullplane"

    property string toastText: ""

    Timer {
        id: toastTimer
        interval: 2600
        onTriggered: root.toastText = ""
    }

    Connections {
        target: bridge
        function onToastTriggered(message) {
            root.toastText = message
            toastTimer.restart()
        }
    }

    RowLayout {
        anchors.fill: parent
        spacing: 0

        // Calm 200px Obsidian Sidebar
        Rectangle {
            id: sidebar
            Layout.preferredWidth: 200
            Layout.fillHeight: true
            color: Theme.railBg

            // Quiet upper-left cobalt breath
            Canvas {
                anchors.fill: parent
                onWidthChanged: requestPaint()
                onHeightChanged: requestPaint()
                onPaint: {
                    var ctx = getContext("2d")
                    ctx.clearRect(0, 0, width, height)
                    var g = ctx.createRadialGradient(width * 0.25, 0, 8, width * 0.25, 24, width * 1.35)
                    g.addColorStop(0.0, "rgba(59, 99, 255, 0.14)")
                    g.addColorStop(0.55, "rgba(18, 36, 128, 0.05)")
                    g.addColorStop(1.0, "rgba(5, 7, 15, 0.0)")
                    ctx.fillStyle = g
                    ctx.fillRect(0, 0, width, height)
                }
            }

            // Razor-thin vertical architectural divider
            Rectangle {
                anchors.top: parent.top
                anchors.bottom: parent.bottom
                anchors.right: parent.right
                width: 1
                color: Theme.hairline
            }

            ColumnLayout {
                anchors.fill: parent
                anchors.leftMargin: 14
                anchors.rightMargin: 14
                anchors.topMargin: 24
                anchors.bottomMargin: 20
                spacing: 3

                // Exact Horizon-Shear Brand Lockup (#f5f6fa + #3b63ff)
                RowLayout {
                    Layout.fillWidth: true
                    Layout.leftMargin: 6
                    Layout.bottomMargin: 24
                    spacing: 10

                    Canvas {
                        id: brandMark
                        Layout.preferredWidth: 24
                        Layout.preferredHeight: 24
                        antialiasing: true
                        onWidthChanged: requestPaint()
                        onHeightChanged: requestPaint()
                        onPaint: {
                            var ctx = getContext("2d")
                            ctx.clearRect(0, 0, width, height)
                            ctx.save()
                            var s = width / 64.0
                            ctx.scale(s, s)

                            // Upper hemisphere: #f5f6fa (M10 29.6 A18.5 18.5 0 0 1 47 29.6 Z)
                            ctx.fillStyle = "#f5f6fa"
                            ctx.beginPath()
                            ctx.arc(28.5, 29.6, 18.5, Math.PI, 0, false)
                            ctx.closePath()
                            ctx.fill()

                            // Lower hemisphere: #3b63ff (M54 34.4 A18.5 18.5 0 0 1 17 34.4 Z)
                            ctx.fillStyle = "#3b63ff"
                            ctx.beginPath()
                            ctx.arc(35.5, 34.4, 18.5, 0, Math.PI, false)
                            ctx.closePath()
                            ctx.fill()

                            ctx.restore()
                        }
                    }

                    Text {
                        text: "Nullplane"
                        color: Theme.alabaster
                        font.family: bridge.displayFontFamily
                        font.pixelSize: 16
                        font.weight: Font.Medium
                        font.letterSpacing: -0.35
                    }

                    Item { Layout.fillWidth: true }
                }

                // 4 Quiet Navigation Items
                Repeater {
                    model: [
                        { index: 0, label: "Shield" },
                        { index: 1, label: "Agents" },
                        { index: 2, label: "Recorder" },
                        { index: 3, label: "Settings" }
                    ]

                    delegate: Rectangle {
                        id: navItem
                        required property var modelData
                        readonly property bool isActive: bridge.activeTab === modelData.index

                        Layout.fillWidth: true
                        Layout.preferredHeight: 36
                        radius: Theme.radiusSm
                        color: isActive
                               ? Theme.navActiveFill
                               : (navHover.hovered ? "#0af6f4ec" : "transparent")
                        border.width: activeFocus ? 1 : 0
                        border.color: Theme.cobaltRim

                        activeFocusOnTab: true
                        Accessible.role: Accessible.PageTab
                        Accessible.name: modelData.label

                        Keys.onReturnPressed: (event) => {
                            bridge.activeTab = navItem.modelData.index
                            event.accepted = true
                        }
                        Keys.onSpacePressed: (event) => {
                            bridge.activeTab = navItem.modelData.index
                            event.accepted = true
                        }

                        HoverHandler {
                            id: navHover
                            cursorShape: Qt.PointingHandCursor
                        }

                        TapHandler {
                            onTapped: bridge.activeTab = navItem.modelData.index
                        }

                        RowLayout {
                            anchors.fill: parent
                            anchors.leftMargin: 12
                            anchors.rightMargin: 10
                            spacing: 10

                            Rectangle {
                                width: 5
                                height: 5
                                radius: 3
                                color: navItem.isActive ? Theme.cobaltBright : Theme.dim
                                opacity: navItem.isActive ? 1.0 : 0.35
                            }

                            Text {
                                text: navItem.modelData.label
                                color: navItem.isActive
                                       ? Theme.alabaster
                                       : (navHover.hovered ? Theme.alabasterSoft : Theme.muted)
                                font.family: bridge.uiFontFamily
                                font.pixelSize: 13
                                font.weight: navItem.isActive ? Font.Medium : Font.Normal
                                Layout.fillWidth: true
                                elide: Text.ElideRight
                            }

                            // Tiny exposure count pill on Agents only when findingsTotal > 0
                            Rectangle {
                                visible: navItem.modelData.index === 1 && bridge.scanCompleted && bridge.findingsTotal > 0
                                Layout.preferredHeight: 18
                                Layout.preferredWidth: Math.max(20, badgeText.implicitWidth + 10)
                                radius: Theme.radiusPill
                                color: Theme.alabaster

                                Text {
                                    id: badgeText
                                    anchors.centerIn: parent
                                    text: bridge.findingsTotal.toString()
                                    color: Theme.obsidian
                                    font.family: bridge.monoFontFamily
                                    font.pixelSize: 10
                                    font.weight: Font.Bold
                                }
                            }
                        }
                    }
                }

                Item { Layout.fillHeight: true }

                // Quiet 1-line Bottom Engine Status
                Rectangle {
                    Layout.fillWidth: true
                    Layout.preferredHeight: 1
                    Layout.bottomMargin: 12
                    color: Theme.hairline
                }

                RowLayout {
                    Layout.fillWidth: true
                    Layout.leftMargin: 6
                    Layout.rightMargin: 6
                    spacing: 8

                    Rectangle {
                        width: 6
                        height: 6
                        radius: 3
                        color: bridge.binaryFound ? Theme.cobalt : Theme.muted
                    }

                    Text {
                        text: bridge.binaryFound ? bridge.engineVersion : "Engine missing"
                        color: bridge.binaryFound ? Theme.muted : Theme.alabasterSoft
                        font.family: bridge.monoFontFamily
                        font.pixelSize: 11
                        elide: Text.ElideRight
                        Layout.fillWidth: true
                    }
                }
            }
        }

        // Main Obsidian Stage with Quiet Radial Cobalt Breath
        Item {
            Layout.fillWidth: true
            Layout.fillHeight: true

            Canvas {
                id: stageAtmosphere
                anchors.fill: parent
                onWidthChanged: requestPaint()
                onHeightChanged: requestPaint()
                onPaint: {
                    var ctx = getContext("2d")
                    ctx.clearRect(0, 0, width, height)

                    ctx.fillStyle = "#060812"
                    ctx.fillRect(0, 0, width, height)

                    var g1 = ctx.createRadialGradient(width * 0.74, -height * 0.10, 20, width * 0.70, height * 0.06, width * 0.82)
                    g1.addColorStop(0.0, "rgba(59, 99, 255, 0.18)")
                    g1.addColorStop(0.42, "rgba(22, 44, 152, 0.09)")
                    g1.addColorStop(0.78, "rgba(8, 13, 42, 0.03)")
                    g1.addColorStop(1.0, "rgba(6, 8, 18, 0.0)")
                    ctx.fillStyle = g1
                    ctx.fillRect(0, 0, width, height)
                }
            }

            StackLayout {
                anchors.fill: parent
                currentIndex: bridge.activeTab

                ShieldView {}
                AgentsView {}
                RecorderView {}
                SettingsView {}
            }

            // Quiet Floating Toast Pill
            Rectangle {
                visible: root.toastText.length > 0
                anchors.right: parent.right
                anchors.bottom: parent.bottom
                anchors.margins: 24
                width: Math.min(440, toastLabel.implicitWidth + 34)
                height: 38
                radius: Theme.radiusPill
                color: Theme.pillTrack
                border.width: 1
                border.color: Theme.hairlineStrong
                z: 50

                RowLayout {
                    anchors.fill: parent
                    anchors.leftMargin: 15
                    anchors.rightMargin: 15
                    spacing: 9

                    Rectangle {
                        width: 6
                        height: 6
                        radius: 3
                        color: Theme.cobaltBright
                    }

                    Text {
                        id: toastLabel
                        text: root.toastText
                        color: Theme.alabaster
                        font.family: bridge.uiFontFamily
                        font.pixelSize: 12
                        elide: Text.ElideRight
                        Layout.fillWidth: true
                    }
                }
            }
        }
    }
}
