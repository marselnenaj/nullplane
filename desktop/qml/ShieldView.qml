import QtQuick
import QtQuick.Controls
import QtQuick.Layouts

Flickable {
    id: shieldRoot
    clip: true
    contentWidth: width
    contentHeight: Math.max(height, contentColumn.implicitHeight + 60)
    boundsBehavior: Flickable.StopAtBounds

    property string selectedPreset: "vibe"

    readonly property bool allProtected: bridge.scanCompleted && bridge.serversTotal > 0 && bridge.serversUnwrapped === 0
    readonly property bool hasExposed: bridge.scanCompleted && bridge.serversUnwrapped > 0

    function statusTitle() {
        if (!bridge.binaryFound) {
            return "Local engine not installed"
        }
        if (!bridge.scanCompleted) {
            return "Checking local AI agents..."
        }
        if (bridge.serversTotal === 0) {
            return "Ready to protect your AI agents"
        }
        if (bridge.serversUnwrapped === 0) {
            return "All " + bridge.serversTotal + " AI tools are protected"
        }
        return bridge.serversUnwrapped + (bridge.serversUnwrapped === 1 ? " AI tool needs protection" : " AI tools need protection")
    }

    function statusSubtitle() {
        if (!bridge.binaryFound) {
            return "Install the 4.0 MiB local nullplane engine to enable one-click protection."
        }
        if (bridge.serversUnwrapped > 0) {
            return "One click wraps exposed MCP servers with a 0600 backup. Zero cloud, zero commands."
        }
        return "Blocks secret leaks, config tampering, and destructive commands locally in microseconds."
    }

    function presetSummary() {
        if (selectedPreset === "readonly") {
            return "Read-Only · allows code reading and search, blocks all file and database writes"
        }
        if (selectedPreset === "strict") {
            return "Strict · allowlisted domains and tools only, blocks all unknown network egress"
        }
        return "Balanced · smooth daily coding while blocking secret leaks, tampering, and destructive ops"
    }

    function auditChainLabel() {
        switch (bridge.auditVerifyState) {
        case "VERIFIED":
            return "Verified"
        case "FAILED":
            return "Check failed"
        case "SYMLINK_BLOCKED":
            return "Blocked"
        case "MISSING":
            return "No log yet"
        default:
            return "Ready"
        }
    }

    ScrollBar.vertical: ScrollBar {
        policy: ScrollBar.AsNeeded
    }

    ColumnLayout {
        id: contentColumn
        width: shieldRoot.width - 80
        x: 40
        y: 36
        spacing: 28

        // 1. Quiet Header Row
        RowLayout {
            Layout.fillWidth: true
            spacing: 16

            ColumnLayout {
                Layout.fillWidth: true
                spacing: 6

                Text {
                    text: "Local Shield"
                    color: Theme.alabaster
                    font.family: bridge.displayFontFamily
                    font.pixelSize: 28
                    font.weight: Font.Medium
                    font.letterSpacing: -0.8
                }

                Text {
                    text: "One-click local firewall for AI coding agents. Zero cloud, zero terminal commands."
                    color: Theme.muted
                    font.family: bridge.uiFontFamily
                    font.pixelSize: 13
                    elide: Text.ElideRight
                    Layout.fillWidth: true
                }
            }

            Rectangle {
                Layout.alignment: Qt.AlignTop
                Layout.topMargin: 6
                Layout.preferredHeight: 28
                Layout.preferredWidth: statusPillRow.implicitWidth + 22
                radius: Theme.radiusPill
                color: bridge.binaryFound ? Theme.cobaltGlass : Theme.pillTrack
                border.width: 1
                border.color: bridge.binaryFound ? Theme.cobaltRim : Theme.hairlineStrong

                RowLayout {
                    id: statusPillRow
                    anchors.centerIn: parent
                    spacing: 7

                    Rectangle {
                        width: 6
                        height: 6
                        radius: 3
                        color: !bridge.binaryFound
                               ? Theme.muted
                               : (shieldRoot.hasExposed ? Theme.alabaster : Theme.cobaltBright)
                    }

                    Text {
                        text: !bridge.binaryFound
                              ? "Engine Missing"
                              : (shieldRoot.hasExposed
                                 ? (bridge.serversUnwrapped + " Exposed")
                                 : "Shield Active")
                        color: bridge.binaryFound ? Theme.cobaltIce : Theme.alabasterSoft
                        font.family: bridge.uiFontFamily
                        font.pixelSize: 12
                        font.weight: Font.Medium
                    }
                }
            }
        }

        // 2. Serene One-Click Protection Card (Zero CLI Commands)
        Rectangle {
            Layout.fillWidth: true
            Layout.preferredHeight: heroCardCol.implicitHeight + 52
            radius: Theme.radiusLg
            color: Theme.glass
            border.width: 1
            border.color: Theme.hairlineStrong

            ColumnLayout {
                id: heroCardCol
                anchors.fill: parent
                anchors.margins: 26
                spacing: 22

                RowLayout {
                    Layout.fillWidth: true
                    spacing: 20

                    ColumnLayout {
                        Layout.fillWidth: true
                        spacing: 7

                        Text {
                            text: shieldRoot.statusTitle()
                            color: Theme.alabaster
                            font.family: bridge.displayFontFamily
                            font.pixelSize: 24
                            font.weight: Font.Medium
                            font.letterSpacing: -0.6
                            elide: Text.ElideRight
                            Layout.fillWidth: true
                        }

                        Text {
                            text: shieldRoot.statusSubtitle()
                            color: Theme.muted
                            font.family: bridge.uiFontFamily
                            font.pixelSize: 13
                            wrapMode: Text.WordWrap
                            Layout.fillWidth: true
                        }
                    }

                    // Single Primary One-Click Action Pill
                    Rectangle {
                        id: primaryProtectBtn
                        Layout.alignment: Qt.AlignVCenter
                        Layout.preferredHeight: 44
                        Layout.preferredWidth: primaryBtnTxt.implicitWidth + 40
                        radius: Theme.radiusPill
                        color: bridge.protecting || !bridge.binaryFound
                               ? Theme.pillTrack
                               : (primaryHover.hovered ? Theme.alabasterPure : Theme.alabaster)
                        border.width: activeFocus ? 2 : (bridge.protecting || !bridge.binaryFound ? 1 : 0)
                        border.color: activeFocus ? Theme.cobaltBright : Theme.hairlineStrong

                        activeFocusOnTab: bridge.binaryFound && !bridge.protecting
                        Accessible.role: Accessible.Button
                        Accessible.name: shieldRoot.hasExposed ? "Protect all AI agents" : "Scan local AI agents"

                        Keys.onReturnPressed: (event) => {
                            if (bridge.binaryFound && !bridge.protecting) {
                                if (shieldRoot.hasExposed) {
                                    bridge.protectAll()
                                } else {
                                    bridge.runScan()
                                }
                                event.accepted = true
                            }
                        }
                        Keys.onSpacePressed: (event) => {
                            if (bridge.binaryFound && !bridge.protecting) {
                                if (shieldRoot.hasExposed) {
                                    bridge.protectAll()
                                } else {
                                    bridge.runScan()
                                }
                                event.accepted = true
                            }
                        }

                        HoverHandler {
                            id: primaryHover
                            cursorShape: (bridge.binaryFound && !bridge.protecting) ? Qt.PointingHandCursor : Qt.ArrowCursor
                        }
                        TapHandler {
                            enabled: bridge.binaryFound && !bridge.protecting
                            onTapped: {
                                if (shieldRoot.hasExposed) {
                                    bridge.protectAll()
                                } else {
                                    bridge.runScan()
                                }
                            }
                        }

                        Text {
                            id: primaryBtnTxt
                            anchors.centerIn: parent
                            text: bridge.protecting
                                  ? "Protecting..."
                                  : (shieldRoot.hasExposed
                                     ? "Protect All AI Agents"
                                     : (shieldRoot.allProtected ? "Re-scan Agents" : "Scan AI Agents"))
                            color: bridge.protecting || !bridge.binaryFound ? Theme.muted : Theme.obsidian
                            font.family: bridge.uiFontFamily
                            font.pixelSize: 13
                            font.weight: Font.DemiBold
                        }
                    }
                }

                Rectangle {
                    Layout.fillWidth: true
                    Layout.preferredHeight: 1
                    color: Theme.hairline
                }

                // Clean Protection Level Selector (3 plain-English presets)
                RowLayout {
                    Layout.fillWidth: true
                    spacing: 16

                    ColumnLayout {
                        Layout.fillWidth: true
                        spacing: 3

                        Text {
                            text: "Protection level"
                            color: Theme.alabaster
                            font.family: bridge.uiFontFamily
                            font.pixelSize: 13
                            font.weight: Font.Medium
                        }

                        Text {
                            text: shieldRoot.presetSummary()
                            color: Theme.muted
                            font.family: bridge.uiFontFamily
                            font.pixelSize: 12
                            elide: Text.ElideRight
                            Layout.fillWidth: true
                        }
                    }

                    Rectangle {
                        Layout.preferredHeight: 34
                        Layout.preferredWidth: 276
                        radius: Theme.radiusPill
                        color: Theme.pillTrack
                        border.width: 1
                        border.color: Theme.hairline

                        RowLayout {
                            anchors.fill: parent
                            anchors.margins: 3
                            spacing: 3

                            Repeater {
                                model: [
                                    { id: "vibe", label: "Balanced" },
                                    { id: "readonly", label: "Read-Only" },
                                    { id: "strict", label: "Strict" }
                                ]

                                delegate: Rectangle {
                                    id: prPill
                                    required property var modelData
                                    readonly property bool active: shieldRoot.selectedPreset === modelData.id
                                    Layout.fillWidth: true
                                    Layout.fillHeight: true
                                    radius: Theme.radiusPill
                                    color: active ? Theme.alabaster : (prHover.hovered ? "#12f6f4ec" : "transparent")
                                    border.width: activeFocus ? 1 : 0
                                    border.color: Theme.cobaltRim

                                    activeFocusOnTab: true
                                    Accessible.role: Accessible.RadioButton
                                    Accessible.name: "Protection level " + modelData.label
                                    Accessible.checked: active

                                    Keys.onReturnPressed: (event) => {
                                        shieldRoot.selectedPreset = prPill.modelData.id
                                        event.accepted = true
                                    }
                                    Keys.onSpacePressed: (event) => {
                                        shieldRoot.selectedPreset = prPill.modelData.id
                                        event.accepted = true
                                    }

                                    HoverHandler {
                                        id: prHover
                                        cursorShape: Qt.PointingHandCursor
                                    }
                                    TapHandler {
                                        onTapped: shieldRoot.selectedPreset = prPill.modelData.id
                                    }

                                    Text {
                                        anchors.centerIn: parent
                                        text: prPill.modelData.label
                                        color: prPill.active ? Theme.obsidian : (prHover.hovered ? Theme.alabaster : Theme.muted)
                                        font.family: bridge.uiFontFamily
                                        font.pixelSize: 12
                                        font.weight: prPill.active ? Font.DemiBold : Font.Normal
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }

        // 3. One-Click Protected Session Launchers + Live 3 ms Self-Test (Zero CLI Typing)
        ColumnLayout {
            Layout.fillWidth: true
            spacing: 12

            RowLayout {
                Layout.fillWidth: true
                spacing: 12

                Text {
                    text: "LAUNCH PROTECTED SESSION"
                    color: Theme.cobaltIce
                    font.family: bridge.monoFontFamily
                    font.pixelSize: 10
                    font.weight: Font.Medium
                    font.letterSpacing: 1.2
                }

                Item { Layout.fillWidth: true }

                Text {
                    text: "Opens native terminal directly · 0 commands to type"
                    color: Theme.dim
                    font.family: bridge.uiFontFamily
                    font.pixelSize: 12
                }
            }

            RowLayout {
                Layout.fillWidth: true
                spacing: 12

                Repeater {
                    model: [
                        { id: "claude", label: "Claude Code", sub: "Protected terminal" },
                        { id: "codex", label: "Codex CLI", sub: "Protected terminal" },
                        { id: "openclaw", label: "OpenClaw", sub: "Protected terminal" }
                    ]

                    delegate: Rectangle {
                        id: launchTile
                        required property var modelData
                        Layout.fillWidth: true
                        Layout.preferredWidth: 1
                        Layout.preferredHeight: 68
                        radius: Theme.radiusMd
                        color: launchHover.hovered ? Theme.glassHover : Theme.glass
                        border.width: activeFocus ? 2 : 1
                        border.color: (activeFocus || launchHover.hovered) ? Theme.cobaltRim : Theme.hairline

                        activeFocusOnTab: bridge.binaryFound
                        Accessible.role: Accessible.Button
                        Accessible.name: "Launch " + modelData.label + " protected"

                        Keys.onReturnPressed: (event) => {
                            if (bridge.binaryFound) {
                                bridge.launchAgentProtected(launchTile.modelData.id, shieldRoot.selectedPreset)
                                event.accepted = true
                            }
                        }
                        Keys.onSpacePressed: (event) => {
                            if (bridge.binaryFound) {
                                bridge.launchAgentProtected(launchTile.modelData.id, shieldRoot.selectedPreset)
                                event.accepted = true
                            }
                        }

                        HoverHandler {
                            id: launchHover
                            cursorShape: bridge.binaryFound ? Qt.PointingHandCursor : Qt.ArrowCursor
                        }
                        TapHandler {
                            enabled: bridge.binaryFound
                            onTapped: bridge.launchAgentProtected(launchTile.modelData.id, shieldRoot.selectedPreset)
                        }

                        RowLayout {
                            anchors.fill: parent
                            anchors.leftMargin: 18
                            anchors.rightMargin: 16
                            spacing: 10

                            ColumnLayout {
                                Layout.fillWidth: true
                                spacing: 2

                                Text {
                                    text: launchTile.modelData.label
                                    color: Theme.alabaster
                                    font.family: bridge.uiFontFamily
                                    font.pixelSize: 14
                                    font.weight: Font.Medium
                                    elide: Text.ElideRight
                                    Layout.fillWidth: true
                                }

                                Text {
                                    text: launchTile.modelData.sub
                                    color: Theme.muted
                                    font.family: bridge.uiFontFamily
                                    font.pixelSize: 11
                                    elide: Text.ElideRight
                                    Layout.fillWidth: true
                                }
                            }

                            Text {
                                text: "→"
                                color: launchHover.hovered ? Theme.alabaster : Theme.cobaltIce
                                font.family: bridge.uiFontFamily
                                font.pixelSize: 15
                                font.weight: Font.Medium
                            }
                        }
                    }
                }

                // Quiet Offline Self-Test Tile
                Rectangle {
                    id: demoTile
                    Layout.preferredWidth: 168
                    Layout.preferredHeight: 68
                    radius: Theme.radiusMd
                    color: demoHover.hovered ? "#14f6f4ec" : "transparent"
                    border.width: activeFocus ? 2 : 1
                    border.color: (activeFocus || demoHover.hovered) ? Theme.hairlineStrong : Theme.hairline

                    activeFocusOnTab: bridge.binaryFound && !bridge.demoRunning
                    Accessible.role: Accessible.Button
                    Accessible.name: "Run 3 millisecond offline shield self-test"

                    Keys.onReturnPressed: (event) => {
                        if (bridge.binaryFound && !bridge.demoRunning) {
                            bridge.runLiveDemo()
                            event.accepted = true
                        }
                    }
                    Keys.onSpacePressed: (event) => {
                        if (bridge.binaryFound && !bridge.demoRunning) {
                            bridge.runLiveDemo()
                            event.accepted = true
                        }
                    }

                    HoverHandler {
                        id: demoHover
                        cursorShape: (bridge.binaryFound && !bridge.demoRunning) ? Qt.PointingHandCursor : Qt.ArrowCursor
                    }
                    TapHandler {
                        enabled: bridge.binaryFound && !bridge.demoRunning
                        onTapped: bridge.runLiveDemo()
                    }

                    ColumnLayout {
                        anchors.centerIn: parent
                        spacing: 2

                        Text {
                            Layout.alignment: Qt.AlignHCenter
                            text: bridge.demoRunning ? "Testing..." : "Test Shield"
                            color: Theme.alabaster
                            font.family: bridge.uiFontFamily
                            font.pixelSize: 13
                            font.weight: Font.Medium
                        }

                        Text {
                            Layout.alignment: Qt.AlignHCenter
                            text: "3 ms offline proof"
                            color: Theme.muted
                            font.family: bridge.monoFontFamily
                            font.pixelSize: 10
                        }
                    }
                }
            }

            // Whisper-Quiet Verified Self-Test Result Line
            RowLayout {
                visible: bridge.demoCompleted && bridge.demoSummary.length > 0
                Layout.fillWidth: true
                Layout.topMargin: 2
                spacing: 8

                Rectangle {
                    width: 6
                    height: 6
                    radius: 3
                    color: bridge.demoPassed ? Theme.cobaltBright : Theme.alabaster
                }

                Text {
                    text: "Offline Self-Test: " + bridge.demoSummary
                    color: bridge.demoPassed ? Theme.cobaltIce : Theme.alabasterSoft
                    font.family: bridge.monoFontFamily
                    font.pixelSize: 11
                    elide: Text.ElideRight
                    Layout.fillWidth: true
                }
            }
        }

        // 4. Clean 3-Column Live Telemetry Strip (Hairline Ledger, Zero Boxes)
        Item {
            Layout.fillWidth: true
            Layout.preferredHeight: 84

            Rectangle {
                anchors.top: parent.top
                anchors.left: parent.left
                anchors.right: parent.right
                height: 1
                color: Theme.hairline
            }
            Rectangle {
                anchors.bottom: parent.bottom
                anchors.left: parent.left
                anchors.right: parent.right
                height: 1
                color: Theme.hairline
            }

            RowLayout {
                anchors.fill: parent
                spacing: 0

                Repeater {
                    model: [
                        {
                            val: bridge.scanCompleted
                                 ? (bridge.wrappedServersCount + "/" + bridge.totalServersCount)
                                 : "--",
                            label: "Protected AI tools",
                            targetTab: 1,
                            accent: false
                        },
                        {
                            val: bridge.auditBlockedCount.toString(),
                            label: "Threats blocked",
                            targetTab: 2,
                            accent: false
                        },
                        {
                            val: shieldRoot.auditChainLabel(),
                            label: "SHA-256 audit ledger",
                            targetTab: 2,
                            accent: bridge.auditVerifyState === "VERIFIED"
                        }
                    ]

                    delegate: Rectangle {
                        id: metricCell
                        required property var modelData
                        required property int index
                        Layout.fillWidth: true
                        Layout.preferredWidth: 1
                        Layout.fillHeight: true
                        color: metricHover.hovered ? "#0af6f4ec" : "transparent"
                        border.width: activeFocus ? 1 : 0
                        border.color: Theme.cobaltRim
                        radius: Theme.radiusSm

                        activeFocusOnTab: true
                        Accessible.role: Accessible.Button
                        Accessible.name: modelData.val + ", " + modelData.label

                        Keys.onReturnPressed: (event) => {
                            bridge.activeTab = metricCell.modelData.targetTab
                            event.accepted = true
                        }
                        Keys.onSpacePressed: (event) => {
                            bridge.activeTab = metricCell.modelData.targetTab
                            event.accepted = true
                        }

                        Rectangle {
                            visible: metricCell.index > 0
                            anchors.left: parent.left
                            anchors.top: parent.top
                            anchors.bottom: parent.bottom
                            anchors.topMargin: 16
                            anchors.bottomMargin: 16
                            width: 1
                            color: Theme.hairlineSoft
                        }

                        HoverHandler {
                            id: metricHover
                            cursorShape: Qt.PointingHandCursor
                        }
                        TapHandler {
                            onTapped: bridge.activeTab = metricCell.modelData.targetTab
                        }

                        ColumnLayout {
                            anchors.fill: parent
                            anchors.leftMargin: metricCell.index === 0 ? 0 : 24
                            anchors.rightMargin: 12
                            anchors.topMargin: 14
                            anchors.bottomMargin: 14
                            spacing: 4

                            Text {
                                text: metricCell.modelData.val
                                color: metricCell.modelData.accent ? Theme.cobaltIce : Theme.alabaster
                                font.family: bridge.displayFontFamily
                                font.pixelSize: 25
                                font.weight: Font.Medium
                                font.letterSpacing: -0.7
                                elide: Text.ElideRight
                                Layout.fillWidth: true
                            }

                            Text {
                                text: metricCell.modelData.label
                                color: metricHover.hovered ? Theme.alabasterSoft : Theme.muted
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

        // 5. Whisper-Quiet Protocol Line
        RowLayout {
            Layout.fillWidth: true
            spacing: 16

            Text {
                text: "7 PROTOCOLS · ZERO CLOUD"
                color: Theme.dim
                font.family: bridge.monoFontFamily
                font.pixelSize: 10
                font.weight: Font.Medium
                font.letterSpacing: 1.1
            }

            Item { Layout.fillWidth: true }

            Text {
                text: "MCP · PostgreSQL · MySQL · Redis · HTTP · A2A · TLS-SNI"
                color: Theme.muted
                font.family: bridge.monoFontFamily
                font.pixelSize: 11
                elide: Text.ElideRight
            }
        }
    }
}
