import QtQuick
import QtQuick.Controls
import QtQuick.Layouts

Item {
    id: agentsRoot

    readonly property var installedAgents: {
        var out = []
        var src = bridge.agentsModel || []
        for (var i = 0; i < src.length; i++) {
            var a = src[i]
            if (a.serversTotal > 0 || a.status !== "NOT INSTALLED") {
                out.push(a)
            }
        }
        return out
    }

    readonly property string undetectedAgentsLine: {
        var names = []
        var src = bridge.agentsModel || []
        for (var i = 0; i < src.length; i++) {
            var a = src[i]
            if (!(a.serversTotal > 0 || a.status !== "NOT INSTALLED")) {
                names.push(a.name)
            }
        }
        return names.join(", ")
    }

    function findingsSummaryText() {
        var parts = []
        if (bridge.findingsCritical > 0) {
            parts.push(bridge.findingsCritical + " critical")
        }
        if (bridge.findingsHigh > 0) {
            parts.push(bridge.findingsHigh + " high")
        }
        if (bridge.findingsMedium > 0) {
            parts.push(bridge.findingsMedium + " medium")
        }
        return parts.length > 0 ? parts.join(" · ") : "0 findings"
    }

    function shortSeverity(sev) {
        if (sev === "MEDIUM") {
            return "MED"
        }
        if (sev === "CRITICAL") {
            return "CRIT"
        }
        return sev
    }

    function friendlyFindingNote(ruleId) {
        if (ruleId === "UNWRAPPED_MCP_SERVER") {
            return "Unprotected MCP server · 0600 backup on wrap"
        }
        if (ruleId === "UNPINNED_EPHEMERAL_RUNNER") {
            return "Unpinned npx package · pin exact version"
        }
        if (ruleId === "UNRESTRICTED_WRITE_SCOPE") {
            return "Broad write permissions · use Read-Only mode"
        }
        return "Local security exposure · click Protect to wrap"
    }

    ColumnLayout {
        anchors.fill: parent
        anchors.leftMargin: 40
        anchors.rightMargin: 40
        anchors.topMargin: 34
        anchors.bottomMargin: 24
        spacing: 18

        // 1. Single Crisp Top Header Row
        RowLayout {
            Layout.fillWidth: true
            spacing: 12

            ColumnLayout {
                Layout.fillWidth: true
                spacing: 6

                Text {
                    text: "Agents & MCP"
                    color: Theme.alabaster
                    font.family: bridge.displayFontFamily
                    font.pixelSize: 28
                    font.weight: Font.Medium
                    font.letterSpacing: -0.8
                }

                Text {
                    text: bridge.scanCompleted
                          ? ("Grade " + bridge.scanGrade
                             + " · " + bridge.wrappedServersCount + "/" + bridge.totalServersCount + " wrapped"
                             + " · " + bridge.findingsTotal + (bridge.findingsTotal === 1 ? " finding" : " findings"))
                          : "Read-only local scan for coding agent MCP configurations."
                    color: Theme.muted
                    font.family: bridge.uiFontFamily
                    font.pixelSize: 13
                    elide: Text.ElideRight
                    Layout.fillWidth: true
                }
            }

            // Quiet Scan Pill
            Rectangle {
                id: scanBtn
                Layout.alignment: Qt.AlignVCenter
                Layout.preferredWidth: bridge.scanning ? 96 : 76
                Layout.preferredHeight: 34
                radius: Theme.radiusPill
                color: bridge.scanning
                       ? Theme.glass
                       : (scanBtnHover.hovered ? "#14f6f4ec" : "transparent")
                border.width: activeFocus ? 2 : 1
                border.color: activeFocus
                              ? Theme.cobaltRim
                              : (scanBtnHover.hovered ? Theme.hairlineStrong : Theme.hairline)

                activeFocusOnTab: !bridge.scanning
                Accessible.role: Accessible.Button
                Accessible.name: "Run local MCP exposure scan"

                Keys.onReturnPressed: (event) => {
                    if (!bridge.scanning) {
                        bridge.runScan()
                        event.accepted = true
                    }
                }
                Keys.onSpacePressed: (event) => {
                    if (!bridge.scanning) {
                        bridge.runScan()
                        event.accepted = true
                    }
                }

                HoverHandler {
                    id: scanBtnHover
                    cursorShape: bridge.scanning ? Qt.ArrowCursor : Qt.PointingHandCursor
                }
                TapHandler {
                    enabled: !bridge.scanning
                    onTapped: bridge.runScan()
                }

                Text {
                    anchors.centerIn: parent
                    text: bridge.scanning ? "Scanning..." : "Scan"
                    color: bridge.scanning ? Theme.muted : Theme.alabaster
                    font.family: bridge.uiFontFamily
                    font.pixelSize: 12
                    font.weight: Font.Medium
                }
            }

            // Luminous Alabaster Protect All Pill
            Rectangle {
                id: protectAllBtn
                Layout.alignment: Qt.AlignVCenter
                Layout.preferredWidth: 112
                Layout.preferredHeight: 34
                radius: Theme.radiusPill
                color: bridge.protecting
                       ? Theme.glass
                       : (protectAllHover.hovered ? Theme.alabasterPure : Theme.alabaster)
                border.width: activeFocus ? 2 : (bridge.protecting ? 1 : 0)
                border.color: activeFocus ? Theme.cobaltBright : Theme.hairline

                activeFocusOnTab: !bridge.protecting
                Accessible.role: Accessible.Button
                Accessible.name: "Protect all discovered local MCP servers"

                Keys.onReturnPressed: (event) => {
                    if (!bridge.protecting) {
                        bridge.protectAll()
                        event.accepted = true
                    }
                }
                Keys.onSpacePressed: (event) => {
                    if (!bridge.protecting) {
                        bridge.protectAll()
                        event.accepted = true
                    }
                }

                HoverHandler {
                    id: protectAllHover
                    cursorShape: bridge.protecting ? Qt.ArrowCursor : Qt.PointingHandCursor
                }
                TapHandler {
                    enabled: !bridge.protecting
                    onTapped: bridge.protectAll()
                }

                Text {
                    anchors.centerIn: parent
                    text: (bridge.protecting && bridge.protectingAgent === "all")
                          ? "Protecting..."
                          : "Protect All"
                    color: bridge.protecting ? Theme.muted : Theme.obsidian
                    font.family: bridge.uiFontFamily
                    font.pixelSize: 12
                    font.weight: Font.DemiBold
                }
            }
        }

        // 2. Quiet Inline Mode Strip (Pure Hairline, Zero Box Chrome)
        Item {
            Layout.fillWidth: true
            Layout.preferredHeight: 48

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
                spacing: 14

                Text {
                    text: "Mode"
                    color: Theme.muted
                    font.family: bridge.uiFontFamily
                    font.pixelSize: 12
                }

                Rectangle {
                    Layout.preferredHeight: 30
                    Layout.preferredWidth: modeSegRow.implicitWidth + 6
                    radius: Theme.radiusPill
                    color: Theme.pillTrack
                    border.width: 1
                    border.color: Theme.hairline

                    RowLayout {
                        id: modeSegRow
                        anchors.centerIn: parent
                        spacing: 2

                        Repeater {
                            model: [
                                { id: "readonly", label: "Readonly" },
                                { id: "allow_write", label: "Allow Write" },
                                { id: "shadow", label: "Shadow" }
                            ]

                            delegate: Rectangle {
                                id: modePill
                                required property var modelData
                                readonly property bool isSelected: bridge.protectionMode === modelData.id

                                Layout.preferredHeight: 24
                                Layout.preferredWidth: modePillTxt.implicitWidth + 18
                                radius: Theme.radiusPill
                                color: isSelected
                                       ? Theme.alabaster
                                       : (modePillHover.hovered ? "#12f6f4ec" : "transparent")
                                border.width: activeFocus ? 1 : 0
                                border.color: Theme.cobaltRim

                                activeFocusOnTab: true
                                Accessible.role: Accessible.RadioButton
                                Accessible.name: "Protection mode " + modelData.label
                                Accessible.checked: isSelected

                                Keys.onReturnPressed: (event) => {
                                    bridge.protectionMode = modePill.modelData.id
                                    event.accepted = true
                                }
                                Keys.onSpacePressed: (event) => {
                                    bridge.protectionMode = modePill.modelData.id
                                    event.accepted = true
                                }

                                HoverHandler {
                                    id: modePillHover
                                    cursorShape: Qt.PointingHandCursor
                                }
                                TapHandler {
                                    onTapped: bridge.protectionMode = modePill.modelData.id
                                }

                                Text {
                                    id: modePillTxt
                                    anchors.centerIn: parent
                                    text: modePill.modelData.label
                                    color: modePill.isSelected
                                           ? Theme.obsidian
                                           : (modePillHover.hovered ? Theme.alabaster : Theme.muted)
                                    font.family: bridge.uiFontFamily
                                    font.pixelSize: 11
                                    font.weight: modePill.isSelected ? Font.DemiBold : Font.Medium
                                }
                            }
                        }
                    }
                }

                Item { Layout.fillWidth: true }

                Text {
                    text: bridge.protectionMode === "shadow"
                          ? "Logs candidates without blocking · 0600 backup"
                          : (bridge.protectionMode === "allow_write"
                             ? "Permits local edits with DLP active · 0600 backup"
                             : "Blocks mutating MCP tools · 0600 backup")
                    color: Theme.dim
                    font.family: bridge.monoFontFamily
                    font.pixelSize: 11
                    elide: Text.ElideRight
                }
            }
        }

        // Scan Error Notice (Only Visible on Error)
        Text {
            visible: bridge.scanError.length > 0
            Layout.fillWidth: true
            text: bridge.scanError
            color: Theme.alabaster
            font.family: bridge.monoFontFamily
            font.pixelSize: 11
            elide: Text.ElideRight
        }

        // 3. Installed Agents Hairline Ledger (Zero Box Border, 4 Columns, Max 1 Button per Row)
        ColumnLayout {
            Layout.fillWidth: true
            spacing: 0

            // Column Header
            Item {
                Layout.fillWidth: true
                Layout.preferredHeight: 28

                RowLayout {
                    anchors.fill: parent
                    spacing: 16

                    Text {
                        text: "AGENT"
                        color: Theme.dim
                        font.family: bridge.monoFontFamily
                        font.pixelSize: 10
                        font.letterSpacing: 1.0
                        Layout.preferredWidth: 150
                    }
                    Text {
                        text: "CONFIG"
                        color: Theme.dim
                        font.family: bridge.monoFontFamily
                        font.pixelSize: 10
                        font.letterSpacing: 1.0
                        Layout.fillWidth: true
                    }
                    Text {
                        text: "COVERAGE"
                        color: Theme.dim
                        font.family: bridge.monoFontFamily
                        font.pixelSize: 10
                        font.letterSpacing: 1.0
                        Layout.preferredWidth: 126
                    }
                    Text {
                        text: "ACTION"
                        color: Theme.dim
                        font.family: bridge.monoFontFamily
                        font.pixelSize: 10
                        font.letterSpacing: 1.0
                        horizontalAlignment: Text.AlignRight
                        Layout.preferredWidth: 88
                    }
                }

                Rectangle {
                    anchors.left: parent.left
                    anchors.right: parent.right
                    anchors.bottom: parent.bottom
                    height: 1
                    color: Theme.hairline
                }
            }

            Repeater {
                model: agentsRoot.installedAgents

                delegate: Rectangle {
                    id: agentRow
                    required property var modelData
                    required property int index
                    readonly property bool isProtected: modelData.status === "PROTECTED"
                    readonly property bool isExposed: modelData.status === "EXPOSED"
                    readonly property bool isBusy: bridge.protecting && bridge.protectingAgent === modelData.id

                    Layout.fillWidth: true
                    Layout.preferredHeight: 40
                    color: rowHover.hovered ? "#0af6f4ec" : "transparent"

                    HoverHandler { id: rowHover }

                    RowLayout {
                        anchors.fill: parent
                        spacing: 16

                        RowLayout {
                            Layout.fillWidth: false
                            Layout.preferredWidth: 150
                            Layout.minimumWidth: 150
                            Layout.maximumWidth: 150
                            spacing: 9

                            Rectangle {
                                width: 6
                                height: 6
                                radius: 3
                                color: agentRow.isExposed ? Theme.alabaster : Theme.cobaltBright
                            }

                            Text {
                                text: agentRow.modelData.name
                                color: Theme.alabaster
                                font.family: bridge.uiFontFamily
                                font.pixelSize: 13
                                font.weight: Font.Medium
                                elide: Text.ElideRight
                                Layout.fillWidth: true
                            }
                        }

                        Item {
                            Layout.fillWidth: true
                            Layout.minimumWidth: 140
                            Layout.fillHeight: true

                            HoverHandler { id: cfgPathHover }

                            Text {
                                id: cfgPathTxt
                                anchors.fill: parent
                                verticalAlignment: Text.AlignVCenter
                                text: bridge.displayPath(agentRow.modelData.configPath)
                                color: Theme.muted
                                font.family: bridge.monoFontFamily
                                font.pixelSize: 12
                                elide: Text.ElideMiddle
                            }

                            ToolTip.visible: cfgPathHover.hovered && cfgPathTxt.truncated
                            ToolTip.delay: 250
                            ToolTip.text: bridge.displayPath(agentRow.modelData.configPath)
                        }

                        Text {
                            text: agentRow.modelData.serversTotal > 0
                                  ? (agentRow.modelData.serversWrapped + "/" + agentRow.modelData.serversTotal + " wrapped")
                                  : "Clean"
                            color: agentRow.isExposed ? Theme.alabaster : Theme.cobaltIce
                            font.family: bridge.monoFontFamily
                            font.pixelSize: 12
                            font.weight: agentRow.isExposed ? Font.Medium : Font.Normal
                            Layout.fillWidth: false
                            Layout.preferredWidth: 126
                            Layout.minimumWidth: 126
                        }

                        Item {
                            Layout.fillWidth: false
                            Layout.preferredWidth: 88
                            Layout.minimumWidth: 88
                            Layout.preferredHeight: 26

                            // Max 1 button per row: Exposed -> Alabaster Protect, Protected (>0 wrapped) -> Ghost Unwrap
                            Rectangle {
                                id: rowActionBtn
                                visible: agentRow.isExposed || (agentRow.isProtected && agentRow.modelData.serversWrapped > 0)
                                anchors.verticalCenter: parent.verticalCenter
                                anchors.right: parent.right
                                width: agentRow.isExposed ? 76 : 68
                                height: 26
                                radius: Theme.radiusPill
                                color: agentRow.isExposed
                                       ? (actionHover.hovered ? Theme.alabasterPure : Theme.alabaster)
                                       : (actionHover.hovered ? "#14f6f4ec" : "transparent")
                                border.width: activeFocus ? 2 : (agentRow.isExposed ? 0 : 1)
                                border.color: activeFocus
                                              ? Theme.cobaltRim
                                              : (actionHover.hovered ? Theme.hairlineStrong : Theme.hairline)
                                opacity: bridge.protecting ? 0.55 : 1.0

                                activeFocusOnTab: visible && !bridge.protecting
                                Accessible.role: Accessible.Button
                                Accessible.name: (agentRow.isExposed ? "Protect " : "Unwrap ") + agentRow.modelData.name

                                Keys.onReturnPressed: (event) => {
                                    if (!bridge.protecting) {
                                        if (agentRow.isExposed) {
                                            bridge.protectAgent(agentRow.modelData.id)
                                        } else {
                                            bridge.unprotectAgent(agentRow.modelData.id)
                                        }
                                        event.accepted = true
                                    }
                                }
                                Keys.onSpacePressed: (event) => {
                                    if (!bridge.protecting) {
                                        if (agentRow.isExposed) {
                                            bridge.protectAgent(agentRow.modelData.id)
                                        } else {
                                            bridge.unprotectAgent(agentRow.modelData.id)
                                        }
                                        event.accepted = true
                                    }
                                }

                                HoverHandler {
                                    id: actionHover
                                    cursorShape: bridge.protecting ? Qt.ArrowCursor : Qt.PointingHandCursor
                                }
                                TapHandler {
                                    enabled: !bridge.protecting
                                    onTapped: {
                                        if (agentRow.isExposed) {
                                            bridge.protectAgent(agentRow.modelData.id)
                                        } else {
                                            bridge.unprotectAgent(agentRow.modelData.id)
                                        }
                                    }
                                }

                                Text {
                                    anchors.centerIn: parent
                                    text: agentRow.isBusy
                                          ? "Saving..."
                                          : (agentRow.isExposed ? "Protect" : "Unwrap")
                                    color: agentRow.isExposed
                                           ? Theme.obsidian
                                           : (actionHover.hovered ? Theme.alabaster : Theme.muted)
                                    font.family: bridge.uiFontFamily
                                    font.pixelSize: 11
                                    font.weight: agentRow.isExposed ? Font.DemiBold : Font.Medium
                                }
                            }
                        }
                    }

                    Rectangle {
                        anchors.left: parent.left
                        anchors.right: parent.right
                        anchors.bottom: parent.bottom
                        height: 1
                        color: agentRow.index === agentsRoot.installedAgents.length - 1
                               ? Theme.hairline
                               : Theme.hairlineSoft
                    }
                }
            }

            // Clean Empty Row when No Installed Clients Detected
            Item {
                visible: agentsRoot.installedAgents.length === 0
                Layout.fillWidth: true
                Layout.preferredHeight: 44

                Text {
                    anchors.verticalCenter: parent.verticalCenter
                    text: "No local coding agent configs detected yet."
                    color: Theme.muted
                    font.family: bridge.uiFontFamily
                    font.pixelSize: 12
                }

                Rectangle {
                    anchors.left: parent.left
                    anchors.right: parent.right
                    anchors.bottom: parent.bottom
                    height: 1
                    color: Theme.hairline
                }
            }

            // Quiet Footer Line for Undetected Clients
            Text {
                visible: agentsRoot.undetectedAgentsLine.length > 0
                Layout.fillWidth: true
                Layout.topMargin: 10
                text: "Not detected: " + agentsRoot.undetectedAgentsLine
                color: Theme.dim
                font.family: bridge.uiFontFamily
                font.pixelSize: 12
                elide: Text.ElideRight
            }
        }

        // 4. Exposure Findings (Pure Hairline Section, Zero Outer Box Border)
        ColumnLayout {
            Layout.fillWidth: true
            Layout.fillHeight: true
            Layout.topMargin: 6
            spacing: 0

            // Section Header
            Item {
                Layout.fillWidth: true
                Layout.preferredHeight: 32

                RowLayout {
                    anchors.fill: parent
                    spacing: 12

                    Text {
                        text: "EXPOSURE FINDINGS"
                        color: Theme.cobaltIce
                        font.family: bridge.monoFontFamily
                        font.pixelSize: 10
                        font.weight: Font.Medium
                        font.letterSpacing: 1.2
                    }

                    Item { Layout.fillWidth: true }

                    Text {
                        text: agentsRoot.findingsSummaryText()
                        color: Theme.dim
                        font.family: bridge.monoFontFamily
                        font.pixelSize: 11
                    }
                }

                Rectangle {
                    anchors.left: parent.left
                    anchors.right: parent.right
                    anchors.bottom: parent.bottom
                    height: 1
                    color: Theme.hairline
                }
            }

            // Findings Rows
            ListView {
                visible: bridge.findingsModel.length > 0
                Layout.fillWidth: true
                Layout.fillHeight: true
                clip: true
                model: bridge.findingsModel
                boundsBehavior: Flickable.StopAtBounds

                ScrollBar.vertical: ScrollBar {
                    policy: ScrollBar.AsNeeded
                }

                delegate: Rectangle {
                    id: findingRow
                    required property var modelData
                    readonly property bool isHigh: modelData.severity === "HIGH" || modelData.severity === "CRITICAL"
                    readonly property string ruleServerText: modelData.serverName
                                                             ? (modelData.ruleId + " · " + modelData.serverName)
                                                             : modelData.ruleId

                    width: ListView.view.width
                    height: 46
                    color: findRowHover.hovered ? "#0af6f4ec" : "transparent"

                    HoverHandler { id: findRowHover }

                    RowLayout {
                        anchors.fill: parent
                        spacing: 14

                        // Severity Badge (HIGH Alabaster / MED Cobalt outline)
                        Item {
                            Layout.preferredWidth: 50
                            Layout.preferredHeight: 22

                            Rectangle {
                                anchors.verticalCenter: parent.verticalCenter
                                height: 20
                                width: Math.min(parent.width, sevText.implicitWidth + 14)
                                radius: Theme.radiusPill
                                color: findingRow.isHigh ? Theme.alabaster : "transparent"
                                border.width: 1
                                border.color: findingRow.isHigh ? Theme.alabaster : Theme.cobaltRim

                                Text {
                                    id: sevText
                                    anchors.centerIn: parent
                                    text: agentsRoot.shortSeverity(findingRow.modelData.severity)
                                    color: findingRow.isHigh ? Theme.obsidian : Theme.cobaltIce
                                    font.family: bridge.monoFontFamily
                                    font.pixelSize: 10
                                    font.weight: Font.Bold
                                }
                            }
                        }

                        // Rule + Server
                        Item {
                            Layout.preferredWidth: 288
                            Layout.fillHeight: true

                            HoverHandler { id: ruleSrvHover }

                            Text {
                                id: ruleSrvTxt
                                anchors.fill: parent
                                verticalAlignment: Text.AlignVCenter
                                text: findingRow.ruleServerText
                                color: Theme.alabaster
                                font.family: bridge.monoFontFamily
                                font.pixelSize: 11
                                elide: Text.ElideRight
                            }

                            ToolTip.visible: ruleSrvHover.hovered && ruleSrvTxt.truncated
                            ToolTip.delay: 250
                            ToolTip.text: findingRow.ruleServerText
                        }

                        // Plain-English Explanation with Hover ToolTip (Zero Raw CLI Wall)
                        Item {
                            Layout.fillWidth: true
                            Layout.fillHeight: true

                            HoverHandler { id: remTextHover }

                            Text {
                                id: remCmdText
                                anchors.fill: parent
                                verticalAlignment: Text.AlignVCenter
                                text: agentsRoot.friendlyFindingNote(findingRow.modelData.ruleId)
                                color: Theme.muted
                                font.family: bridge.uiFontFamily
                                font.pixelSize: 12
                                elide: Text.ElideRight
                            }

                            ToolTip.visible: remTextHover.hovered && remCmdText.truncated
                            ToolTip.delay: 250
                            ToolTip.text: agentsRoot.friendlyFindingNote(findingRow.modelData.ruleId)
                        }

                        // Subtle Exclude Ghost Button
                        Rectangle {
                            id: excludeFindingBtn
                            visible: findingRow.modelData.serverName && findingRow.modelData.serverName.length > 0
                            Layout.preferredWidth: 62
                            Layout.preferredHeight: 26
                            radius: Theme.radiusPill
                            color: excludeFindHover.hovered ? "#12f6f4ec" : "transparent"
                            border.width: activeFocus ? 1 : 0
                            border.color: Theme.cobaltRim

                            activeFocusOnTab: visible
                            Accessible.role: Accessible.Button
                            Accessible.name: "Exclude server " + findingRow.modelData.serverName + " from Protect All and Autopilot"

                            Keys.onReturnPressed: (event) => {
                                bridge.excludeAndUnprotectServer(findingRow.modelData.agentId || "", findingRow.modelData.serverName)
                                event.accepted = true
                            }
                            Keys.onSpacePressed: (event) => {
                                bridge.excludeAndUnprotectServer(findingRow.modelData.agentId || "", findingRow.modelData.serverName)
                                event.accepted = true
                            }

                            HoverHandler {
                                id: excludeFindHover
                                cursorShape: Qt.PointingHandCursor
                            }
                            TapHandler {
                                onTapped: bridge.excludeAndUnprotectServer(findingRow.modelData.agentId || "", findingRow.modelData.serverName)
                            }

                            Text {
                                anchors.centerIn: parent
                                text: "Exclude"
                                color: excludeFindHover.hovered ? Theme.alabaster : Theme.dim
                                font.family: bridge.uiFontFamily
                                font.pixelSize: 11
                                font.weight: Font.Medium
                            }
                        }

                        // One-Click Protect Pill (Zero CLI Copy)
                        Rectangle {
                            id: fixFindingBtn
                            Layout.preferredWidth: 68
                            Layout.preferredHeight: 26
                            radius: Theme.radiusPill
                            color: fixFindingHover.hovered ? Theme.alabasterPure : Theme.alabaster
                            border.width: activeFocus ? 2 : 0
                            border.color: Theme.cobaltRim
                            opacity: bridge.protecting ? 0.55 : 1.0

                            activeFocusOnTab: !bridge.protecting
                            Accessible.role: Accessible.Button
                            Accessible.name: "Protect agent for " + findingRow.modelData.ruleId

                            Keys.onReturnPressed: (event) => {
                                if (!bridge.protecting) {
                                    if (findingRow.modelData.agentId) {
                                        bridge.protectAgent(findingRow.modelData.agentId)
                                    } else {
                                        bridge.protectAll()
                                    }
                                    event.accepted = true
                                }
                            }
                            Keys.onSpacePressed: (event) => {
                                if (!bridge.protecting) {
                                    if (findingRow.modelData.agentId) {
                                        bridge.protectAgent(findingRow.modelData.agentId)
                                    } else {
                                        bridge.protectAll()
                                    }
                                    event.accepted = true
                                }
                            }

                            HoverHandler {
                                id: fixFindingHover
                                cursorShape: bridge.protecting ? Qt.ArrowCursor : Qt.PointingHandCursor
                            }
                            TapHandler {
                                enabled: !bridge.protecting
                                onTapped: {
                                    if (findingRow.modelData.agentId) {
                                        bridge.protectAgent(findingRow.modelData.agentId)
                                    } else {
                                        bridge.protectAll()
                                    }
                                }
                            }

                            Text {
                                anchors.centerIn: parent
                                text: "Protect"
                                color: Theme.obsidian
                                font.family: bridge.uiFontFamily
                                font.pixelSize: 11
                                font.weight: Font.DemiBold
                            }
                        }
                    }

                    Rectangle {
                        anchors.left: parent.left
                        anchors.right: parent.right
                        anchors.bottom: parent.bottom
                        height: 1
                        color: Theme.hairlineSoft
                    }
                }
            }

            // Serene Clean Empty State
            Item {
                visible: bridge.findingsModel.length === 0
                Layout.fillWidth: true
                Layout.fillHeight: true

                Text {
                    anchors.centerIn: parent
                    text: bridge.scanCompleted
                          ? "Zero exposed MCP servers detected."
                          : "Run Scan to inspect local agent configurations."
                    color: Theme.muted
                    font.family: bridge.uiFontFamily
                    font.pixelSize: 13
                }
            }
        }
    }
}
