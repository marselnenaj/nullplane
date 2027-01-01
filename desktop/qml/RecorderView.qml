import QtQuick
import QtQuick.Controls
import QtQuick.Layouts

Item {
    id: recorderRoot

    readonly property bool isVerified: bridge.auditVerifyState === "VERIFIED"
    readonly property bool isErrorState: bridge.auditVerifyState === "FAILED" || bridge.auditVerifyState === "SYMLINK_BLOCKED"

    function verifyBadgeText() {
        switch (bridge.auditVerifyState) {
        case "VERIFIED":
            return "SHA-256 VERIFIED"
        case "FAILED":
            return "VERIFY FAILED"
        case "SYMLINK_BLOCKED":
            return "SYMLINK BLOCKED"
        case "MISSING":
            return "NO LOG YET"
        default:
            return "UNVERIFIED"
        }
    }

    function headerSubtitle() {
        var counts = bridge.auditEventCount + (bridge.auditEventCount === 1 ? " receipt" : " receipts")
                     + " · " + bridge.auditBlockedCount + " blocked"
        switch (bridge.auditVerifyState) {
        case "VERIFIED":
            return "SHA-256 valid · " + counts
        case "FAILED":
            return "Verification failed · " + counts
        case "SYMLINK_BLOCKED":
            return "Symlink path blocked · fail-closed"
        case "MISSING":
            return "No audit log yet · launch an agent via nullplane run"
        default:
            return "Unverified · " + counts
        }
    }

    ColumnLayout {
        anchors.fill: parent
        anchors.leftMargin: 40
        anchors.rightMargin: 40
        anchors.topMargin: 34
        anchors.bottomMargin: 24
        spacing: 18

        // 1. Clean Top Header
        RowLayout {
            Layout.fillWidth: true
            spacing: 12

            ColumnLayout {
                Layout.fillWidth: true
                spacing: 6

                Text {
                    text: "Flight Recorder"
                    color: Theme.alabaster
                    font.family: bridge.displayFontFamily
                    font.pixelSize: 28
                    font.weight: Font.Medium
                    font.letterSpacing: -0.8
                }

                Text {
                    text: recorderRoot.headerSubtitle()
                    color: Theme.muted
                    font.family: bridge.uiFontFamily
                    font.pixelSize: 13
                    elide: Text.ElideRight
                    Layout.fillWidth: true
                }
            }

            // Quiet Refresh Ghost Pill
            Rectangle {
                id: refreshBtn
                Layout.alignment: Qt.AlignVCenter
                Layout.preferredWidth: 84
                Layout.preferredHeight: 34
                radius: Theme.radiusPill
                color: refreshHover.hovered ? "#14f6f4ec" : "transparent"
                border.width: activeFocus ? 2 : 1
                border.color: activeFocus
                              ? Theme.cobaltRim
                              : (refreshHover.hovered ? Theme.hairlineStrong : Theme.hairline)

                activeFocusOnTab: true
                Accessible.role: Accessible.Button
                Accessible.name: "Refresh audit tail from disk"

                Keys.onReturnPressed: (event) => {
                    bridge.readAuditTail()
                    event.accepted = true
                }
                Keys.onSpacePressed: (event) => {
                    bridge.readAuditTail()
                    event.accepted = true
                }

                HoverHandler {
                    id: refreshHover
                    cursorShape: Qt.PointingHandCursor
                }
                TapHandler {
                    onTapped: bridge.readAuditTail()
                }

                Text {
                    anchors.centerIn: parent
                    text: "Refresh"
                    color: Theme.alabaster
                    font.family: bridge.uiFontFamily
                    font.pixelSize: 12
                    font.weight: Font.Medium
                }
            }

            // Luminous Alabaster Verify Chain Pill
            Rectangle {
                id: verifyBtn
                Layout.alignment: Qt.AlignVCenter
                Layout.preferredWidth: 118
                Layout.preferredHeight: 34
                radius: Theme.radiusPill
                color: bridge.auditVerifying
                       ? Theme.glass
                       : (verifyHover.hovered ? Theme.alabasterPure : Theme.alabaster)
                border.width: activeFocus ? 2 : (bridge.auditVerifying ? 1 : 0)
                border.color: activeFocus ? Theme.cobaltBright : Theme.hairline

                activeFocusOnTab: !bridge.auditVerifying
                Accessible.role: Accessible.Button
                Accessible.name: "Verify SHA-256 audit hash chain offline"

                Keys.onReturnPressed: (event) => {
                    if (!bridge.auditVerifying) {
                        bridge.verifyAudit()
                        event.accepted = true
                    }
                }
                Keys.onSpacePressed: (event) => {
                    if (!bridge.auditVerifying) {
                        bridge.verifyAudit()
                        event.accepted = true
                    }
                }

                HoverHandler {
                    id: verifyHover
                    cursorShape: bridge.auditVerifying ? Qt.ArrowCursor : Qt.PointingHandCursor
                }
                TapHandler {
                    enabled: !bridge.auditVerifying
                    onTapped: bridge.verifyAudit()
                }

                Text {
                    anchors.centerIn: parent
                    text: bridge.auditVerifying ? "Verifying..." : "Verify Chain"
                    color: bridge.auditVerifying ? Theme.muted : Theme.obsidian
                    font.family: bridge.uiFontFamily
                    font.pixelSize: 12
                    font.weight: Font.DemiBold
                }
            }
        }

        // 2. Quiet Path Whisper Line (Pure Hairline Top & Bottom)
        Item {
            Layout.fillWidth: true
            Layout.preferredHeight: 42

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
                spacing: 12

                Text {
                    text: bridge.displayPath(bridge.auditLogPath)
                    color: Theme.muted
                    font.family: bridge.monoFontFamily
                    font.pixelSize: 12
                    elide: Text.ElideMiddle
                    Layout.fillWidth: !recorderRoot.isErrorState
                }

                Text {
                    visible: recorderRoot.isErrorState
                    text: "· " + bridge.auditStatusText
                    color: Theme.alabasterSoft
                    font.family: bridge.monoFontFamily
                    font.pixelSize: 11
                    elide: Text.ElideRight
                    Layout.fillWidth: true
                }

                Rectangle {
                    Layout.preferredHeight: 22
                    Layout.preferredWidth: chainBadgeRow.implicitWidth + 16
                    radius: Theme.radiusPill
                    color: recorderRoot.isVerified
                           ? Theme.cobaltGlass
                           : (recorderRoot.isErrorState ? Theme.alabaster : Theme.pillTrack)
                    border.width: 1
                    border.color: recorderRoot.isVerified
                                  ? Theme.cobaltRim
                                  : (recorderRoot.isErrorState ? Theme.alabaster : Theme.hairline)

                    RowLayout {
                        id: chainBadgeRow
                        anchors.centerIn: parent
                        spacing: 6

                        Rectangle {
                            visible: recorderRoot.isVerified
                            width: 5
                            height: 5
                            radius: 3
                            color: Theme.cobaltBright
                        }

                        Text {
                            text: recorderRoot.verifyBadgeText()
                            color: recorderRoot.isVerified
                                   ? Theme.cobaltIce
                                   : (recorderRoot.isErrorState ? Theme.obsidian : Theme.muted)
                            font.family: bridge.monoFontFamily
                            font.pixelSize: 10
                            font.weight: Font.Bold
                            font.letterSpacing: 0.6
                        }
                    }
                }
            }
        }

        // 3. Pure Hairline Ledger Directly on Obsidian Canvas (Zero Outer Box)
        ColumnLayout {
            Layout.fillWidth: true
            Layout.fillHeight: true
            spacing: 0

            // Column Header
            Item {
                Layout.fillWidth: true
                Layout.preferredHeight: 30

                RowLayout {
                    anchors.fill: parent
                    spacing: 12

                    Text {
                        text: "TIME"
                        color: Theme.dim
                        font.family: bridge.monoFontFamily
                        font.pixelSize: 10
                        font.letterSpacing: 0.9
                        Layout.preferredWidth: 58
                    }
                    Text {
                        text: "PROTOCOL"
                        color: Theme.dim
                        font.family: bridge.monoFontFamily
                        font.pixelSize: 10
                        font.letterSpacing: 0.9
                        Layout.preferredWidth: 66
                    }
                    Text {
                        text: "VERDICT"
                        color: Theme.dim
                        font.family: bridge.monoFontFamily
                        font.pixelSize: 10
                        font.letterSpacing: 0.9
                        Layout.preferredWidth: 62
                    }
                    Text {
                        text: "RULE"
                        color: Theme.dim
                        font.family: bridge.monoFontFamily
                        font.pixelSize: 10
                        font.letterSpacing: 0.9
                        Layout.preferredWidth: 162
                    }
                    Text {
                        text: "TARGET"
                        color: Theme.dim
                        font.family: bridge.monoFontFamily
                        font.pixelSize: 10
                        font.letterSpacing: 0.9
                        Layout.fillWidth: true
                    }
                    Text {
                        text: "HASH"
                        color: Theme.dim
                        font.family: bridge.monoFontFamily
                        font.pixelSize: 10
                        font.letterSpacing: 0.9
                        horizontalAlignment: Text.AlignRight
                        Layout.preferredWidth: 84
                    }
                    Text {
                        text: "ACTION"
                        color: Theme.dim
                        font.family: bridge.monoFontFamily
                        font.pixelSize: 10
                        font.letterSpacing: 0.9
                        horizontalAlignment: Text.AlignRight
                        Layout.preferredWidth: 56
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

            // Receipts List
            ListView {
                visible: bridge.auditEvents.length > 0
                Layout.fillWidth: true
                Layout.fillHeight: true
                clip: true
                model: bridge.auditEvents
                boundsBehavior: Flickable.StopAtBounds

                ScrollBar.vertical: ScrollBar {
                    policy: ScrollBar.AsNeeded
                }

                delegate: Rectangle {
                    id: recRow
                    required property var modelData
                    readonly property bool isAllow: modelData.action === "ALLOW"
                    readonly property bool isBlock: modelData.action === "BLOCK"
                    readonly property bool isSelfProtect: modelData.reason && String(modelData.reason).toLowerCase().indexOf("self_protect") >= 0
                    readonly property bool canAllowException: isBlock && !isSelfProtect && (
                        modelData.protocol === "TLS-SNI" ||
                        modelData.protocol === "EGRESS" ||
                        modelData.protocol === "HTTPS" ||
                        modelData.protocol === "HTTP" ||
                        modelData.protocol.indexOf("MCP") === 0
                    )

                    width: ListView.view.width
                    height: 44
                    color: recRowHover.hovered ? "#0af6f4ec" : "transparent"

                    HoverHandler { id: recRowHover }

                    RowLayout {
                        anchors.fill: parent
                        spacing: 12

                        Text {
                            text: recRow.modelData.timestamp
                            color: Theme.dim
                            font.family: bridge.monoFontFamily
                            font.pixelSize: 11
                            Layout.preferredWidth: 58
                        }

                        Text {
                            text: recRow.modelData.protocol
                            color: Theme.alabaster
                            font.family: bridge.monoFontFamily
                            font.pixelSize: 11
                            font.weight: Font.Medium
                            elide: Text.ElideRight
                            Layout.preferredWidth: 66
                        }

                        Item {
                            Layout.preferredWidth: 62
                            Layout.preferredHeight: 22

                            Rectangle {
                                anchors.verticalCenter: parent.verticalCenter
                                height: 20
                                width: Math.min(parent.width, actLbl.implicitWidth + 14)
                                radius: Theme.radiusPill
                                color: recRow.isAllow
                                       ? Theme.cobaltGlass
                                       : (recRow.isBlock ? Theme.alabaster : Theme.pillTrack)
                                border.width: 1
                                border.color: recRow.isAllow
                                              ? Theme.cobaltRim
                                              : (recRow.isBlock ? Theme.alabaster : Theme.hairline)

                                Text {
                                    id: actLbl
                                    anchors.centerIn: parent
                                    text: recRow.modelData.action
                                    color: recRow.isAllow
                                           ? Theme.cobaltIce
                                           : (recRow.isBlock ? Theme.obsidian : Theme.muted)
                                    font.family: bridge.monoFontFamily
                                    font.pixelSize: 10
                                    font.weight: Font.Bold
                                }
                            }
                        }

                        Item {
                            Layout.preferredWidth: 162
                            Layout.fillHeight: true

                            HoverHandler { id: ruleHover }

                            Text {
                                id: ruleTxt
                                anchors.fill: parent
                                verticalAlignment: Text.AlignVCenter
                                text: recRow.modelData.reason
                                color: Theme.alabasterSoft
                                font.family: bridge.monoFontFamily
                                font.pixelSize: 11
                                elide: Text.ElideRight
                            }

                            ToolTip.visible: ruleHover.hovered && ruleTxt.truncated
                            ToolTip.delay: 250
                            ToolTip.text: recRow.modelData.reason
                        }

                        Item {
                            Layout.fillWidth: true
                            Layout.fillHeight: true

                            HoverHandler { id: targetHover }

                            Text {
                                id: targetTxt
                                anchors.fill: parent
                                verticalAlignment: Text.AlignVCenter
                                text: recRow.modelData.target
                                color: Theme.muted
                                font.family: bridge.monoFontFamily
                                font.pixelSize: 11
                                elide: Text.ElideRight
                            }

                            ToolTip.visible: targetHover.hovered && targetTxt.truncated
                            ToolTip.delay: 250
                            ToolTip.text: recRow.modelData.target
                        }

                        Text {
                            text: recRow.modelData.hashShort
                            color: Theme.cobaltIce
                            font.family: bridge.monoFontFamily
                            font.pixelSize: 11
                            horizontalAlignment: Text.AlignRight
                            Layout.preferredWidth: 84
                        }

                        Item {
                            Layout.preferredWidth: 56
                            Layout.preferredHeight: 24

                            Rectangle {
                                id: allowItemBtn
                                visible: recRow.canAllowException
                                anchors.verticalCenter: parent.verticalCenter
                                anchors.right: parent.right
                                width: 54
                                height: 24
                                radius: Theme.radiusPill
                                color: allowItemHover.hovered ? Theme.cobaltGlass : "transparent"
                                border.width: (activeFocus || allowItemHover.hovered) ? 1 : 0
                                border.color: Theme.cobaltRim

                                activeFocusOnTab: visible
                                Accessible.role: Accessible.Button
                                Accessible.name: "Allow blocked " + recRow.modelData.protocol + " item " + recRow.modelData.target

                                Keys.onReturnPressed: (event) => {
                                    bridge.allowBlockedItem(
                                        recRow.modelData.protocol,
                                        recRow.modelData.reason,
                                        recRow.modelData.target
                                    )
                                    event.accepted = true
                                }
                                Keys.onSpacePressed: (event) => {
                                    bridge.allowBlockedItem(
                                        recRow.modelData.protocol,
                                        recRow.modelData.reason,
                                        recRow.modelData.target
                                    )
                                    event.accepted = true
                                }

                                HoverHandler {
                                    id: allowItemHover
                                    cursorShape: Qt.PointingHandCursor
                                }
                                TapHandler {
                                    onTapped: bridge.allowBlockedItem(
                                        recRow.modelData.protocol,
                                        recRow.modelData.reason,
                                        recRow.modelData.target
                                    )
                                }

                                Text {
                                    anchors.centerIn: parent
                                    text: "+ Allow"
                                    color: (allowItemHover.hovered || allowItemBtn.activeFocus)
                                           ? Theme.cobaltIce
                                           : Theme.muted
                                    font.family: bridge.monoFontFamily
                                    font.pixelSize: 10
                                    font.weight: Font.Medium
                                }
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

            // Serene Empty State
            Item {
                visible: bridge.auditEvents.length === 0
                Layout.fillWidth: true
                Layout.fillHeight: true

                ColumnLayout {
                    anchors.centerIn: parent
                    width: Math.min(parent.width - 80, 500)
                    spacing: 10

                    Text {
                        Layout.alignment: Qt.AlignHCenter
                        text: "No local receipts recorded yet."
                        color: Theme.alabaster
                        font.family: bridge.displayFontFamily
                        font.pixelSize: 18
                        font.weight: Font.Medium
                    }

                    Text {
                        Layout.fillWidth: true
                        horizontalAlignment: Text.AlignHCenter
                        wrapMode: Text.WordWrap
                        text: "Blocked threats and verified receipts appear here as soon as an AI agent runs behind Nullplane."
                        color: Theme.muted
                        font.family: bridge.uiFontFamily
                        font.pixelSize: 13
                    }

                    Rectangle {
                        id: emptyLaunchBtn
                        Layout.alignment: Qt.AlignHCenter
                        Layout.topMargin: 6
                        Layout.preferredWidth: emptyBtnText.implicitWidth + 32
                        Layout.preferredHeight: 38
                        radius: Theme.radiusPill
                        color: emptyBtnHover.hovered ? Theme.alabasterPure : Theme.alabaster
                        border.width: activeFocus ? 2 : 0
                        border.color: Theme.cobaltBright

                        activeFocusOnTab: visible && !bridge.demoRunning
                        Accessible.role: Accessible.Button
                        Accessible.name: "Run 3 ms offline Test Shield"

                        Keys.onReturnPressed: (event) => {
                            if (!bridge.demoRunning) {
                                bridge.runLiveDemo()
                                event.accepted = true
                            }
                        }
                        Keys.onSpacePressed: (event) => {
                            if (!bridge.demoRunning) {
                                bridge.runLiveDemo()
                                event.accepted = true
                            }
                        }

                        HoverHandler {
                            id: emptyBtnHover
                            cursorShape: bridge.demoRunning ? Qt.ArrowCursor : Qt.PointingHandCursor
                        }
                        TapHandler {
                            enabled: !bridge.demoRunning
                            onTapped: bridge.runLiveDemo()
                        }

                        Text {
                            id: emptyBtnText
                            anchors.centerIn: parent
                            text: bridge.demoRunning ? "Running Test..." : "Run 3 ms Test Shield"
                            color: Theme.obsidian
                            font.family: bridge.uiFontFamily
                            font.pixelSize: 12
                            font.weight: Font.DemiBold
                        }
                    }
                }
            }
        }
    }
}
