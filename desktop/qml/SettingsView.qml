import QtQuick
import QtQuick.Controls
import QtQuick.Dialogs
import QtQuick.Layouts

Flickable {
    id: settingsRoot
    clip: true
    contentWidth: width
    contentHeight: settingsColumn.implicitHeight + 56
    boundsBehavior: Flickable.StopAtBounds

    ScrollBar.vertical: ScrollBar {
        policy: ScrollBar.AsNeeded
    }

    FileDialog {
        id: auditPathDialog
        title: "Select Local Audit Log (.jsonl)"
        nameFilters: ["Nullplane Audit Log (*.jsonl *.sealed)", "All files (*)"]
        onAccepted: {
            if (selectedFile) {
                bridge.auditLogPath = selectedFile.toString()
            }
        }
    }

    ColumnLayout {
        id: settingsColumn
        width: settingsRoot.width - 80
        x: 40
        y: 32
        spacing: 0

        // 1. Clean Top Header
        ColumnLayout {
            Layout.fillWidth: true
            Layout.bottomMargin: 22
            spacing: 6

            Text {
                text: "Settings"
                color: Theme.alabaster
                font.family: bridge.displayFontFamily
                font.pixelSize: 28
                font.weight: Font.Medium
                font.letterSpacing: -0.8
            }

            Text {
                text: "Automation, exceptions, local paths, and tray behavior."
                color: Theme.muted
                font.family: bridge.uiFontFamily
                font.pixelSize: 13
            }
        }

        // Top Rule
        Rectangle {
            Layout.fillWidth: true
            Layout.preferredHeight: 1
            color: Theme.hairline
        }

        // Row 1: MCP Autopilot
        Item {
            Layout.fillWidth: true
            Layout.preferredHeight: 62

            RowLayout {
                anchors.fill: parent
                spacing: 16

                ColumnLayout {
                    Layout.fillWidth: true
                    spacing: 2

                    Text {
                        text: "MCP Autopilot"
                        color: Theme.alabaster
                        font.family: bridge.uiFontFamily
                        font.pixelSize: 13
                        font.weight: Font.Medium
                    }

                    Text {
                        text: bridge.autopilotMode === "auto"
                              ? "Auto-wraps newly added stdio MCP servers with 0600 backup."
                              : (bridge.autopilotMode === "notify"
                                 ? "Notifies when an unprotected stdio MCP server is detected."
                                 : "Background config watcher off. Run Protect All manually.")
                        color: Theme.muted
                        font.family: bridge.uiFontFamily
                        font.pixelSize: 12
                        elide: Text.ElideRight
                        Layout.fillWidth: true
                    }
                }

                Rectangle {
                    Layout.preferredHeight: 30
                    Layout.preferredWidth: autoSegRow.implicitWidth + 6
                    radius: Theme.radiusPill
                    color: Theme.pillTrack
                    border.width: 1
                    border.color: Theme.hairline

                    RowLayout {
                        id: autoSegRow
                        anchors.centerIn: parent
                        spacing: 2

                        Repeater {
                            model: [
                                { id: "off", label: "Off" },
                                { id: "notify", label: "Notify" },
                                { id: "auto", label: "Auto-Protect" }
                            ]

                            delegate: Rectangle {
                                id: autoPill
                                required property var modelData
                                readonly property bool isSelected: bridge.autopilotMode === modelData.id

                                Layout.preferredHeight: 24
                                Layout.preferredWidth: autoPillTxt.implicitWidth + 18
                                radius: Theme.radiusPill
                                color: isSelected
                                       ? Theme.alabaster
                                       : (autoPillHover.hovered ? "#12f6f4ec" : "transparent")
                                border.width: activeFocus ? 1 : 0
                                border.color: Theme.cobaltRim

                                activeFocusOnTab: true
                                Accessible.role: Accessible.RadioButton
                                Accessible.name: "MCP Autopilot mode " + modelData.label
                                Accessible.checked: isSelected

                                Keys.onReturnPressed: (event) => {
                                    bridge.autopilotMode = autoPill.modelData.id
                                    event.accepted = true
                                }
                                Keys.onSpacePressed: (event) => {
                                    bridge.autopilotMode = autoPill.modelData.id
                                    event.accepted = true
                                }

                                HoverHandler {
                                    id: autoPillHover
                                    cursorShape: Qt.PointingHandCursor
                                }
                                TapHandler {
                                    onTapped: bridge.autopilotMode = autoPill.modelData.id
                                }

                                Text {
                                    id: autoPillTxt
                                    anchors.centerIn: parent
                                    text: autoPill.modelData.label
                                    color: autoPill.isSelected
                                           ? Theme.obsidian
                                           : (autoPillHover.hovered ? Theme.alabaster : Theme.muted)
                                    font.family: bridge.uiFontFamily
                                    font.pixelSize: 11
                                    font.weight: autoPill.isSelected ? Font.DemiBold : Font.Medium
                                }
                            }
                        }
                    }
                }
            }
        }

        Rectangle {
            Layout.fillWidth: true
            Layout.preferredHeight: 1
            color: Theme.hairlineSoft
        }

        // Row 2: Excluded Servers
        ColumnLayout {
            Layout.fillWidth: true
            Layout.topMargin: 13
            Layout.bottomMargin: 13
            spacing: 8

            RowLayout {
                Layout.fillWidth: true
                spacing: 12

                Text {
                    text: "Excluded Servers"
                    color: Theme.alabaster
                    font.family: bridge.uiFontFamily
                    font.pixelSize: 13
                    font.weight: Font.Medium
                }

                Text {
                    text: "Skipped by Protect All"
                    color: Theme.dim
                    font.family: bridge.uiFontFamily
                    font.pixelSize: 12
                }

                Item { Layout.fillWidth: true }

                TextField {
                    id: excludedServerField
                    Layout.preferredWidth: 224
                    Layout.preferredHeight: 30
                    placeholderText: "Add server name"
                    placeholderTextColor: Theme.dim
                    color: Theme.alabaster
                    font.family: bridge.monoFontFamily
                    font.pixelSize: 11
                    leftPadding: 12
                    rightPadding: 12
                    selectionColor: Theme.cobalt
                    selectedTextColor: Theme.alabasterPure
                    Accessible.name: "Excluded MCP server name"
                    onAccepted: {
                        if (bridge.addExcludedServer(text)) {
                            text = ""
                        }
                    }
                    background: Rectangle {
                        radius: Theme.radiusPill
                        color: Theme.pillTrack
                        border.width: 1
                        border.color: excludedServerField.activeFocus ? Theme.cobaltRim : Theme.hairline
                    }
                }

                Rectangle {
                    id: addExcludedBtn
                    Layout.preferredWidth: 56
                    Layout.preferredHeight: 30
                    radius: Theme.radiusPill
                    color: addExclHover.hovered ? "#18f6f4ec" : "transparent"
                    border.width: activeFocus ? 2 : 1
                    border.color: activeFocus
                                  ? Theme.cobaltRim
                                  : (addExclHover.hovered ? Theme.hairlineStrong : Theme.hairline)

                    activeFocusOnTab: true
                    Accessible.role: Accessible.Button
                    Accessible.name: "Add excluded MCP server"

                    Keys.onReturnPressed: (event) => {
                        if (bridge.addExcludedServer(excludedServerField.text)) {
                            excludedServerField.text = ""
                        }
                        event.accepted = true
                    }
                    Keys.onSpacePressed: (event) => {
                        if (bridge.addExcludedServer(excludedServerField.text)) {
                            excludedServerField.text = ""
                        }
                        event.accepted = true
                    }

                    HoverHandler {
                        id: addExclHover
                        cursorShape: Qt.PointingHandCursor
                    }
                    TapHandler {
                        onTapped: {
                            if (bridge.addExcludedServer(excludedServerField.text)) {
                                excludedServerField.text = ""
                            }
                        }
                    }

                    Text {
                        anchors.centerIn: parent
                        text: "Add"
                        color: Theme.alabaster
                        font.family: bridge.uiFontFamily
                        font.pixelSize: 12
                        font.weight: Font.Medium
                    }
                }
            }

            Flow {
                visible: bridge.excludedServers.length > 0
                Layout.fillWidth: true
                spacing: 8

                Repeater {
                    model: bridge.excludedServers

                    delegate: Rectangle {
                        id: exclChip
                        required property string modelData
                        height: 25
                        width: exclChipRow.implicitWidth + 18
                        radius: Theme.radiusPill
                        color: Theme.pillTrack
                        border.width: 1
                        border.color: rmExclBtn.activeFocus ? Theme.cobaltRim : Theme.hairline

                        RowLayout {
                            id: exclChipRow
                            anchors.centerIn: parent
                            spacing: 7

                            Text {
                                text: exclChip.modelData
                                color: Theme.alabasterSoft
                                font.family: bridge.monoFontFamily
                                font.pixelSize: 11
                            }

                            Item {
                                id: rmExclBtn
                                width: 14
                                height: 18
                                activeFocusOnTab: true
                                Accessible.role: Accessible.Button
                                Accessible.name: "Remove excluded server " + exclChip.modelData

                                Keys.onReturnPressed: (event) => {
                                    bridge.removeExcludedServer(exclChip.modelData)
                                    event.accepted = true
                                }
                                Keys.onSpacePressed: (event) => {
                                    bridge.removeExcludedServer(exclChip.modelData)
                                    event.accepted = true
                                }

                                HoverHandler {
                                    id: rmExclHover
                                    cursorShape: Qt.PointingHandCursor
                                }
                                TapHandler {
                                    onTapped: bridge.removeExcludedServer(exclChip.modelData)
                                }

                                Text {
                                    anchors.centerIn: parent
                                    text: "×"
                                    color: (rmExclHover.hovered || rmExclBtn.activeFocus) ? Theme.alabaster : Theme.dim
                                    font.family: bridge.uiFontFamily
                                    font.pixelSize: 13
                                    font.weight: Font.Medium
                                }
                            }
                        }
                    }
                }
            }

            Text {
                visible: bridge.excludedServers.length === 0
                text: "No excluded servers."
                color: Theme.dim
                font.family: bridge.monoFontFamily
                font.pixelSize: 11
            }
        }

        Rectangle {
            Layout.fillWidth: true
            Layout.preferredHeight: 1
            color: Theme.hairlineSoft
        }

        // Row 3: Allowed Egress Domains
        ColumnLayout {
            Layout.fillWidth: true
            Layout.topMargin: 13
            Layout.bottomMargin: 13
            spacing: 8

            RowLayout {
                Layout.fillWidth: true
                spacing: 12

                Text {
                    text: "Allowed Egress Domains"
                    color: Theme.alabaster
                    font.family: bridge.uiFontFamily
                    font.pixelSize: 13
                    font.weight: Font.Medium
                }

                Text {
                    text: "Saved for Safe YOLO"
                    color: Theme.dim
                    font.family: bridge.uiFontFamily
                    font.pixelSize: 12
                }

                Item { Layout.fillWidth: true }

                TextField {
                    id: domainField
                    Layout.preferredWidth: 224
                    Layout.preferredHeight: 30
                    placeholderText: "Add hostname"
                    placeholderTextColor: Theme.dim
                    color: Theme.alabaster
                    font.family: bridge.monoFontFamily
                    font.pixelSize: 11
                    leftPadding: 12
                    rightPadding: 12
                    selectionColor: Theme.cobalt
                    selectedTextColor: Theme.alabasterPure
                    Accessible.name: "Allowed egress domain"
                    onAccepted: {
                        if (bridge.addAllowedDomain(text)) {
                            text = ""
                        }
                    }
                    background: Rectangle {
                        radius: Theme.radiusPill
                        color: Theme.pillTrack
                        border.width: 1
                        border.color: domainField.activeFocus ? Theme.cobaltRim : Theme.hairline
                    }
                }

                Rectangle {
                    id: addDomainBtn
                    Layout.preferredWidth: 56
                    Layout.preferredHeight: 30
                    radius: Theme.radiusPill
                    color: addDomHover.hovered ? "#18f6f4ec" : "transparent"
                    border.width: activeFocus ? 2 : 1
                    border.color: activeFocus
                                  ? Theme.cobaltRim
                                  : (addDomHover.hovered ? Theme.hairlineStrong : Theme.hairline)

                    activeFocusOnTab: true
                    Accessible.role: Accessible.Button
                    Accessible.name: "Add allowed egress domain"

                    Keys.onReturnPressed: (event) => {
                        if (bridge.addAllowedDomain(domainField.text)) {
                            domainField.text = ""
                        }
                        event.accepted = true
                    }
                    Keys.onSpacePressed: (event) => {
                        if (bridge.addAllowedDomain(domainField.text)) {
                            domainField.text = ""
                        }
                        event.accepted = true
                    }

                    HoverHandler {
                        id: addDomHover
                        cursorShape: Qt.PointingHandCursor
                    }
                    TapHandler {
                        onTapped: {
                            if (bridge.addAllowedDomain(domainField.text)) {
                                domainField.text = ""
                            }
                        }
                    }

                    Text {
                        anchors.centerIn: parent
                        text: "Add"
                        color: Theme.alabaster
                        font.family: bridge.uiFontFamily
                        font.pixelSize: 12
                        font.weight: Font.Medium
                    }
                }
            }

            Flow {
                visible: bridge.allowedDomains.length > 0
                Layout.fillWidth: true
                spacing: 8

                Repeater {
                    model: bridge.allowedDomains

                    delegate: Rectangle {
                        id: domChip
                        required property string modelData
                        height: 25
                        width: domChipRow.implicitWidth + 18
                        radius: Theme.radiusPill
                        color: Theme.pillTrack
                        border.width: 1
                        border.color: rmDomBtn.activeFocus ? Theme.cobaltRim : Theme.hairline

                        RowLayout {
                            id: domChipRow
                            anchors.centerIn: parent
                            spacing: 7

                            Text {
                                text: domChip.modelData
                                color: Theme.alabasterSoft
                                font.family: bridge.monoFontFamily
                                font.pixelSize: 11
                            }

                            Item {
                                id: rmDomBtn
                                width: 14
                                height: 18
                                activeFocusOnTab: true
                                Accessible.role: Accessible.Button
                                Accessible.name: "Remove domain " + domChip.modelData

                                Keys.onReturnPressed: (event) => {
                                    bridge.removeAllowedDomain(domChip.modelData)
                                    event.accepted = true
                                }
                                Keys.onSpacePressed: (event) => {
                                    bridge.removeAllowedDomain(domChip.modelData)
                                    event.accepted = true
                                }

                                HoverHandler {
                                    id: rmHover
                                    cursorShape: Qt.PointingHandCursor
                                }
                                TapHandler {
                                    onTapped: bridge.removeAllowedDomain(domChip.modelData)
                                }

                                Text {
                                    anchors.centerIn: parent
                                    text: "×"
                                    color: (rmHover.hovered || rmDomBtn.activeFocus) ? Theme.alabaster : Theme.dim
                                    font.family: bridge.uiFontFamily
                                    font.pixelSize: 13
                                    font.weight: Font.Medium
                                }
                            }
                        }
                    }
                }
            }

            Text {
                visible: bridge.allowedDomains.length === 0
                text: "No custom domains saved."
                color: Theme.dim
                font.family: bridge.monoFontFamily
                font.pixelSize: 11
            }
        }

        Rectangle {
            Layout.fillWidth: true
            Layout.preferredHeight: 1
            color: Theme.hairlineSoft
        }

        // Row 4: Engine Binary
        Item {
            Layout.fillWidth: true
            Layout.preferredHeight: 54

            RowLayout {
                anchors.fill: parent
                spacing: 14

                Text {
                    text: "Engine Binary"
                    color: Theme.alabaster
                    font.family: bridge.uiFontFamily
                    font.pixelSize: 13
                    font.weight: Font.Medium
                    Layout.preferredWidth: 152
                }

                Text {
                    text: bridge.binaryFound
                          ? (bridge.engineVersion + " · " + bridge.displayPath(bridge.binaryPath))
                          : "Not found (install nullplane in PATH or set NULLPLANE_BIN)"
                    color: Theme.muted
                    font.family: bridge.monoFontFamily
                    font.pixelSize: 12
                    elide: Text.ElideMiddle
                    Layout.fillWidth: true
                }

                Rectangle {
                    Layout.preferredHeight: 22
                    Layout.preferredWidth: healthPillRow.implicitWidth + 16
                    radius: Theme.radiusPill
                    color: bridge.binaryFound ? Theme.cobaltGlass : Theme.alabaster
                    border.width: 1
                    border.color: bridge.binaryFound ? Theme.cobaltRim : Theme.alabaster

                    RowLayout {
                        id: healthPillRow
                        anchors.centerIn: parent
                        spacing: 6

                        Rectangle {
                            visible: bridge.binaryFound
                            width: 5
                            height: 5
                            radius: 3
                            color: Theme.cobaltBright
                        }

                        Text {
                            text: bridge.binaryFound ? "Healthy" : "Missing"
                            color: bridge.binaryFound ? Theme.cobaltIce : Theme.obsidian
                            font.family: bridge.uiFontFamily
                            font.pixelSize: 11
                            font.weight: Font.Medium
                        }
                    }
                }

                Rectangle {
                    id: recheckBtn
                    Layout.preferredWidth: 82
                    Layout.preferredHeight: 28
                    radius: Theme.radiusPill
                    color: recheckHover.hovered ? "#14f6f4ec" : "transparent"
                    border.width: activeFocus ? 2 : 1
                    border.color: activeFocus
                                  ? Theme.cobaltRim
                                  : (recheckHover.hovered ? Theme.hairlineStrong : Theme.hairline)

                    activeFocusOnTab: true
                    Accessible.role: Accessible.Button
                    Accessible.name: "Re-check local nullplane binary"

                    Keys.onReturnPressed: (event) => {
                        bridge.refreshBinary()
                        event.accepted = true
                    }
                    Keys.onSpacePressed: (event) => {
                        bridge.refreshBinary()
                        event.accepted = true
                    }

                    HoverHandler {
                        id: recheckHover
                        cursorShape: Qt.PointingHandCursor
                    }
                    TapHandler {
                        onTapped: bridge.refreshBinary()
                    }

                    Text {
                        anchors.centerIn: parent
                        text: "Re-check"
                        color: Theme.alabaster
                        font.family: bridge.uiFontFamily
                        font.pixelSize: 12
                        font.weight: Font.Medium
                    }
                }
            }
        }

        Rectangle {
            Layout.fillWidth: true
            Layout.preferredHeight: 1
            color: Theme.hairlineSoft
        }

        // Row 5: Audit Log
        Item {
            Layout.fillWidth: true
            Layout.preferredHeight: 54

            RowLayout {
                anchors.fill: parent
                spacing: 14

                Text {
                    text: "Audit Log"
                    color: Theme.alabaster
                    font.family: bridge.uiFontFamily
                    font.pixelSize: 13
                    font.weight: Font.Medium
                    Layout.preferredWidth: 152
                }

                Text {
                    text: bridge.displayPath(bridge.auditLogPath)
                    color: Theme.muted
                    font.family: bridge.monoFontFamily
                    font.pixelSize: 12
                    elide: Text.ElideMiddle
                    Layout.fillWidth: true
                }

                Rectangle {
                    id: browseAuditBtn
                    Layout.preferredWidth: 74
                    Layout.preferredHeight: 28
                    radius: Theme.radiusPill
                    color: browseAuditHover.hovered ? "#14f6f4ec" : "transparent"
                    border.width: activeFocus ? 2 : 1
                    border.color: activeFocus
                                  ? Theme.cobaltRim
                                  : (browseAuditHover.hovered ? Theme.hairlineStrong : Theme.hairline)

                    activeFocusOnTab: true
                    Accessible.role: Accessible.Button
                    Accessible.name: "Browse local audit log path"

                    Keys.onReturnPressed: (event) => {
                        auditPathDialog.open()
                        event.accepted = true
                    }
                    Keys.onSpacePressed: (event) => {
                        auditPathDialog.open()
                        event.accepted = true
                    }

                    HoverHandler {
                        id: browseAuditHover
                        cursorShape: Qt.PointingHandCursor
                    }
                    TapHandler {
                        onTapped: auditPathDialog.open()
                    }

                    Text {
                        anchors.centerIn: parent
                        text: "Browse"
                        color: Theme.alabaster
                        font.family: bridge.uiFontFamily
                        font.pixelSize: 12
                        font.weight: Font.Medium
                    }
                }

                Rectangle {
                    id: resetAuditBtn
                    Layout.preferredWidth: 62
                    Layout.preferredHeight: 28
                    radius: Theme.radiusPill
                    color: resetAuditHover.hovered ? "#14f6f4ec" : "transparent"
                    border.width: activeFocus ? 2 : 1
                    border.color: activeFocus
                                  ? Theme.cobaltRim
                                  : (resetAuditHover.hovered ? Theme.hairlineStrong : Theme.hairline)

                    activeFocusOnTab: true
                    Accessible.role: Accessible.Button
                    Accessible.name: "Reset audit log path to default"

                    Keys.onReturnPressed: (event) => {
                        bridge.resetAuditLogPath()
                        event.accepted = true
                    }
                    Keys.onSpacePressed: (event) => {
                        bridge.resetAuditLogPath()
                        event.accepted = true
                    }

                    HoverHandler {
                        id: resetAuditHover
                        cursorShape: Qt.PointingHandCursor
                    }
                    TapHandler {
                        onTapped: bridge.resetAuditLogPath()
                    }

                    Text {
                        anchors.centerIn: parent
                        text: "Reset"
                        color: resetAuditHover.hovered ? Theme.alabaster : Theme.muted
                        font.family: bridge.uiFontFamily
                        font.pixelSize: 12
                    }
                }
            }
        }

        Rectangle {
            Layout.fillWidth: true
            Layout.preferredHeight: 1
            color: Theme.hairlineSoft
        }

        // Row 6: System Tray
        Item {
            Layout.fillWidth: true
            Layout.preferredHeight: 54

            RowLayout {
                anchors.fill: parent
                spacing: 14
                opacity: bridge.trayAvailable ? 1.0 : 0.45

                Text {
                    text: "System Tray"
                    color: Theme.alabaster
                    font.family: bridge.uiFontFamily
                    font.pixelSize: 13
                    font.weight: Font.Medium
                    Layout.preferredWidth: 152
                }

                Text {
                    text: bridge.trayAvailable
                          ? "Keep running in tray on window close"
                          : "Keep running in tray on window close (unavailable in current session)"
                    color: Theme.muted
                    font.family: bridge.uiFontFamily
                    font.pixelSize: 12
                    elide: Text.ElideRight
                    Layout.fillWidth: true
                }

                Rectangle {
                    id: trayToggle
                    Layout.preferredWidth: 40
                    Layout.minimumWidth: 40
                    Layout.preferredHeight: 22
                    radius: 11
                    color: (bridge.trayAvailable && bridge.minimizeToTray) ? Theme.alabaster : Theme.pillTrack
                    border.width: 1
                    border.color: activeFocus
                                  ? Theme.cobaltRim
                                  : ((bridge.trayAvailable && bridge.minimizeToTray) ? Theme.alabaster : Theme.hairlineStrong)

                    activeFocusOnTab: bridge.trayAvailable
                    Accessible.role: Accessible.CheckBox
                    Accessible.name: "Keep running in tray on window close"
                    Accessible.checked: bridge.minimizeToTray

                    Keys.onReturnPressed: (event) => {
                        if (bridge.trayAvailable) {
                            bridge.minimizeToTray = !bridge.minimizeToTray
                            event.accepted = true
                        }
                    }
                    Keys.onSpacePressed: (event) => {
                        if (bridge.trayAvailable) {
                            bridge.minimizeToTray = !bridge.minimizeToTray
                            event.accepted = true
                        }
                    }

                    HoverHandler {
                        enabled: bridge.trayAvailable
                        cursorShape: bridge.trayAvailable ? Qt.PointingHandCursor : Qt.ArrowCursor
                    }
                    TapHandler {
                        enabled: bridge.trayAvailable
                        onTapped: bridge.minimizeToTray = !bridge.minimizeToTray
                    }

                    Rectangle {
                        width: 14
                        height: 14
                        radius: 7
                        y: 3
                        x: (bridge.trayAvailable && bridge.minimizeToTray) ? parent.width - width - 4 : 4
                        color: (bridge.trayAvailable && bridge.minimizeToTray) ? Theme.obsidian : Theme.muted
                        Behavior on x { NumberAnimation { duration: 120 } }
                    }
                }
            }
        }

        // Bottom Rule & Quiet Licensing Footer
        Rectangle {
            Layout.fillWidth: true
            Layout.preferredHeight: 1
            color: Theme.hairline
        }

        Text {
            Layout.fillWidth: true
            Layout.topMargin: 18
            text: "Apache-2.0 · Qt 6 © The Qt Company Ltd. (LGPLv3, dynamic) · Geist & Nullplane Display (OFL 1.1) · See THIRD_PARTY_NOTICES.md"
            color: Theme.dim
            font.family: bridge.monoFontFamily
            font.pixelSize: 10.5
            elide: Text.ElideRight
        }
    }
}
