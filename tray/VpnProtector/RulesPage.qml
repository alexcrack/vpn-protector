pragma ComponentBehavior: Bound
import QtQuick
import QtQuick.Controls.Basic
import QtQuick.Dialogs
import QtQuick.Layouts

// Rules: filter by text and type, edit in a dialog, import/export JSON.
Page {
    id: page
    background: null
    padding: 26
    topPadding: 22
    readonly property var model: Backend.rules
    readonly property bool canEdit: Backend.daemon.running && Backend.daemon.canModify

    function focusSearch() { search.forceActiveFocus() }
    function addRule() { dialog.openNew() }
    function edit(row) { if (canEdit) dialog.openEdit(model.get(row)) }
    function removeAt(row) {
        const r = model.get(row)
        if (r.type)
            Backend.daemon.removeRule(r.type, r.value)
    }
    function toggleAt(row) {
        const r = Object.assign({}, model.get(row))
        r.enabled = !r.enabled
        Backend.daemon.addRule(r)
    }
    function typeLabel(t) {
        return t === "domain" ? "Domain" : t === "cidr" ? "Network" : t === "country" ? "Country" : t === "app" ? "App" : t
    }
    function valueLabel(t, v) { return t === "app" ? Backend.appName(v) : v }

    ColumnLayout {
        anchors.fill: parent
        spacing: 14

        RowLayout {
            Layout.fillWidth: true
            spacing: 8
            ColumnLayout {
                spacing: 2
                Text { text: "Rules"; font.pixelSize: 22; font.weight: Font.Bold; color: Theme.text }
                Text {
                    text: page.model.count === page.model.totalCount
                          ? page.model.totalCount + " rules · disabled rules are kept but have no effect"
                          : page.model.count + " of " + page.model.totalCount + " rules"
                    color: Theme.muted
                }
            }
            Item { Layout.fillWidth: true }
            AppButton { text: "Import…"; enabled: page.canEdit; onClicked: openFile.open() }
            AppButton { text: "Export…"; enabled: page.model.totalCount > 0; onClicked: saveFile.open() }
            AppButton { text: "Add rule"; primary: true; enabled: page.canEdit; onClicked: page.addRule() }
        }

        RowLayout {
            Layout.fillWidth: true
            spacing: 10
            Field {
                id: search
                Layout.fillWidth: true
                placeholderText: "Search rules (Ctrl+F)"
                onTextChanged: page.model.filterText = text
                Keys.onEscapePressed: text = ""
            }
            Segmented {
                options: [{ text: "All", value: "" }, { text: "Domains", value: "domain" }, { text: "Networks", value: "cidr" },
                          { text: "Countries", value: "country" }, { text: "Apps", value: "app" }]
                value: page.model.filterType
                onActivated: (v) => page.model.filterType = v
            }
        }

        Card {
            Layout.fillWidth: true
            Layout.fillHeight: true
            padding: 0
            clip: true

            ListView {
                id: list
                anchors.fill: parent
                model: page.model
                clip: true
                currentIndex: -1
                keyNavigationEnabled: true
                activeFocusOnTab: true
                ScrollBar.vertical: ScrollBar {}
                Keys.onDeletePressed: if (page.canEdit && currentIndex >= 0) page.removeAt(currentIndex)
                Keys.onReturnPressed: if (currentIndex >= 0) page.edit(currentIndex)
                Keys.onSpacePressed: if (page.canEdit && currentIndex >= 0) page.toggleAt(currentIndex)

                header: Rectangle {
                    width: list.width
                    height: 36
                    color: "transparent"
                    RowLayout {
                        anchors.fill: parent
                        anchors.leftMargin: 16
                        anchors.rightMargin: 16
                        spacing: 12
                        Text { Layout.preferredWidth: 44; text: "On"; font.pixelSize: 12; color: Theme.subtle }
                        Text { Layout.preferredWidth: 80; text: "Type"; font.pixelSize: 12; color: Theme.subtle }
                        Text { Layout.fillWidth: true; text: "Value"; font.pixelSize: 12; color: Theme.subtle }
                        Text { Layout.preferredWidth: 96; text: "Route"; font.pixelSize: 12; color: Theme.subtle }
                        Item { Layout.preferredWidth: 64 }
                    }
                    Rectangle { anchors.bottom: parent.bottom; width: parent.width; height: 1; color: Theme.divider }
                }

                delegate: Rectangle {
                    id: row
                    required property int index
                    required property string type
                    required property string value
                    required property string action
                    required property bool enabled
                    required property string comment
                    required property string note
                    required property bool warn
                    width: list.width
                    height: Math.max(48, lay.implicitHeight + 16)
                    color: ListView.isCurrentItem && list.activeFocus ? Theme.selection : hover.hovered ? Theme.divider : "transparent"
                    HoverHandler { id: hover }
                    TapHandler {
                        onTapped: { list.currentIndex = row.index; list.forceActiveFocus() }
                        onDoubleTapped: page.edit(row.index)
                    }

                    RowLayout {
                        id: lay
                        anchors.fill: parent
                        anchors.leftMargin: 16
                        anchors.rightMargin: 16
                        spacing: 12
                        Item {
                            Layout.preferredWidth: 44
                            implicitHeight: tog.implicitHeight
                            Toggle {
                                id: tog
                                small: true
                                checked: row.enabled
                                enabled: page.canEdit
                                Accessible.name: "Rule enabled"
                                onToggled: { page.toggleAt(row.index); checked = Qt.binding(() => row.enabled) }
                            }
                        }
                        Text {
                            Layout.preferredWidth: 80
                            text: page.typeLabel(row.type)
                            color: Theme.muted
                            font.pixelSize: 13
                        }
                        ColumnLayout {
                            Layout.fillWidth: true
                            spacing: 2
                            Text {
                                Layout.fillWidth: true
                                text: page.valueLabel(row.type, row.value)
                                color: row.enabled ? Theme.text : Theme.disabledText
                                font.family: row.type === "app" ? Theme.font : Theme.mono
                                font.pixelSize: row.type === "app" ? 13 : 12.5
                                elide: Text.ElideMiddle
                            }
                            Text {
                                Layout.fillWidth: true
                                visible: text.length > 0
                                text: [row.type === "app" && page.valueLabel(row.type, row.value) !== row.value ? row.value : "",
                                       row.comment, row.note].filter(s => s).join(" · ")
                                color: row.warn ? Theme.amberText : Theme.subtle
                                font.pixelSize: 12
                                elide: Text.ElideRight
                            }
                        }
                        Item {
                            Layout.preferredWidth: 96
                            implicitHeight: pill.implicitHeight
                            Pill {
                                id: pill
                                text: row.action === "vpn" ? "VPN only" : "Direct"
                                tint: row.action === "vpn" ? Theme.vpnSoft : Theme.directSoft
                                fg: row.action === "vpn" ? Theme.vpn : Theme.direct
                                opacity: row.enabled ? 1 : 0.5
                            }
                        }
                        Row {
                            Layout.preferredWidth: 64
                            spacing: 4
                            opacity: hover.hovered || row.ListView.isCurrentItem ? 1 : 0
                            IconButton { glyph: "M4 20h4l10-10-4-4L4 16zM13.5 6.5l4 4"; label: "Edit"; enabled: page.canEdit; onClicked: page.edit(row.index) }
                            IconButton { glyph: "M5 7h14M10 11v6M14 11v6M6 7l1 13h10l1-13M9 7V4h6v3"; label: "Delete"; danger: true; enabled: page.canEdit; onClicked: page.removeAt(row.index) }
                        }
                    }
                    Rectangle { anchors.bottom: parent.bottom; x: 16; width: parent.width - 32; height: 1; color: Theme.divider }
                }

                Text {
                    anchors.centerIn: parent
                    visible: list.count === 0
                    width: parent.width - 80
                    horizontalAlignment: Text.AlignHCenter
                    wrapMode: Text.Wrap
                    text: page.model.totalCount === 0 ? "No rules yet. Add a domain, network, country or app to route it direct or only through the VPN."
                                                       : "No rules match the filter."
                    color: Theme.subtle
                }
            }
        }
    }

    RuleDialog { id: dialog }
    ImportDialog { id: importDialog }

    FileDialog {
        id: saveFile
        title: "Export rules"
        fileMode: FileDialog.SaveFile
        defaultSuffix: "json"
        nameFilters: ["JSON files (*.json)"]
        onAccepted: {
            const err = Backend.saveText(selectedFile, Backend.rules.exportJson(Backend.rules.all()))
            Backend.toast(err ? "Export failed: " + err : "Exported " + Backend.rules.totalCount + " rules", !!err)
        }
    }
    FileDialog {
        id: openFile
        title: "Import rules"
        nameFilters: ["JSON files (*.json)", "All files (*)"]
        onAccepted: importDialog.openWith(Backend.importFile(selectedFile))
    }

    component IconButton: AbstractButton {
        id: ib
        property string glyph
        property string label
        property bool danger: false
        width: 28; height: 28
        hoverEnabled: true
        Accessible.name: label
        ToolTip.visible: hovered
        ToolTip.text: label
        ToolTip.delay: 600
        background: Rectangle { radius: 6; color: ib.hovered ? Theme.segBg : "transparent" }
        contentItem: Item {
            ShapeIcon { anchors.centerIn: parent; path: ib.glyph; color: !ib.enabled ? Theme.disabledText : ib.danger && ib.hovered ? Theme.red : Theme.muted }
        }
    }
}
