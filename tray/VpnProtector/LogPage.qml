pragma ComponentBehavior: Bound
import QtQuick
import QtQuick.Controls.Basic
import QtQuick.Dialogs
import QtQuick.Layouts

// Log: the daemon's recent events (ring buffer) and live ones.
Page {
    id: page
    background: null
    padding: 26
    topPadding: 22
    readonly property var model: Backend.log
    function focusSearch() { search.forceActiveFocus() }

    ColumnLayout {
        anchors.fill: parent
        spacing: 14
        RowLayout {
            Layout.fillWidth: true
            spacing: 8
            ColumnLayout {
                spacing: 2
                Text { text: "Log"; font.pixelSize: 22; font.weight: Font.Bold; color: Theme.text }
                Text { text: "Recent daemon events, newest first"; color: Theme.muted }
            }
            Item { Layout.fillWidth: true }
            AppButton { text: "Copy"; enabled: page.model.count > 0; onClicked: { Backend.copyText(page.model.text()); Backend.toast("Copied " + page.model.count + " events", false) } }
            AppButton { text: "Save as…"; enabled: page.model.count > 0; onClicked: saveFile.open() }
        }
        RowLayout {
            Layout.fillWidth: true
            spacing: 10
            Field {
                id: search
                Layout.fillWidth: true
                placeholderText: "Search (Ctrl+F)"
                onTextChanged: page.model.search = text
                Keys.onEscapePressed: text = ""
            }
            Segmented {
                options: [{ text: "All", value: "" }, { text: "Info", value: "info" }, { text: "Warnings", value: "warn" }, { text: "Errors", value: "error" }]
                value: page.model.level
                onActivated: (v) => page.model.level = v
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
                anchors.topMargin: 6
                anchors.bottomMargin: 6
                model: page.model
                clip: true
                reuseItems: true
                ScrollBar.vertical: ScrollBar {}
                delegate: Item {
                    id: row
                    required property string time
                    required property string level
                    required property string message
                    required property string attrs
                    width: list.width
                    height: lay.implicitHeight + 10
                    RowLayout {
                        id: lay
                        x: 16
                        y: 5
                        width: parent.width - 32
                        spacing: 12
                        Text { Layout.alignment: Qt.AlignTop; text: row.time; font.family: Theme.mono; font.pixelSize: 12; color: Theme.subtle }
                        Rectangle {
                            Layout.alignment: Qt.AlignTop
                            Layout.topMargin: 1
                            implicitWidth: 52; implicitHeight: 18; radius: 4
                            color: row.level === "error" ? Theme.redSoft : row.level === "warn" ? Theme.amberSoft : Theme.greySoft
                            Text {
                                anchors.centerIn: parent
                                text: row.level.toUpperCase()
                                font.pixelSize: 10
                                font.weight: Font.DemiBold
                                color: row.level === "error" ? Theme.redText : row.level === "warn" ? Theme.amberText : Theme.muted
                            }
                        }
                        Text {
                            Layout.fillWidth: true
                            text: row.message + (row.attrs ? "  <font color=\"" + Theme.subtle + "\">" + row.attrs.replace(/&/g, "&amp;").replace(/</g, "&lt;") + "</font>" : "")
                            textFormat: Text.StyledText
                            wrapMode: Text.Wrap
                            font.pixelSize: 12
                            color: Theme.text
                        }
                    }
                }
                Text {
                    anchors.centerIn: parent
                    visible: list.count === 0
                    text: Backend.daemon.running ? "No events" : "The daemon is not running."
                    color: Theme.subtle
                }
            }
        }
    }

    FileDialog {
        id: saveFile
        title: "Save log"
        fileMode: FileDialog.SaveFile
        defaultSuffix: "log"
        onAccepted: {
            const err = Backend.saveText(selectedFile, page.model.text())
            Backend.toast(err ? "Could not save: " + err : "Saved the log", !!err)
        }
    }
}
