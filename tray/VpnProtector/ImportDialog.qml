import QtQuick
import QtQuick.Controls.Basic
import QtQuick.Layouts

// Import preview: merge into or replace the current rules. All or nothing:
// the daemon validates the whole set before applying it.
AppDialog {
    id: d
    property var preview: ({})
    property string mode: "merge"
    property string error: ""
    title: "Import rules"

    function openWith(p) {
        preview = p
        mode = "merge"
        error = p.error || ""
        open()
    }
    function summary() {
        const by = preview.byType || {}
        const names = { domain: "domains", cidr: "networks", country: "countries", app: "apps" }
        return Object.keys(by).map(k => by[k] + " " + (names[k] || k)).join(", ")
    }
    function apply() {
        const rules = mode === "replace" ? preview.rules : Backend.rules.merged(Backend.rules.all(), preview.rules)
        Backend.daemon.setRules(rules, (err) => {
            if (err) { d.error = err; return }
            Backend.toast("Imported " + preview.count + " rules", false)
            d.close()
        })
    }

    Text {
        Layout.fillWidth: true
        visible: !!d.preview.count
        wrapMode: Text.Wrap
        color: Theme.text
        text: "<b>" + (d.preview.file || "") + "</b> contains " + d.preview.count + " rules: " + d.summary() + "."
        textFormat: Text.StyledText
    }
    Segmented {
        Layout.fillWidth: true
        fill: true
        visible: !!d.preview.count
        options: [{ text: "Merge", value: "merge" }, { text: "Replace all", value: "replace" }]
        value: d.mode
        onActivated: (v) => d.mode = v
    }
    Text {
        Layout.fillWidth: true
        visible: !!d.preview.count
        wrapMode: Text.Wrap
        font.pixelSize: 12
        color: Theme.subtle
        text: d.mode === "merge"
              ? (d.preview.duplicates ? d.preview.duplicates + " rules already exist and will be updated from the file. " : "") + "Your other rules are kept."
              : "Your " + Backend.rules.totalCount + " current rules will be replaced. Export them first if you may need them."
    }
    Banner { visible: d.error.length > 0; kind: "error"; text: d.error }

    buttons: [
        AppButton { text: "Cancel"; onClicked: d.close() },
        AppButton { text: "Import"; primary: true; danger: d.mode === "replace"; enabled: !!d.preview.count && Backend.daemon.canModify; onClicked: d.apply() }
    ]
}
