import QtQuick
import QtQuick.Controls.Basic
import QtQuick.Layouts

// Add or edit a rule. Editing a rule's type or value replaces it.
AppDialog {
    id: d
    property var original: null
    property string type: "domain"
    property string action: "direct"
    property string error: ""
    title: original ? "Edit rule" : "Add rule"

    function openNew() {
        original = null
        type = "domain"; action = "direct"
        value.text = ""; comment.text = ""; ruleEnabled.checked = true; error = ""
        open()
        value.forceActiveFocus()
    }
    function openEdit(r) {
        original = r
        type = r.type; action = r.action
        value.text = r.value; comment.text = r.comment || ""; ruleEnabled.checked = r.enabled !== false; error = ""
        open()
        value.forceActiveFocus()
    }
    readonly property string normalized: {
        const v = value.text.trim()
        if (type === "domain") return Backend.hostFromInput(v)
        if (type === "country") return /^[A-Za-z]{2}$/.test(v) ? v.toUpperCase() : ""
        if (type === "cidr") return /^[0-9a-fA-F:.]+(\/\d{1,3})?$/.test(v) ? v : ""
        return v
    }
    readonly property string placeholder: type === "domain" ? "example.com or a pasted link"
                                        : type === "cidr" ? "203.0.113.0/24 or 2001:db8::/32"
                                        : type === "country" ? "Two-letter code, e.g. DE"
                                        : "desktop:org.telegram.desktop, firefox, /usr/bin/curl or script:bot.py"
    readonly property string help: type === "domain" ? "Covers the domain and all its subdomains."
                                 : type === "country" ? "Uses the country's address ranges from the GeoIP data."
                                 : type === "app" ? "Pick apps more easily on the Apps page." : ""

    function save() {
        if (!normalized) { error = "Enter a valid value."; return }
        const rule = { type: type, value: normalized, action: action, enabled: ruleEnabled.checked, comment: comment.text.trim() }
        const replace = original && (original.type !== rule.type || original.value !== rule.value)
        const done = (err) => { if (err) d.error = err; else d.close() }
        if (replace) {
            const rules = Backend.rules.all().map(r => (r.type === original.type && r.value === original.value) ? rule : r)
            Backend.daemon.setRules(rules, done)
        } else {
            Backend.daemon.addRule(rule, done)
        }
    }

    Label1 { text: "Type" }
    Segmented {
        Layout.fillWidth: true
        fill: true
        options: [{ text: "Domain", value: "domain" }, { text: "Network", value: "cidr" }, { text: "Country", value: "country" }, { text: "App", value: "app" }]
        value: d.type
        onActivated: (v) => { d.type = v; d.error = "" }
    }
    Label1 { text: "Value" }
    Field {
        id: value
        Layout.fillWidth: true
        mono: d.type !== "country"
        placeholderText: d.placeholder
        invalid: text.trim().length > 0 && !d.normalized
        onAccepted: d.save()
        onTextChanged: d.error = ""
    }
    Text {
        Layout.fillWidth: true
        visible: text.length > 0
        wrapMode: Text.Wrap
        font.pixelSize: 12
        color: Theme.subtle
        text: d.type === "domain" && d.normalized && d.normalized !== value.text.trim() ? "Will be saved as " + d.normalized + ". " + d.help : d.help
    }
    Label1 { text: "Route" }
    Segmented {
        Layout.fillWidth: true
        fill: true
        options: [{ text: "Direct (bypass the VPN)", value: "direct" }, { text: "VPN only", value: "vpn" }]
        colors: ({ "direct": Theme.direct, "vpn": Theme.vpn })
        value: d.action
        onActivated: (v) => d.action = v
    }
    Label1 { text: "Comment (optional)" }
    Field { id: comment; Layout.fillWidth: true; onAccepted: d.save() }
    Toggle { id: ruleEnabled; text: "Enabled" }
    Text { Layout.fillWidth: true; visible: d.error.length > 0; text: d.error; color: Theme.red; wrapMode: Text.Wrap }

    buttons: [
        AppButton { text: "Cancel"; onClicked: d.close() },
        AppButton { text: d.original ? "Save" : "Add"; primary: true; enabled: d.normalized.length > 0; onClicked: d.save() }
    ]

    component Label1: Text { font.pixelSize: 12; font.weight: Font.DemiBold; color: Theme.muted }
}
