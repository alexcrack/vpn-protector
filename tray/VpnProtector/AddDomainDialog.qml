import QtQuick
import QtQuick.Controls.Basic
import QtQuick.Layouts

// The tray menu's "Add domain…": one field, route direct by default.
AppDialog {
    id: d
    property string action: "direct"
    property string error: ""
    readonly property string host: Backend.hostFromInput(field.text)
    title: "Add domain"
    width: 420
    onOpened: { field.text = ""; error = ""; action = "direct"; field.forceActiveFocus() }

    function save() {
        if (!host) return
        Backend.daemon.addRule({ type: "domain", value: host, action: action, enabled: true }, (err) => {
            if (err) { d.error = err; return }
            Backend.toast(d.host + " is now routed " + (d.action === "vpn" ? "only through the VPN" : "direct"), false)
            d.close()
        })
    }

    Field {
        id: field
        Layout.fillWidth: true
        mono: true
        placeholderText: "example.com or a pasted link"
        invalid: text.trim().length > 0 && !d.host
        onAccepted: d.save()
        onTextChanged: d.error = ""
    }
    Text {
        Layout.fillWidth: true
        text: d.host ? d.host + " and its subdomains" : "Subdomains are included."
        color: Theme.subtle
        font.pixelSize: 12
    }
    Segmented {
        Layout.fillWidth: true
        fill: true
        options: [{ text: "Direct", value: "direct" }, { text: "VPN only", value: "vpn" }]
        colors: ({ "direct": Theme.direct, "vpn": Theme.vpn })
        value: d.action
        onActivated: (v) => d.action = v
    }
    Text { Layout.fillWidth: true; visible: d.error.length > 0; text: d.error; color: Theme.red; wrapMode: Text.Wrap }
    Banner {
        visible: !Backend.daemon.canModify && Backend.daemon.running
        kind: "warn"
        text: "Join the <b>vpn-protector</b> group to add rules."
    }

    buttons: [
        AppButton { text: "Cancel"; onClicked: d.close() },
        AppButton { text: "Add"; primary: true; enabled: d.host.length > 0 && Backend.daemon.canModify; onClicked: d.save() }
    ]
}
