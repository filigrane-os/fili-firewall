// Open an incoming port: the protocol, the number, who may connect (the local network or anyone) and why. It goes through
// the firewall of Filigrane (`fili-firewall open`), which asks for the password: opening is a widening.
import QtQuick
import Fili.Firewall
import Fili.UI

FiliDialog {
    id: sheet
    required property var win
    property string proto: "tcp"
    property string scope: "lan"
    readonly property int number: /^[0-9]{1,5}$/.test(port.text.trim()) ? Number(port.text.trim()) : 0
    readonly property bool nameOk: !/[\\"',#\[\]]/.test(reason.text)
    title: Fili.tr("Open a Port")
    cardWidth: 420
    confirmLabel: Fili.tr("Open")
    cancelLabel: Fili.tr("Cancel")
    confirmEnabled: number >= 1 && number <= 65535 && nameOk && !win.busy
    function openNew() {
        port.text = "";
        reason.text = "";
        proto = "tcp";
        scope = "lan";
        open();
        port.forceActiveFocus();
    }
    onAccepted: {
        const args = ["open", proto, String(number), scope];
        if (reason.text.trim() !== "")
            args.push(reason.text.trim());
        win.run(Fili.tr("Open port %1").replace("%1", proto.toUpperCase() + " " + number), "incoming", args);
    }

    component Labelled: Row {
        property alias label: name.text
        default property alias control: holder.data
        width: parent.width
        spacing: FiliTheme.space2
        Text {
            id: name
            width: 110
            anchors.verticalCenter: parent.verticalCenter
            elide: Text.ElideRight
            font.family: FiliTheme.font
            font.pixelSize: FiliTheme.size
            color: FiliTheme.text
        }
        Item { id: holder; width: parent.width - name.width - FiliTheme.space2; height: childrenRect.height }
    }
    Labelled {
        label: Fili.tr("Port")
        FiliTextField { id: port; width: parent.width; placeholder: "8080"; error: text !== "" && sheet.number === 0; tabNext: reason; inputMethodHints: Qt.ImhDigitsOnly }
    }
    Labelled {
        label: Fili.tr("Protocol")
        FiliSelect { width: parent.width; model: [{ label: "TCP", value: "tcp" }, { label: "UDP", value: "udp" }]; current: sheet.proto; onPicked: v => sheet.proto = v }
    }
    Labelled {
        label: Fili.tr("Who")
        FiliSelect { width: parent.width; model: [{ label: Fili.tr("The local network"), value: "lan" }, { label: Fili.tr("Anyone"), value: "any" }]; current: sheet.scope; onPicked: v => sheet.scope = v }
    }
    Labelled {
        label: Fili.tr("For")
        FiliTextField { id: reason; width: parent.width; placeholder: Fili.tr("Game server"); clearable: true; error: !sheet.nameOk }
    }
    Text {
        width: parent.width
        wrapMode: Text.Wrap
        text: sheet.scope === "any" ? Fili.tr("Anyone who can reach this computer will be able to connect: on a café Wi-Fi, strangers too.") : Fili.tr("Only the devices of this network (home, office) will be able to connect.")
        font.family: FiliTheme.font
        font.pixelSize: FiliTheme.sizeSmall
        color: sheet.scope === "any" ? FiliTheme.warning : FiliTheme.textSecondary
    }
}
