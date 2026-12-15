// Incoming > Ports: what may connect to this computer, from the firewall of Filigrane (`fili-firewall list`). Everything
// is refused but the services allowed here and the ports opened; the main switch stays in Settings > Firewall.
import QtQuick
import Fili.Firewall
import Fili.UI

Item {
    id: page
    required property var win
    readonly property var fw: win.incoming
    readonly property bool available: fw !== null && fw.available
    readonly property var presets: [
        { preset: "ping", label: Fili.tr("Answer pings"), text: Fili.tr("Other devices can check that this computer is there.") },
        { preset: "mdns", label: Fili.tr("Be found on the network"), text: Fili.tr("Printers, Chromecast and shared screens see this computer.") },
        { preset: "localsend", label: Fili.tr("Receive files"), text: Fili.tr("LocalSend from a phone or another computer.") }
    ]

    FiliEmptyState {
        anchors.fill: parent
        visible: !page.available
        text: Fili.tr("The incoming firewall of Filigrane is not on this computer.")
    }
    Page {
        anchors.fill: parent
        visible: page.available
        Text {
            width: parent.width
            wrapMode: Text.Wrap
            text: !page.available ? "" : page.fw.enabled ? Fili.tr("Nothing may connect to this computer but what is allowed below.") : Fili.tr("Incoming connections are not filtered: turn the firewall on in Settings > Firewall.")
            font.family: FiliTheme.font
            font.pixelSize: FiliTheme.size
            color: page.available && !page.fw.enabled ? FiliTheme.warning : FiliTheme.text
        }
        Column {
            width: parent.width
            spacing: FiliTheme.space2
            Heading { text: Fili.tr("Services") }
            Repeater {
                model: page.presets
                Item {
                    required property var modelData
                    width: parent.width
                    height: Math.max(toggle.height, words.implicitHeight)
                    Column {
                        id: words
                        anchors { left: parent.left; right: toggle.left; rightMargin: FiliTheme.space3; verticalCenter: parent.verticalCenter }
                        Text {
                            width: parent.width
                            elide: Text.ElideRight
                            text: modelData.label
                            font.family: FiliTheme.font
                            font.pixelSize: FiliTheme.size
                            color: FiliTheme.text
                        }
                        Text {
                            width: parent.width
                            wrapMode: Text.Wrap
                            text: modelData.text
                            font.family: FiliTheme.font
                            font.pixelSize: FiliTheme.sizeSmall
                            color: FiliTheme.textSecondary
                        }
                    }
                    FiliSwitch {
                        id: toggle
                        anchors { right: parent.right; verticalCenter: parent.verticalCenter }
                        checked: page.available && page.fw.presets[modelData.preset] === true
                        switchable: !page.win.busy
                        onToggled: page.win.setPreset(modelData.preset, !checked)
                    }
                }
            }
        }
        Column {
            width: parent.width
            spacing: FiliTheme.space2
            Heading { text: Fili.tr("Open ports") }
            Text {
                width: parent.width
                visible: page.available && page.fw.ports.length === 0
                wrapMode: Text.Wrap
                text: Fili.tr("No port is open.")
                font.family: FiliTheme.font
                font.pixelSize: FiliTheme.size
                color: FiliTheme.textSecondary
            }
            Repeater {
                model: page.available ? page.fw.ports : []
                Rectangle {
                    id: portRow
                    required property var modelData
                    width: parent.width
                    height: 36
                    radius: FiliTheme.radiusControl
                    color: over.containsMouse ? FiliTheme.hoverFill : "transparent"
                    MouseArea { id: over; anchors.fill: parent; hoverEnabled: true }
                    Text {
                        id: number
                        anchors { left: parent.left; leftMargin: FiliTheme.space2; verticalCenter: parent.verticalCenter }
                        width: 96
                        text: portRow.modelData.proto.toUpperCase() + " " + portRow.modelData.port
                        font.family: FiliTheme.mono
                        font.pixelSize: FiliTheme.size
                        color: FiliTheme.text
                    }
                    Text {
                        anchors { left: number.right; leftMargin: FiliTheme.space2; right: scope.left; rightMargin: FiliTheme.space3; verticalCenter: parent.verticalCenter }
                        elide: Text.ElideRight
                        textFormat: Text.PlainText
                        text: portRow.modelData.name !== "" ? portRow.modelData.name : Fili.tr("no reason given")
                        font.family: FiliTheme.font
                        font.pixelSize: FiliTheme.size
                        color: portRow.modelData.name !== "" ? FiliTheme.text : FiliTheme.textSecondary
                    }
                    FiliChip {
                        id: scope
                        anchors { right: closer.left; rightMargin: FiliTheme.space2; verticalCenter: parent.verticalCenter }
                        text: portRow.modelData.scope === "any" ? Fili.tr("Anyone") : Fili.tr("Local network")
                        hue: portRow.modelData.scope === "any" ? "orange" : "blue"
                    }
                    FiliIconButton {
                        id: closer
                        anchors { right: parent.right; rightMargin: FiliTheme.space1; verticalCenter: parent.verticalCenter }
                        name: "x"
                        tip: Fili.tr("Close this port…")
                        enabledState: !page.win.busy
                        onClicked: page.win.closePort(portRow.modelData)
                    }
                }
            }
            FiliButton {
                iconName: "plus"
                label: Fili.tr("Open a Port…")
                enabledState: !page.win.busy
                onClicked: page.win.runAction("open-port")
            }
        }
    }
}
