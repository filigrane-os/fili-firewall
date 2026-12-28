// Outgoing > Programs: who may go where. First what happens to a program without a rule (the mode), then the rules, grouped
// by how far they let a program go. A click shows the rule in the panel on the right (verdict, note, refusals).
import QtQuick
import Fili.Firewall
import Fili.UI

Item {
    id: page
    required property var win
    readonly property var sorted: win.rules.slice().sort((a, b) => a.name.localeCompare(b.name) || a.place.localeCompare(b.place))

    Page {
        anchors.fill: parent
        Banner {
            width: parent.width
            iconName: "shield"
            warning: !page.win.engine.loaded
            title: warning ? Fili.tr("Outgoing connections are not filtered") : Fili.tr("Programs without a rule")
            text: warning ? Fili.tr("Douane is not running: the rules below are kept, but not applied.")
                : page.win.mode === "strict" ? Fili.tr("Refused, then Douane asks you what to do.")
                : page.win.mode === "medium" ? Fili.tr("Allowed everywhere; Douane tells you the first time. It asks first for a program you built or downloaded.")
                : Fili.tr("Allowed everywhere; Douane never asks.")
            action: warning ? "" : Fili.tr("Change…")
            onTriggered: page.win.runAction("modes")
        }
        Repeater {
            model: page.win.verdicts
            ProgramGroup {
                required property var modelData
                win: page.win
                title: modelData.label
                iconName: modelData.icon
                tint: modelData.value === "none" ? FiliTheme.danger : FiliTheme.textSecondary
                rows: page.sorted.filter(r => r.allow === modelData.value)
            }
        }
        Column {
            width: parent.width
            visible: page.sorted.length === 0
            spacing: FiliTheme.space2
            Heading { text: Fili.tr("No rule yet") }
            Text {
                width: parent.width
                wrapMode: Text.Wrap
                text: Fili.tr("A rule says where one program may connect, whatever happens to the others.")
                font.family: FiliTheme.font
                font.pixelSize: FiliTheme.size
                color: FiliTheme.textSecondary
            }
            FiliButton { iconName: "plus"; label: Fili.tr("New rule…"); enabledState: !page.win.busy; onClicked: page.win.runAction("new-rule") }
        }
    }
}
