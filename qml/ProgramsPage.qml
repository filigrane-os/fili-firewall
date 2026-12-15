// Outgoing > Programs: the rules, by name. A click shows the rule in the panel on the right (verdict, note, refusals);
// without a rule a program goes where the mode lets it (in light mode, everywhere).
import QtQuick
import Fili.Firewall
import Fili.UI

Item {
    id: page
    required property var win
    readonly property var sorted: win.rules.slice().sort((a, b) => a.name.localeCompare(b.name))

    FiliEmptyState {
        anchors.fill: parent
        visible: page.sorted.length === 0
        text: Fili.tr("No rule yet: every program may use the network. Add one with the + button or Ctrl+N.")
    }
    Page {
        anchors.fill: parent
        visible: page.sorted.length > 0
        Column {
            width: parent.width
            spacing: FiliTheme.space1
            Repeater {
                model: page.sorted
                RuleRow {
                    required property var modelData
                    width: parent.width
                    win: page.win
                    program: modelData.program
                    name: modelData.name
                    allow: modelData.allow
                    found: modelData.found
                    extra: page.win.refusedText(modelData.week, modelData.last)
                    onChosen: page.win.select(modelData.program)
                }
            }
        }
        Text {
            width: parent.width
            wrapMode: Text.Wrap
            text: Fili.tr("Programs without a rule: %1.").replace("%1", page.win.mode === "strict" ? Fili.tr("refused, then Douane asks (strict mode)") : page.win.mode === "medium" ? Fili.tr("everywhere, their first connection announced (medium mode)") : Fili.tr("everywhere, as Douane never asks in light mode"))
            font.family: FiliTheme.font
            font.pixelSize: FiliTheme.sizeSmall
            color: FiliTheme.textSecondary
        }
    }
}
