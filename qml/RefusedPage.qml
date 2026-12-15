// Outgoing > Refused: the programs refused in the last 30 days, the most recent first, with their count. A refused
// application looks broken: this is where one finds out why, and gives it back the network (or keeps it refused).
import QtQuick
import Fili.Firewall
import Fili.UI

Item {
    id: page
    required property var win

    FiliEmptyState {
        anchors.fill: parent
        visible: page.win.refusals.length === 0
        text: Fili.tr("Nothing was refused in the last 30 days.")
    }
    Page {
        anchors.fill: parent
        visible: page.win.refusals.length > 0
        Column {
            width: parent.width
            spacing: FiliTheme.space1
            Repeater {
                model: page.win.refusals
                RuleRow {
                    required property var modelData
                    width: parent.width
                    win: page.win
                    program: modelData.program
                    name: modelData.name
                    allow: modelData.allow
                    extra: (modelData.count === 1 ? Fili.tr("1 refusal") : Fili.tr("%1 refusals").replace("%1", modelData.count)) + " · " + page.win.day(modelData.last)
                    onChosen: page.win.select(modelData.program)
                }
            }
        }
        Text {
            width: parent.width
            wrapMode: Text.Wrap
            text: Fili.tr("Only the counts are kept, per program and per day: never an address.")
            font.family: FiliTheme.font
            font.pixelSize: FiliTheme.sizeSmall
            color: FiliTheme.textSecondary
        }
    }
}
