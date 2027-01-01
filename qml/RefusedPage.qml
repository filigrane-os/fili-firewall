// Outgoing > Refused: the programs refused in the last 30 days, by what is left to do about them: those without a rule first
// (a refused application looks broken: this is where one finds out why and gives it back the network), then the
// interpreters (the decision is about what started them), then those a rule refuses. What needs nothing any more (allowed since, or a file that is gone) is folded.
import QtQuick
import Fili.Firewall
import Fili.UI

Item {
    id: page
    required property var win
    readonly property var all: win.refusals

    FiliEmptyState {
        anchors.fill: parent
        visible: page.all.length === 0
        text: Fili.tr("Nothing was refused in the last 30 days.")
    }
    Page {
        anchors.fill: parent
        visible: page.all.length > 0
        ProgramGroup {
            win: page.win
            counts: true
            title: Fili.tr("To decide")
            text: Fili.tr("These programs have no rule. Choose one to say where it may connect.")
            iconName: "bell"
            tint: FiliTheme.warning
            rows: page.win.undecided
        }
        ProgramGroup {
            win: page.win
            counts: true
            title: Fili.tr("Interpreters")
            text: Fili.tr("They run the scripts of other programs, under the rule of the application that started them. Choose one to see which.")
            iconName: "terminal"
            rows: page.all.filter(r => r.allow === "" && r.found && r.interpreter)
        }
        ProgramGroup {
            win: page.win
            counts: true
            title: Fili.tr("Refused by a rule")
            text: Fili.tr("The rule does its work. Choose a program to change it.")
            iconName: "circle-off"
            tint: FiliTheme.danger
            rows: page.all.filter(r => r.allow !== "" && r.allow !== "all")
        }
        ProgramGroup {
            win: page.win
            counts: true
            foldable: true
            folded: true
            title: Fili.tr("Allowed since")
            text: Fili.tr("Refused before their rule, allowed everywhere now.")
            iconName: "check"
            rows: page.all.filter(r => r.allow === "all")
        }
        ProgramGroup {
            win: page.win
            counts: true
            foldable: true
            folded: true
            title: Fili.tr("Gone or not identified")
            text: Fili.tr("The file no longer exists, or the program ended before Douane could find it. Nothing to decide.")
            iconName: "history"
            rows: page.all.filter(r => r.allow === "" && !r.found)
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
