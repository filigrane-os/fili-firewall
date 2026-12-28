// Where a program may connect: the four answers, each with what it means, the widest first. The same in the sheet of a new
// rule and in the details of a program.
import QtQuick
import Fili.UI

Column {
    id: choices
    required property var win
    // all, sites, lan, none or "" (no rule yet)
    property string value
    property bool enabledState: true
    // Shown right under "Chosen sites only" (the field of their names)
    property Item sitesEditor: null
    signal picked(string value)
    // On the answer given, else on the first
    function focusChosen() { cards.itemAt(Math.max(0, win.verdicts.findIndex(v => v.value === value))).focusCard(); }
    spacing: FiliTheme.space2
    Repeater {
        id: cards
        model: choices.win.verdicts
        Column {
            id: choice
            required property var modelData
            width: choices.width
            spacing: FiliTheme.space2
            function focusCard() { card.forceActiveFocus(); }
            Component.onCompleted: if (modelData.value === "sites" && choices.sitesEditor) choices.sitesEditor.parent = choice
            FiliChoiceCard {
                id: card
                width: parent.width
                label: choice.modelData.label
                text: choice.modelData.text
                selected: choices.value === choice.modelData.value
                enabledState: choices.enabledState
                onClicked: if (!selected) choices.picked(choice.modelData.value)
            }
        }
    }
}
