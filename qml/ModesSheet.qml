// The three modes, one sentence each: how much Douane talks and what a program without a rule may do. Shown at the first
// launch and from the footer. Medium and strict come with the questions (step 4 of the plan): greyed until then.
import QtQuick
import Fili.Firewall
import Fili.UI

FiliDialog {
    id: sheet
    required property var win
    title: Fili.tr("How Much Should Douane Ask?")
    cardWidth: 460
    showCancel: false
    confirmLabel: Fili.tr("Done")
    onAccepted: Fili.setUiState("modes_seen", "1")
    onRejected: Fili.setUiState("modes_seen", "1")

    Text {
        width: parent.width
        wrapMode: Text.Wrap
        text: Fili.tr("Your rules apply the same way in every mode. The mode decides for the programs without one.")
        font.family: FiliTheme.font
        font.pixelSize: FiliTheme.size
        color: FiliTheme.text
    }
    Column {
        width: parent.width
        spacing: FiliTheme.space2
        Repeater {
            model: sheet.win.modes
            Column {
                required property var modelData
                width: parent.width
                spacing: 2
                opacity: modelData.ready ? 1 : 0.55
                FiliChoiceRow {
                    width: parent.width
                    label: modelData.ready ? modelData.label : Fili.tr("%1 (comes with the questions)").replace("%1", modelData.label)
                    selected: sheet.win.mode === modelData.value
                    enabled: modelData.ready && !sheet.win.busy
                    onClicked: sheet.win.setMode(modelData.value)
                }
                Text {
                    x: FiliTheme.space2
                    width: parent.width - FiliTheme.space2
                    wrapMode: Text.Wrap
                    text: modelData.text
                    font.family: FiliTheme.font
                    font.pixelSize: FiliTheme.sizeSmall
                    color: FiliTheme.textSecondary
                }
            }
        }
    }
}
