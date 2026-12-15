// The three modes, each in its own frame with its sentence: how much Douane talks and what a program without a rule may
// do. Shown at the first launch and from the footer; moving towards light asks for the password.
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
            FiliChoiceCard {
                required property var modelData
                width: parent.width
                label: modelData.label
                text: modelData.text
                selected: sheet.win.mode === modelData.value
                enabledState: !sheet.win.busy
                onClicked: sheet.win.setMode(modelData.value)
            }
        }
    }
}
