// The three modes, each in its own frame with its sentence: how much Douane talks and what a program without a rule may
// do. Shown at the first launch and from the footer. Below, the setting for the cautious: allowing a program asks for the
// administrator password (off by default; turning it off asks for it).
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
    Item {
        width: parent.width
        height: Math.max(toggle.height, words.implicitHeight)
        Column {
            id: words
            anchors { left: parent.left; right: toggle.left; rightMargin: FiliTheme.space3; verticalCenter: parent.verticalCenter }
            Text {
                width: parent.width
                wrapMode: Text.Wrap
                text: Fili.tr("Ask for the administrator password to allow a program")
                font.family: FiliTheme.font
                font.pixelSize: FiliTheme.size
                color: FiliTheme.text
            }
            Text {
                width: parent.width
                wrapMode: Text.Wrap
                text: Fili.tr("Refusing never asks. Turning Douane off always does.")
                font.family: FiliTheme.font
                font.pixelSize: FiliTheme.sizeSmall
                color: FiliTheme.textSecondary
            }
        }
        FiliSwitch {
            id: toggle
            anchors { right: parent.right; verticalCenter: parent.verticalCenter }
            checked: sheet.win.askPassword
            switchable: !sheet.win.busy
            onToggled: sheet.win.setAskPassword(!checked)
        }
    }
}
