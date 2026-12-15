// A program in a list: its name (its alias when the launcher has one), its path under it, the verdict of its rule as a chip
// and its refusals of the week. A program whose file is gone is greyed: its rule is kept, it may come back with a package.
import QtQuick
import Fili.Firewall
import Fili.UI

Rectangle {
    id: row
    required property var win
    property string program
    property string name
    // all, lan, none or "" (no rule)
    property string allow
    property string extra
    property bool found: true
    readonly property bool selected: win.selectedProgram === program && win.detailsShown
    readonly property var verdict: win.verdict(allow)
    signal chosen()
    implicitHeight: Math.max(40, body.implicitHeight + 2 * FiliTheme.space2)
    radius: FiliTheme.radiusControl
    color: selected ? FiliTheme.selection : over.containsMouse ? FiliTheme.hoverFill : "transparent"
    activeFocusOnTab: true
    Keys.onReturnPressed: row.chosen()
    Keys.onEnterPressed: row.chosen()
    Keys.onSpacePressed: row.chosen()
    FocusRing { target: row }
    Accessible.role: Accessible.ListItem
    Accessible.name: name + (verdict ? ", " + verdict.label : "")

    MouseArea {
        id: over
        anchors.fill: parent
        hoverEnabled: true
        onClicked: { row.forceActiveFocus(); row.chosen(); }
    }
    FiliIcon {
        id: mark
        anchors { left: parent.left; leftMargin: FiliTheme.space2; verticalCenter: parent.verticalCenter }
        name: row.verdict ? row.verdict.icon : "circle"
        color: !row.found ? FiliTheme.muted : row.allow === "none" ? FiliTheme.danger : FiliTheme.accentColor
    }
    Column {
        id: body
        anchors { left: mark.right; leftMargin: FiliTheme.space2; right: chips.left; rightMargin: FiliTheme.space3; verticalCenter: parent.verticalCenter }
        spacing: 1
        Text {
            width: parent.width
            elide: Text.ElideRight
            textFormat: Text.PlainText
            text: row.name
            font.family: FiliTheme.font
            font.pixelSize: FiliTheme.size
            color: row.found ? (row.selected ? FiliTheme.selectionText : FiliTheme.text) : FiliTheme.muted
        }
        Text {
            width: parent.width
            elide: Text.ElideMiddle
            textFormat: Text.PlainText
            text: row.found ? row.program : Fili.tr("%1 (not found)").replace("%1", row.program)
            font.family: FiliTheme.mono
            font.pixelSize: FiliTheme.sizeSmall
            color: FiliTheme.textSecondary
        }
    }
    Row {
        id: chips
        anchors { right: parent.right; rightMargin: FiliTheme.space2; verticalCenter: parent.verticalCenter }
        spacing: FiliTheme.space2
        Text {
            anchors.verticalCenter: parent.verticalCenter
            visible: text !== ""
            text: row.extra
            font.family: FiliTheme.font
            font.pixelSize: FiliTheme.sizeSmall
            color: FiliTheme.textSecondary
        }
        FiliChip {
            anchors.verticalCenter: parent.verticalCenter
            visible: row.verdict !== null
            text: row.verdict ? row.verdict.label : ""
            hue: row.verdict ? row.verdict.hue : ""
        }
    }
}
