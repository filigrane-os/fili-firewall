// Programs that share an answer (the same rule, or refused for the same reason): the answer is said once, in the heading,
// and each row says only what is its own. A group that asks nothing of the user can start folded.
import QtQuick
import Fili.Firewall
import Fili.UI

Column {
    id: group
    required property var win
    property string title
    property string text
    property string iconName
    property color tint: FiliTheme.textSecondary
    property var rows: []
    property bool foldable: false
    property bool folded: false
    // What the right columns show: the week of a rule, or the refusals and their last day
    property bool counts: false
    width: parent ? parent.width : 0
    visible: rows.length > 0
    spacing: 0

    Item {
        id: head
        width: parent.width
        height: words.implicitHeight + 2 * FiliTheme.space2
        activeFocusOnTab: group.foldable
        Keys.onReturnPressed: group.toggle()
        Keys.onSpacePressed: group.toggle()
        Accessible.role: group.foldable ? Accessible.Button : Accessible.Heading
        Accessible.name: group.title
        FocusRing { target: head }
        MouseArea { anchors.fill: parent; enabled: group.foldable; onClicked: group.toggle() }
        FiliIcon {
            id: mark
            x: FiliTheme.space2 + (20 - width) / 2
            y: FiliTheme.space2 + (title.implicitHeight - height) / 2
            name: group.iconName
            color: group.tint
        }
        Column {
            id: words
            anchors { left: parent.left; leftMargin: FiliTheme.space2 + 20 + FiliTheme.space3; right: arrow.left; rightMargin: FiliTheme.space2 }
            y: FiliTheme.space2
            spacing: 2
            Row {
                spacing: FiliTheme.space2
                Text {
                    id: title
                    text: group.title
                    font.family: FiliTheme.font
                    font.pixelSize: FiliTheme.size
                    font.weight: FiliTheme.weightAccent
                    color: FiliTheme.text
                }
                Text {
                    anchors.baseline: title.baseline
                    text: String(group.rows.length)
                    font.family: FiliTheme.mono
                    font.pixelSize: FiliTheme.sizeSmall
                    color: FiliTheme.textSecondary
                }
            }
            Text {
                width: parent.width
                visible: text !== ""
                wrapMode: Text.Wrap
                text: group.text
                font.family: FiliTheme.font
                font.pixelSize: FiliTheme.sizeSmall
                color: FiliTheme.textSecondary
            }
        }
        FiliIcon {
            id: arrow
            visible: group.foldable
            anchors { right: parent.right; rightMargin: FiliTheme.space2; verticalCenter: parent.verticalCenter }
            name: group.folded ? "chevron-right" : "chevron-down"
            color: FiliTheme.textSecondary
        }
    }
    Rectangle { width: parent.width; height: FiliTheme.borderWidth; color: FiliTheme.divider }
    Item { width: 1; height: FiliTheme.space1; visible: !group.folded }
    Repeater {
        model: group.folded ? [] : group.rows
        ProgramRow {
            required property var modelData
            width: group.width
            win: group.win
            entry: modelData
            counts: group.counts
            onChosen: group.win.select(modelData.program)
        }
    }
    function toggle() {
        if (foldable)
            folded = !folded;
    }
}
