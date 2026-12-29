// An application that started a refused interpreter, in the details of the interpreter: its name, where its file is, the rule
// it has. A click gives it one, or shows the one it has.
import QtQuick
import Fili.Firewall
import Fili.UI

Rectangle {
    id: row
    required property var win
    // An entry of `startedBy`: {program, name, icon, place, count, found, allow}
    required property var entry
    readonly property bool ruled: entry.allow !== ""
    readonly property string ruleText: ruled ? win.verdict(entry.allow).label : entry.found ? Fili.tr("No rule: give it one…") : Fili.tr("Its file is gone")
    readonly property bool usable: ruled || entry.found
    function choose() {
        if (!usable)
            return;
        if (ruled)
            win.select(entry.program);
        else
            win.ruleFor(entry.program);
    }
    implicitHeight: words.implicitHeight + 2 * FiliTheme.space2
    radius: FiliTheme.radiusControl
    color: over.containsMouse && usable ? FiliTheme.hoverFill : FiliTheme.surface
    activeFocusOnTab: usable
    Keys.onReturnPressed: row.choose()
    Keys.onEnterPressed: row.choose()
    Keys.onSpacePressed: row.choose()
    FocusRing { target: row }
    Accessible.role: Accessible.Button
    Accessible.name: [entry.name, entry.place, ruleText].join(", ")
    MouseArea {
        id: over
        anchors.fill: parent
        hoverEnabled: true
        onClicked: row.choose()
    }
    AppIcon {
        id: mark
        anchors { left: parent.left; leftMargin: FiliTheme.space2; verticalCenter: parent.verticalCenter }
        source: row.entry.icon || ""
        opacity: row.entry.found ? 1 : 0.4
    }
    Column {
        id: words
        anchors { left: mark.right; leftMargin: FiliTheme.space3; right: arrow.left; rightMargin: FiliTheme.space2; verticalCenter: parent.verticalCenter }
        spacing: 2
        Text {
            width: parent.width
            elide: Text.ElideRight
            textFormat: Text.PlainText
            text: row.entry.name
            font.family: FiliTheme.font
            font.pixelSize: FiliTheme.size
            color: FiliTheme.text
        }
        Text {
            width: parent.width
            elide: Text.ElideMiddle
            textFormat: Text.PlainText
            text: row.entry.place
            font.family: FiliTheme.mono
            font.pixelSize: FiliTheme.sizeSmall
            color: FiliTheme.textSecondary
        }
        Text {
            width: parent.width
            elide: Text.ElideRight
            text: row.ruleText
            font.family: FiliTheme.font
            font.pixelSize: FiliTheme.sizeSmall
            color: row.ruled || !row.entry.found ? FiliTheme.textSecondary : FiliTheme.warning
        }
    }
    FiliIcon {
        id: arrow
        visible: row.usable
        anchors { right: parent.right; rightMargin: FiliTheme.space2; verticalCenter: parent.verticalCenter }
        name: "chevron-right"
        color: FiliTheme.textSecondary
    }
}
