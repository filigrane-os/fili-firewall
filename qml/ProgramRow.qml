// A program on one line, in columns: its icon and name, where its file is, then its refusals. The rule is the heading of
// the group, not repeated here. A program whose file is gone is greyed: its rule is kept, it may come back with a package.
import QtQuick
import Fili.Firewall
import Fili.UI

Rectangle {
    id: row
    required property var win
    // An entry of win.rules or win.refusals
    required property var entry
    property bool counts: false
    readonly property bool found: entry.found !== false
    readonly property bool selected: win.selectedProgram === entry.program && win.detailsShown
    readonly property color ink: selected ? FiliTheme.text : FiliTheme.textSecondary
    readonly property string refusedText: counts ? (entry.count === 1 ? Fili.tr("1 refusal") : Fili.tr("%1 refusals").replace("%1", entry.count))
        : entry.week > 0 ? win.refusedText(entry.week, entry.last) : ""
    signal chosen()
    implicitHeight: 34
    radius: FiliTheme.radiusControl
    color: selected ? FiliTheme.surfaceActive : over.containsMouse ? FiliTheme.hoverFill : "transparent"
    activeFocusOnTab: true
    Keys.onReturnPressed: row.chosen()
    Keys.onEnterPressed: row.chosen()
    Keys.onSpacePressed: row.chosen()
    FocusRing { target: row }
    Accessible.role: Accessible.ListItem
    Accessible.name: [entry.name, entry.place, refusedText].filter(s => s !== "").join(", ")

    MouseArea {
        id: over
        anchors.fill: parent
        hoverEnabled: true
        onClicked: { row.forceActiveFocus(); row.chosen(); }
    }
    AppIcon {
        id: mark
        anchors { left: parent.left; leftMargin: FiliTheme.space2; verticalCenter: parent.verticalCenter }
        source: row.entry.icon || ""
        opacity: row.found ? 1 : 0.4
    }
    Text {
        id: name
        anchors { left: mark.right; leftMargin: FiliTheme.space3; verticalCenter: parent.verticalCenter }
        width: Math.min(220, row.width * 0.3)
        elide: Text.ElideRight
        textFormat: Text.PlainText
        text: row.entry.name
        font.family: FiliTheme.font
        font.pixelSize: FiliTheme.size
        color: !row.found ? FiliTheme.muted : FiliTheme.text
    }
    Text {
        anchors { left: name.right; leftMargin: FiliTheme.space3; right: refused.left; rightMargin: FiliTheme.space3; verticalCenter: parent.verticalCenter }
        elide: Text.ElideMiddle
        textFormat: Text.PlainText
        text: row.entry.place.startsWith("/") || row.entry.place.startsWith("~") ? (row.found ? row.entry.place : Fili.tr("%1 (not found)").replace("%1", row.entry.place)) : Fili.tr("File not identified")
        font.family: text === row.entry.place ? FiliTheme.mono : FiliTheme.font
        font.pixelSize: FiliTheme.sizeSmall
        color: row.ink
    }
    Text {
        id: refused
        anchors { right: last.left; rightMargin: row.counts ? FiliTheme.space3 : 0; verticalCenter: parent.verticalCenter }
        text: row.refusedText
        font.family: FiliTheme.font
        font.pixelSize: FiliTheme.sizeSmall
        color: row.ink
    }
    Text {
        id: last
        anchors { right: parent.right; rightMargin: FiliTheme.space2; verticalCenter: parent.verticalCenter }
        width: row.counts ? 76 : 0
        visible: row.counts
        horizontalAlignment: Text.AlignRight
        elide: Text.ElideRight
        text: row.counts ? row.win.dayWords(row.entry.last) : ""
        font.family: FiliTheme.font
        font.pixelSize: FiliTheme.sizeSmall
        color: row.ink
    }
}
