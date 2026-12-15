// A page that scrolls as a whole: its content in one column, with the margins of the window
import QtQuick
import Fili.UI

Item {
    id: page
    default property alias content: column.data
    function toTop() { flick.contentY = 0; }
    function by(n) { flick.contentY = Math.max(0, Math.min(flick.contentHeight - flick.height, flick.contentY + n)); }
    Flickable {
        id: flick
        anchors.fill: parent
        clip: true
        boundsBehavior: Flickable.StopAtBounds
        contentWidth: width
        contentHeight: column.height + 2 * FiliTheme.margin
        KineticScroll {}
        Column {
            id: column
            x: FiliTheme.margin
            y: FiliTheme.margin
            width: page.width - 2 * FiliTheme.margin
            spacing: FiliTheme.space5
        }
    }
    FiliScrollBar { flick: flick; anchors { top: parent.top; bottom: parent.bottom; right: parent.right } }
}
