// The rule that holds for everything the page does not list, said first: an icon, what it is about, what happens, and the
// button that changes it. `warning`: the rule is not applied.
import QtQuick
import Fili.UI

Rectangle {
    id: banner
    property string iconName
    property string title
    property string text
    property bool warning: false
    // "" = no button
    property string action
    signal triggered()
    implicitHeight: words.implicitHeight + 2 * FiliTheme.space3
    radius: FiliTheme.radiusControl
    color: FiliTheme.surface
    border.width: FiliTheme.borderWidth
    border.color: warning ? FiliTheme.warning : FiliTheme.border
    FiliIcon {
        id: mark
        anchors { left: parent.left; leftMargin: FiliTheme.space3; verticalCenter: parent.verticalCenter }
        size: 20
        name: banner.iconName
        color: banner.warning ? FiliTheme.warning : FiliTheme.textSecondary
    }
    Column {
        id: words
        anchors { left: mark.right; leftMargin: FiliTheme.space3; right: button.visible ? button.left : parent.right; rightMargin: FiliTheme.space3; verticalCenter: parent.verticalCenter }
        spacing: 2
        Text {
            width: parent.width
            wrapMode: Text.Wrap
            text: banner.title
            font.family: FiliTheme.font
            font.pixelSize: FiliTheme.size
            font.weight: FiliTheme.weightAccent
            color: FiliTheme.text
        }
        Text {
            width: parent.width
            wrapMode: Text.Wrap
            text: banner.text
            font.family: FiliTheme.font
            font.pixelSize: FiliTheme.sizeSmall
            color: FiliTheme.textSecondary
        }
    }
    FiliButton {
        id: button
        visible: banner.action !== ""
        anchors { right: parent.right; rightMargin: FiliTheme.space2; verticalCenter: parent.verticalCenter }
        label: banner.action
        onClicked: banner.triggered()
    }
}
