// The title of a part of a page
import QtQuick
import Fili.Firewall
import Fili.UI

Text {
    width: parent ? parent.width : 0
    elide: Text.ElideRight
    font.family: FiliTheme.font
    font.pixelSize: FiliTheme.sizeList
    font.weight: FiliTheme.weightAccent
    color: FiliTheme.text
}
