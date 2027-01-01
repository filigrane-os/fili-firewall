// The icon of a program, from its launcher; a command or a build without one gets a quiet terminal mark
import QtQuick
import QtQuick.Window
import Fili.UI

Item {
    id: icon
    // A file, "" when the program has none
    property string source
    property real size: 20
    width: size
    height: size
    Image {
        id: picture
        anchors.fill: parent
        readonly property int pixels: Math.ceil(icon.size * (Screen.devicePixelRatio || 1))
        visible: status === Image.Ready
        source: icon.source !== "" ? "file://" + icon.source.split("/").map(encodeURIComponent).join("/") : ""
        sourceSize: Qt.size(pixels, pixels)
        fillMode: Image.PreserveAspectFit
        asynchronous: true
    }
    FiliIcon {
        anchors.centerIn: parent
        visible: icon.source === "" || picture.status === Image.Error
        size: icon.size * 0.8
        name: "terminal"
        color: FiliTheme.muted
    }
}
