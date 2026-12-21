// A question of the watcher (`fili-firewall-window --ask JSON`): a program asks for the network and the user answers. A small
// window of its own with the facts (program, command, destination) and, under each choice, what it does. The answer
// (the key of the choice) goes to standard output; closing the window answers nothing.
// JSON: {title, text, rows: [[label, value]], choices: [{key, label, hint}]}
import QtQuick
import QtQuick.Controls.Basic
import Fili.Firewall
import Fili.UI

ApplicationWindow {
    id: win
    readonly property bool kitReady: { FiliHost.backend = Fili; return true; }
    FontLoader { source: "qrc:/qt/qml/Fili/Firewall/fonts/Jost-Variable.ttf" }
    FontLoader { source: "qrc:/qt/qml/Fili/Firewall/fonts/JetBrainsMono-Variable.ttf" }
    readonly property var question: {
        const a = Qt.application.arguments, i = a.indexOf("--ask");
        try { return JSON.parse(a[i + 1]); } catch (e) { return { title: "Douane", text: "", rows: [], choices: [] }; }
    }
    width: 520
    // The height follows the content once it is laid out (the text wraps only after the width is known); the window then
    // keeps that size
    readonly property int wanted: Math.min(Math.ceil(col.implicitHeight) + 2 * FiliTheme.space5, 720)
    height: 480
    minimumWidth: 520
    maximumWidth: 520
    visible: true
    color: FiliTheme.surface
    title: "Douane — Question"

    function choose(key) {
        Fili.answer(key);
        Qt.quit();
    }
    Timer {
        interval: 50
        running: true
        onTriggered: {
            win.height = win.wanted;
            win.minimumHeight = win.wanted;
            win.maximumHeight = win.wanted;
        }
    }
    Shortcut { sequence: "Escape"; onActivated: Qt.quit() }

    Column {
        id: col
        anchors { left: parent.left; right: parent.right; top: parent.top; margins: FiliTheme.space5 }
        spacing: FiliTheme.space3
        Text {
            width: parent.width
            wrapMode: Text.Wrap
            text: win.question.title
            font.family: FiliTheme.font
            font.pixelSize: FiliTheme.size + 2
            font.weight: FiliTheme.weightAccent
            color: FiliTheme.text
        }
        Text {
            width: parent.width
            wrapMode: Text.Wrap
            text: win.question.text
            font.family: FiliTheme.font
            font.pixelSize: FiliTheme.size
            color: FiliTheme.text
        }
        Column {
            width: parent.width
            spacing: FiliTheme.space2
            Repeater {
                model: win.question.rows
                Row {
                    required property var modelData
                    width: parent.width
                    spacing: FiliTheme.space3
                    Text {
                        width: 96
                        text: modelData[0]
                        elide: Text.ElideRight
                        font.family: FiliTheme.font
                        font.pixelSize: FiliTheme.size
                        color: FiliTheme.textSecondary
                    }
                    Text {
                        width: parent.width - 96 - FiliTheme.space3
                        text: modelData[1]
                        wrapMode: Text.WrapAnywhere
                        font.family: FiliTheme.mono
                        font.pixelSize: FiliTheme.size
                        color: FiliTheme.text
                    }
                }
            }
        }
        Column {
            width: parent.width
            spacing: FiliTheme.space2
            Repeater {
                model: win.question.choices
                FiliChoiceCard {
                    required property var modelData
                    width: parent.width
                    label: modelData.label
                    text: modelData.hint
                    onClicked: win.choose(modelData.key)
                }
            }
        }
    }
}
