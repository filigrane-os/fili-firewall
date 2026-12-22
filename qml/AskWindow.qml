// A question of the watcher (`fili-firewall-window --ask JSON`, core/src/watch.rs): a program asks for the network and
// the user answers. A small floating window of its own (niri floats the title "Douane — Question") with the facts
// (program, command, destination) and, under each answer, what it does; a click (or Return / Space on the focused answer)
// decides. The key of the answer goes to standard output; the cross, Escape or closing the window answer nothing (the
// watcher asks again later). Texts are translated by the watcher; only the window's own are here.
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
    // The width of the label column of the facts: the longest label, so that none is cut in any language
    readonly property int labelWidth: {
        let w = 0;
        for (let i = 0; i < labelProbe.count; i++)
            w = Math.max(w, labelProbe.itemAt(i) ? labelProbe.itemAt(i).implicitWidth : 0);
        return Math.ceil(w);
    }
    // The width of the labels of the answers: the longest, at most a third of the window
    readonly property int answerWidth: {
        let w = 0;
        for (let i = 0; i < answerProbe.count; i++)
            w = Math.max(w, answerProbe.itemAt(i) ? answerProbe.itemAt(i).implicitWidth : 0);
        return Math.min(Math.ceil(w), Math.floor(width / 3));
    }
    width: 600
    // The height follows the content once it is laid out (the text wraps only after the width is known); past 720 the
    // content scrolls
    readonly property int wanted: Math.min(Math.ceil(col.implicitHeight) + FiliTheme.space3 + FiliTheme.margin, 720)
    height: 480
    minimumWidth: 600
    maximumWidth: 600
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
    Shortcut { sequence: "Ctrl+W"; onActivated: Qt.quit() }

    Repeater {
        id: labelProbe
        model: win.question.rows
        Text {
            required property var modelData
            visible: false
            text: modelData[0]
            font.family: FiliTheme.font
            font.pixelSize: FiliTheme.size
        }
    }

    Repeater {
        id: answerProbe
        model: win.question.choices
        Text {
            required property var modelData
            visible: false
            text: modelData.label
            font.family: FiliTheme.font
            font.pixelSize: FiliTheme.size
            font.weight: FiliTheme.weightAccent
        }
    }

    Flickable {
        id: flick
        anchors.fill: parent
        contentHeight: col.implicitHeight + FiliTheme.space3 + FiliTheme.margin
        clip: true
        boundsBehavior: Flickable.StopAtBounds
        KineticScroll {}

        Column {
            id: col
            x: FiliTheme.margin
            y: FiliTheme.space3
            width: flick.width - 2 * FiliTheme.margin
            spacing: FiliTheme.space3
            Item {
                width: parent.width
                height: Math.max(title.implicitHeight, closeButton.height)
                Text {
                    id: title
                    anchors { left: parent.left; right: closeButton.left; rightMargin: FiliTheme.space3; verticalCenter: parent.verticalCenter }
                    wrapMode: Text.Wrap
                    textFormat: Text.PlainText
                    text: win.question.title
                    font.family: FiliTheme.font
                    font.pixelSize: FiliTheme.size + 2
                    font.weight: FiliTheme.weightAccent
                    color: FiliTheme.text
                }
                // Closes without an answer: Douane asks again later
                Rectangle {
                    id: closeButton
                    anchors { right: parent.right; rightMargin: -FiliTheme.margin + (FiliTheme.toolbarHeight - height) / 2; top: parent.top }
                    width: 28
                    height: 24
                    radius: FiliTheme.radiusControl
                    color: closeArea.pressed ? FiliTheme.danger : closeArea.containsMouse ? FiliTheme.alpha(FiliTheme.danger, 0.75) : "transparent"
                    WindowGlyph { anchors.centerIn: parent; kind: "close"; width: 16; height: 16; color: closeArea.containsMouse ? "#ffffff" : FiliTheme.text }
                    MouseArea { id: closeArea; anchors.fill: parent; hoverEnabled: true; onClicked: Qt.quit() }
                    Accessible.role: Accessible.Button
                    Accessible.name: Fili.tr("Close window")
                }
            }
            Text {
                width: parent.width
                wrapMode: Text.Wrap
                textFormat: Text.PlainText
                text: win.question.text
                font.family: FiliTheme.font
                font.pixelSize: FiliTheme.size
                color: FiliTheme.text
            }
            Column {
                width: parent.width
                spacing: FiliTheme.space1
                Repeater {
                    model: win.question.rows
                    Row {
                        required property var modelData
                        width: parent.width
                        spacing: FiliTheme.space3
                        Text {
                            width: win.labelWidth
                            text: modelData[0]
                            font.family: FiliTheme.font
                            font.pixelSize: FiliTheme.size
                            color: FiliTheme.textSecondary
                        }
                        Text {
                            width: parent.width - win.labelWidth - FiliTheme.space3
                            text: modelData[1]
                            textFormat: Text.PlainText
                            wrapMode: Text.WrapAtWordBoundaryOrAnywhere
                            font.family: FiliTheme.mono
                            font.pixelSize: FiliTheme.sizeSmall
                            color: FiliTheme.text
                            // The mono font is smaller: its first line sits on the baseline of the label
                            topPadding: 2
                        }
                    }
                }
            }
            // The answers, one per row: the label (what to click) on the left, what it does on the right
            Column {
                width: parent.width
                spacing: FiliTheme.space1
                Repeater {
                    model: win.question.choices
                    Rectangle {
                        id: answer
                        required property var modelData
                        width: parent.width
                        height: Math.max(label.implicitHeight, hint.implicitHeight) + 2 * FiliTheme.space2
                        radius: FiliTheme.radiusControl
                        color: area.pressed ? FiliTheme.surfaceActive : area.containsMouse || activeFocus ? FiliTheme.surfaceHover : "transparent"
                        border.width: FiliTheme.borderWidth
                        border.color: FiliTheme.border
                        activeFocusOnTab: true
                        Accessible.role: Accessible.Button
                        Accessible.name: modelData.label
                        Accessible.description: modelData.hint
                        Keys.onReturnPressed: win.choose(modelData.key)
                        Keys.onEnterPressed: win.choose(modelData.key)
                        Keys.onSpacePressed: win.choose(modelData.key)
                        FocusRing { gap: 2 }
                        Text {
                            id: label
                            x: FiliTheme.space3
                            y: FiliTheme.space2
                            width: win.answerWidth
                            wrapMode: Text.Wrap
                            text: answer.modelData.label
                            font.family: FiliTheme.font
                            font.pixelSize: FiliTheme.size
                            font.weight: FiliTheme.weightAccent
                            color: FiliTheme.text
                        }
                        Text {
                            id: hint
                            anchors { left: label.right; leftMargin: FiliTheme.space3; right: parent.right; rightMargin: FiliTheme.space3 }
                            y: FiliTheme.space2 + 1
                            wrapMode: Text.Wrap
                            text: answer.modelData.hint
                            font.family: FiliTheme.font
                            font.pixelSize: FiliTheme.sizeSmall
                            color: FiliTheme.textSecondary
                        }
                        MouseArea {
                            id: area
                            anchors.fill: parent
                            hoverEnabled: true
                            cursorShape: Qt.PointingHandCursor
                            onClicked: win.choose(answer.modelData.key)
                        }
                    }
                }
            }
            Text {
                width: parent.width
                wrapMode: Text.Wrap
                text: Fili.tr("Closing this window decides nothing: Douane asks again later.")
                font.family: FiliTheme.font
                font.pixelSize: FiliTheme.sizeSmall
                color: FiliTheme.textSecondary
            }
        }
    }
    FiliScrollBar { flick: flick; anchors { top: parent.top; bottom: parent.bottom; right: parent.right } }
}
