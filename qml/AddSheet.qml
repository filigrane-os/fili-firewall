// New rule, in two steps of one sheet: which program (an application of the launcher, a program running now, a command of
// PATH, or a path pasted in the same field), then where it may connect and why. The program chosen takes the place of the
// list, with "Change…" to come back to it. The sheet opens on the second step from the Refused list and from a notification
// (`--add PATH`). Interpreters (python, sh…) are not offered: a rule for them would be a
// rule for every script. The path of one the user installed is taken, with a warning.
import QtQuick
import QtQuick.Window
import Fili.Firewall
import Fili.UI

FiliDialog {
    id: sheet
    required property var win
    property var candidates: []
    // The program of the rule, "" until one is chosen; `picking`: the list is shown
    property string program: ""
    property bool picking: true
    property int cursor: 0
    // "" until an answer is chosen
    property string allow: ""
    readonly property string typed: search.text.trim()
    readonly property string filter: typed.toLowerCase()
    // A path pasted in the search field is the program itself
    readonly property bool typedPath: typed.startsWith("/")
    // The commands of PATH only once something is typed, and by their name: the list opens on the applications
    readonly property var shown: typedPath ? (typed.length > 1 && !typed.endsWith("/") ? [{ name: typed.split("/").pop(), path: typed, place: typed, icon: "", running: false }] : [])
        : candidates.filter(c => c.command ? filter !== "" && c.name.toLowerCase().indexOf(filter) >= 0
            : filter === "" || c.name.toLowerCase().indexOf(filter) >= 0 || c.path.toLowerCase().indexOf(filter) >= 0)
    readonly property var candidate: candidates.find(c => c.path === program) || { name: program.split("/").pop(), path: program, place: program, icon: "" }
    onShownChanged: cursor = 0
    function pick(entry) {
        // Later: the Enter that picks must not also reach the default button of the sheet
        Qt.callLater(() => {
            program = entry.path;
            picking = false;
            verdicts.focusChosen();
        });
    }
    function pickAgain() {
        picking = true;
        search.focusField();
    }
    readonly property bool interpreter: program !== "" && win.engine.isInterpreter(program)
    // A shell or an interpreter of the system: never a rule
    readonly property bool barred: program !== "" && !win.engine.takesRule(program)
    readonly property var rule: win.rules.find(r => r.program === program && r.origin !== "package") || null
    // With the setting "Ask for the administrator password to allow a program", Douane asks when the change lets the program
    // go further than before (as `rules::widening`): its rule now is the user's, else the one its application declares,
    // else none (it goes everywhere)
    readonly property var before: rule || win.rules.find(r => r.program === program) || null
    readonly property var order: ({ all: 1, sites: 2, lan: 3, none: 4 })
    readonly property bool asksPassword: {
        if (!win.askPassword || before === null)
            return false;
        const a = before.allow, b = allow;
        return order[b] < order[a] || (a === "sites" && b === "lan") || (a === "sites" && b === "sites" && sites.some(n => before.sites.indexOf(n) < 0));
    }
    title: rule ? Fili.tr("Change the Rule") : Fili.tr("New Rule")
    cardWidth: 480
    confirmLabel: rule ? Fili.tr("Change the Rule") : Fili.tr("Add the Rule")
    cancelLabel: Fili.tr("Cancel")
    confirmEnabled: !picking && program !== "" && !barred && !win.busy && allow !== "" && (allow !== "sites" || sites.length > 0)
    // The names typed for "Chosen sites only", separated by spaces or commas; one that is not a host name keeps the sheet open
    readonly property var typedSites: sitesField.text.split(/[\s,]+/).filter(s => s !== "")
    readonly property var sites: typedSites.every(s => win.siteName(s) !== "") ? typedSites.map(s => win.siteName(s)) : []
    // The choices start from the program's rule (its user's, else the one its application declares), else none:
    // the button waits for an answer
    // (also when the rules arrive after the sheet opened; a reload with the same rule keeps what was chosen since)
    property string filledFor: ""
    function fill() {
        const k = program + "\n" + (before ? before.allow + " " + (before.sites || []).join(" ") : "");
        if (k === filledFor)
            return;
        filledFor = k;
        allow = before ? before.allow : "";
        sitesField.text = before && before.sites ? before.sites.join(" ") : "";
        note.text = rule ? rule.note : "";
    }
    onBeforeChanged: fill()
    onProgramChanged: fill()
    function openFor(p) {
        candidates = JSON.parse(win.engine.candidates());
        search.text = "";
        filledFor = "";
        program = p;
        picking = p === "";
        fill();
        open();
        scroller.contentY = 0;
        if (picking)
            search.focusField();
        else
            verdicts.focusChosen();
    }
    onAccepted: {
        win.setRule(program, allow, note.text, sites);
        win.select(program);
        if (win.page === "ports")
            win.setPage("programs");
    }

    // The buttons stay in the window however small it is: the content scrolls above them
    Flickable {
        id: scroller
        width: parent.width
        height: Math.min(steps.implicitHeight, Math.max(120, sheet.height - 200))
        contentWidth: width
        contentHeight: steps.implicitHeight
        interactive: contentHeight > height
        clip: interactive
        boundsBehavior: Flickable.StopAtBounds
        KineticScroll {}
        // What the keyboard reaches is scrolled into view
        readonly property Item focused: Window.activeFocusItem
        onFocusedChanged: {
            let up = focused;
            while (up && up !== steps)
                up = up.parent;
            if (!up || !interactive)
                return;
            const top = focused.mapToItem(steps, 0, 0).y;
            contentY = Math.max(0, Math.min(contentHeight - height, Math.max(top + focused.height + FiliTheme.space2 - height, Math.min(contentY, top - FiliTheme.space2))));
        }
        FiliScrollBar { parent: scroller; flick: scroller; anchors { top: parent.top; bottom: parent.bottom; right: parent.right } }

        Column {
            id: steps
            width: scroller.width - (scroller.interactive ? FiliTheme.space3 : 0)
            spacing: FiliTheme.space5

            // ---- Which program ----
            Column {
                width: parent.width
                spacing: FiliTheme.space2
                visible: sheet.picking
                Keys.onDownPressed: sheet.cursor = Math.min(sheet.cursor + 1, sheet.shown.length - 1)
                Keys.onUpPressed: sheet.cursor = Math.max(sheet.cursor - 1, 0)
                Heading { text: Fili.tr("Which program?") }
                FiliTextField {
                    id: search
                    width: parent.width
                    placeholder: Fili.tr("Search: Firefox, mail, curl… or paste a path")
                    clearable: true
                    onAccepted: if (sheet.shown.length > 0) sheet.pick(sheet.shown[Math.max(0, sheet.cursor)])
                }
                Item {
                    width: parent.width
                    height: 7 * 36
                    ListView {
                        id: list
                        anchors.fill: parent
                        clip: true
                        boundsBehavior: Flickable.StopAtBounds
                        model: sheet.shown
                        currentIndex: sheet.cursor
                        highlightMoveDuration: 0
                        KineticScroll {}
                        delegate: Rectangle {
                            id: entry
                            required property var modelData
                            required property int index
                            width: list.width
                            height: 36
                            radius: FiliTheme.radiusControl
                            color: ListView.isCurrentItem ? FiliTheme.surfaceActive : over.containsMouse ? FiliTheme.surfaceHover : "transparent"
                            Accessible.role: Accessible.ListItem
                            Accessible.name: modelData.name
                            MouseArea {
                                id: over
                                anchors.fill: parent
                                hoverEnabled: true
                                onClicked: sheet.pick(entry.modelData)
                            }
                            AppIcon {
                                id: picture
                                anchors { left: parent.left; leftMargin: FiliTheme.space2; verticalCenter: parent.verticalCenter }
                                source: entry.modelData.icon
                            }
                            Text {
                                id: name
                                anchors { left: picture.right; leftMargin: FiliTheme.space3; verticalCenter: parent.verticalCenter }
                                width: Math.min(implicitWidth, entry.width * 0.45)
                                elide: Text.ElideRight
                                textFormat: Text.PlainText
                                text: entry.modelData.name
                                font.family: FiliTheme.font
                                font.pixelSize: FiliTheme.size
                                color: FiliTheme.text
                            }
                            // What is known of it already, else where it is
                            Text {
                                readonly property var known: sheet.win.rules.find(r => r.program === entry.modelData.path)
                                anchors { left: name.right; leftMargin: FiliTheme.space3; right: parent.right; rightMargin: FiliTheme.space3; verticalCenter: parent.verticalCenter }
                                horizontalAlignment: Text.AlignRight
                                elide: Text.ElideMiddle
                                textFormat: Text.PlainText
                                text: known ? sheet.win.verdict(known.allow).label : entry.modelData.place
                                font.family: known ? FiliTheme.font : FiliTheme.mono
                                font.pixelSize: FiliTheme.sizeSmall
                                color: FiliTheme.textSecondary
                            }
                        }
                    }
                    FiliScrollBar { flick: list; anchors { top: parent.top; bottom: parent.bottom; right: parent.right } }
                    Text {
                        anchors.centerIn: parent
                        visible: sheet.shown.length === 0
                        text: Fili.tr("No application or command by that name. A program elsewhere: paste its path, starting with /")
                        width: parent.width - 2 * FiliTheme.space4
                        wrapMode: Text.Wrap
                        horizontalAlignment: Text.AlignHCenter
                        font.family: FiliTheme.font
                        font.pixelSize: FiliTheme.size
                        color: FiliTheme.textSecondary
                    }
                }
            }

            // ---- The program chosen ----
            Item {
                visible: !sheet.picking
                width: parent.width
                height: 40
                AppIcon {
                    id: chosenIcon
                    size: 32
                    anchors.verticalCenter: parent.verticalCenter
                    source: sheet.candidate.icon
                }
                Column {
                    anchors { left: chosenIcon.right; leftMargin: FiliTheme.space3; right: change.left; rightMargin: FiliTheme.space3; verticalCenter: parent.verticalCenter }
                    Text {
                        width: parent.width
                        elide: Text.ElideRight
                        textFormat: Text.PlainText
                        text: sheet.candidate.name
                        font.family: FiliTheme.font
                        font.pixelSize: FiliTheme.size
                        font.weight: FiliTheme.weightAccent
                        color: FiliTheme.text
                    }
                    Text {
                        width: parent.width
                        elide: Text.ElideMiddle
                        textFormat: Text.PlainText
                        text: sheet.candidate.place
                        font.family: FiliTheme.mono
                        font.pixelSize: FiliTheme.sizeSmall
                        color: FiliTheme.textSecondary
                    }
                }
                FiliButton {
                    id: change
                    anchors { right: parent.right; verticalCenter: parent.verticalCenter }
                    label: Fili.tr("Change…")
                    onClicked: sheet.pickAgain()
                }
            }
            Text {
                width: parent.width
                wrapMode: Text.Wrap
                visible: !sheet.picking && sheet.interpreter
                text: sheet.barred ? Fili.tr("This program runs scripts for other programs: give the rule to the application that starts it.") : Fili.tr("Every script it runs gets this rule, whatever starts it.")
                font.family: FiliTheme.font
                font.pixelSize: FiliTheme.size
                color: FiliTheme.warning
            }

            // ---- Where it may connect ----
            Column {
                width: parent.width
                spacing: FiliTheme.space2
                visible: !sheet.picking && !sheet.barred
                Heading { text: Fili.tr("Where may it connect?") }
                VerdictChoices {
                    id: verdicts
                    width: parent.width
                    win: sheet.win
                    value: sheet.allow
                    sitesEditor: Column {
                        visible: sheet.allow === "sites"
                        x: FiliTheme.space6
                        width: verdicts.width - x
                        bottomPadding: FiliTheme.space2
                        spacing: FiliTheme.space2
                        FiliTextField {
                            id: sitesField
                            width: parent.width
                            placeholder: Fili.tr("Sites, separated by spaces: example.org www.example.org")
                            clearable: true
                            error: sheet.typedSites.length > 0 && sheet.sites.length === 0
                        }
                        Text {
                            width: parent.width
                            wrapMode: Text.Wrap
                            text: sheet.win.sitesNote
                            font.family: FiliTheme.font
                            font.pixelSize: FiliTheme.sizeSmall
                            color: FiliTheme.textSecondary
                        }
                    }
                    onPicked: v => {
                        sheet.allow = v;
                        if (v === "sites")
                            sitesField.focusField();
                    }
                }
                Text {
                    width: parent.width
                    wrapMode: Text.Wrap
                    visible: sheet.asksPassword
                    text: Fili.tr("Allowing more asks for your password.")
                    font.family: FiliTheme.font
                    font.pixelSize: FiliTheme.sizeSmall
                    color: FiliTheme.textSecondary
                }
            }

            // ---- Why ----
            Column {
                width: parent.width
                spacing: FiliTheme.space2
                visible: !sheet.picking && !sheet.barred
                Heading { text: Fili.tr("Note (optional)") }
                FiliTextField {
                    id: note
                    width: parent.width
                    placeholder: Fili.tr("Why this rule, for later")
                    clearable: true
                }
            }
        }
    }
}
