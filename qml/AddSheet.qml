// New rule: which program (an application of the launcher, a program running now, a command of PATH, or a path pasted
// in the same field), where it may connect and why. The same sheet opens filled from the Refused list and from a
// notification (`--add PATH`). Interpreters (python, sh…) are not offered: a rule for them would be a rule for every script.
import QtQuick
import Fili.Firewall
import Fili.UI

FiliDialog {
    id: sheet
    required property var win
    property var candidates: []
    property string chosen: ""
    property string allow: "none"
    readonly property string typed: search.text.trim()
    readonly property string filter: typed.toLowerCase()
    // A path pasted in the search field is the program itself
    readonly property bool typedPath: typed.startsWith("/")
    // The commands of PATH only once something is typed, and by their name: the list opens on the applications
    readonly property var shown: typedPath ? [{ name: typed.split("/").pop(), path: typed, running: false }]
        : candidates.filter(c => c.command ? filter !== "" && c.name.toLowerCase().indexOf(filter) >= 0
            : filter === "" || c.name.toLowerCase().indexOf(filter) >= 0 || c.path.toLowerCase().indexOf(filter) >= 0)
    readonly property string program: typedPath ? typed : chosen
    readonly property bool interpreter: program !== "" && win.engine.isInterpreter(program)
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
    cardWidth: 520
    confirmLabel: rule ? Fili.tr("Change the Rule") : Fili.tr("Add the Rule")
    cancelLabel: Fili.tr("Cancel")
    confirmEnabled: program !== "" && !interpreter && !win.busy && (allow !== "sites" || sites.length > 0)
    // The names typed for "Chosen sites only", separated by spaces or commas; one that is not a host name keeps the sheet open
    readonly property var typedSites: sitesField.text.split(/[\s,]+/).filter(s => s !== "")
    readonly property var sites: typedSites.every(s => win.siteName(s) !== "") ? typedSites.map(s => win.siteName(s)) : []
    // The choices start from the program's rule (its user's, else the one its application declares), else "Blocked"
    // (also when the rules arrive after the sheet opened; a reload with the same rule keeps what was chosen since)
    property string filledFor: ""
    function fill() {
        const k = program + "\n" + (before ? before.allow + " " + (before.sites || []).join(" ") : "");
        if (k === filledFor)
            return;
        filledFor = k;
        allow = before ? before.allow : "none";
        sitesField.text = before && before.sites ? before.sites.join(" ") : "";
        note.text = rule ? rule.note : "";
    }
    onBeforeChanged: fill()
    onProgramChanged: fill()
    function openFor(p) {
        candidates = JSON.parse(win.engine.candidates());
        chosen = "";
        search.text = "";
        filledFor = "";
        fill();
        const hit = candidates.find(c => c.path === p);
        chosen = hit ? p : "";
        // A command shows only under a filter (its name); a program found nowhere is its path
        search.text = hit && hit.command ? hit.name : p !== "" && !hit ? p : "";
        open();
        search.forceActiveFocus();
        if (hit && !hit.command)
            Qt.callLater(() => list.positionViewAtIndex(shown.indexOf(hit), ListView.Center));
    }
    onAccepted: {
        win.setRule(program, allow, note.text, sites);
        win.select(program);
        if (win.page === "ports")
            win.setPage("programs");
    }

    // ---- Which program ----
    FiliTextField {
        id: search
        width: parent.width
        placeholder: Fili.tr("Search: Firefox, mail, curl… or paste a path")
        clearable: true
        onAccepted: if (!sheet.typedPath && sheet.shown.length > 0) sheet.chosen = sheet.shown[0].path
    }

    Rectangle {
        width: parent.width
        height: 3 * 44 + 2 + 2 * FiliTheme.space1
        radius: FiliTheme.radiusControl
        color: "transparent"
        border.width: FiliTheme.borderWidth
        border.color: FiliTheme.border
        ListView {
            id: list
            anchors { fill: parent; margins: FiliTheme.space1 }
            clip: true
            boundsBehavior: Flickable.StopAtBounds
            model: sheet.shown
            spacing: 1
            KineticScroll {}
            delegate: Rectangle {
                id: entry
                required property var modelData
                readonly property bool picked: sheet.program === modelData.path
                width: list.width
                height: 44
                radius: FiliTheme.radiusControl
                color: picked ? FiliTheme.selection : pick.containsMouse ? FiliTheme.hoverFill : "transparent"
                MouseArea {
                    id: pick
                    anchors.fill: parent
                    hoverEnabled: true
                    onClicked: sheet.chosen = entry.modelData.path
                    onDoubleClicked: if (sheet.confirmEnabled) { sheet.accepted(); sheet.close(); }
                }
                Column {
                    anchors { left: parent.left; leftMargin: FiliTheme.space2; right: tag.left; rightMargin: FiliTheme.space2; verticalCenter: parent.verticalCenter }
                    Text {
                        width: parent.width
                        elide: Text.ElideRight
                        textFormat: Text.PlainText
                        text: entry.modelData.name
                        font.family: FiliTheme.font
                        font.pixelSize: FiliTheme.size
                        color: FiliTheme.text
                    }
                    Text {
                        width: parent.width
                        elide: Text.ElideMiddle
                        textFormat: Text.PlainText
                        text: entry.modelData.path
                        font.family: FiliTheme.mono
                        font.pixelSize: FiliTheme.sizeSmall
                        color: FiliTheme.textSecondary
                    }
                }
                Text {
                    id: tag
                    anchors { right: parent.right; rightMargin: FiliTheme.space2; verticalCenter: parent.verticalCenter }
                    text: sheet.win.rules.some(r => r.program === entry.modelData.path) ? Fili.tr("has a rule") : entry.modelData.running ? Fili.tr("running") : ""
                    font.family: FiliTheme.font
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
    Text {
        width: parent.width
        wrapMode: Text.Wrap
        visible: sheet.interpreter
        text: Fili.tr("This program runs scripts for other programs: give the rule to the application that starts it.")
        font.family: FiliTheme.font
        font.pixelSize: FiliTheme.sizeSmall
        color: FiliTheme.danger
    }

    // ---- Where it may connect ----
    FiliPanelSection { width: parent.width; text: Fili.tr("May connect to") }
    Column {
        width: parent.width
        spacing: 2
        Repeater {
            model: sheet.win.verdicts
            FiliChoiceRow {
                required property var modelData
                width: parent.width
                label: modelData.label
                selected: sheet.allow === modelData.value
                onClicked: {
                    sheet.allow = modelData.value;
                    if (modelData.value === "sites")
                        sitesField.forceActiveFocus();
                }
            }
        }
    }
    Text {
        width: parent.width
        wrapMode: Text.Wrap
        text: sheet.win.verdict(sheet.allow).text + (sheet.asksPassword ? " " + Fili.tr("Allowing more asks for your password.") : "")
        font.family: FiliTheme.font
        font.pixelSize: FiliTheme.sizeSmall
        color: FiliTheme.textSecondary
    }
    FiliTextField {
        id: sitesField
        width: parent.width
        visible: sheet.allow === "sites"
        placeholder: Fili.tr("Sites, separated by spaces: example.org www.example.org")
        clearable: true
        error: sheet.typedSites.length > 0 && sheet.sites.length === 0
    }

    // ---- Why ----
    FiliTextField {
        id: note
        width: parent.width
        placeholder: Fili.tr("Why, if you like (a note for later)")
        clearable: true
    }
}
