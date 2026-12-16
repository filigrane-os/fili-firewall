// New rule: a program (an application of the launcher, a program running now, or a path typed or pasted), where it may
// go and why. The same sheet opens filled from the Refused list and from a notification (`--add PATH`). Interpreters
// (python, sh…) are not offered: a rule for them would be a rule for every script.
import QtQuick
import Fili.Firewall
import Fili.UI

FiliDialog {
    id: sheet
    required property var win
    property var candidates: []
    property string chosen: ""
    property string allow: "none"
    readonly property string filter: search.text.trim().toLowerCase()
    // The commands of PATH only once something is typed, and by their name: the list opens on the applications
    readonly property var shown: candidates.filter(c => c.command ? filter !== "" && c.name.toLowerCase().indexOf(filter) >= 0
        : filter === "" || c.name.toLowerCase().indexOf(filter) >= 0 || c.path.toLowerCase().indexOf(filter) >= 0)
    readonly property bool typedPath: path.text.trim().startsWith("/")
    readonly property string program: typedPath ? path.text.trim() : chosen
    readonly property bool interpreter: program !== "" && win.engine.isInterpreter(program)
    readonly property bool known: win.rules.some(r => r.program === program)
    title: Fili.tr("New Rule")
    cardWidth: 520
    confirmLabel: known ? Fili.tr("Change the Rule") : Fili.tr("Add the Rule")
    cancelLabel: Fili.tr("Cancel")
    confirmEnabled: program !== "" && !interpreter && !win.busy && (allow !== "sites" || sites.length > 0)
    // The names typed for "Chosen sites only", separated by spaces or commas; one that is not a host name keeps the sheet open
    readonly property var typedSites: sitesField.text.split(/[\s,]+/).filter(s => s !== "")
    readonly property var sites: typedSites.every(s => win.siteName(s) !== "") ? typedSites.map(s => win.siteName(s)) : []
    function openFor(p) {
        candidates = JSON.parse(win.engine.candidates());
        search.text = "";
        note.text = "";
        sitesField.text = "";
        allow = "none";
        const hit = candidates.find(c => c.path === p);
        chosen = hit ? p : "";
        // A command shows only under a filter: its name, so that the chosen row is in sight
        if (hit && hit.command)
            search.text = hit.name;
        path.text = p !== "" && !hit ? p : "";
        open();
        search.forceActiveFocus();
        if (hit)
            Qt.callLater(() => list.positionViewAtIndex(shown.indexOf(hit), ListView.Center));
    }
    onAccepted: {
        win.setRule(program, allow, note.text, sites);
        win.select(program);
        if (win.page === "ports")
            win.setPage("programs");
    }

    Text {
        width: parent.width
        wrapMode: Text.Wrap
        text: Fili.tr("Choose the program. Its rule follows the file: an update of the package keeps it.")
        font.family: FiliTheme.font
        font.pixelSize: FiliTheme.size
        color: FiliTheme.text
    }
    FiliTextField {
        id: search
        width: parent.width
        placeholder: Fili.tr("Filter: Firefox, mail, curl…")
        clearable: true
        tabNext: path
        onAccepted: if (sheet.shown.length > 0) sheet.chosen = sheet.shown[0].path
    }
    Rectangle {
        width: parent.width
        height: 200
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
                readonly property bool picked: !sheet.typedPath && sheet.chosen === modelData.path
                width: list.width
                height: 44
                radius: FiliTheme.radiusControl
                color: picked ? FiliTheme.selection : pick.containsMouse ? FiliTheme.hoverFill : "transparent"
                MouseArea {
                    id: pick
                    anchors.fill: parent
                    hoverEnabled: true
                    onClicked: { sheet.chosen = entry.modelData.path; path.text = ""; }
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
                        color: entry.picked ? FiliTheme.selectionText : FiliTheme.text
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
            text: Fili.tr("No program matches")
            font.family: FiliTheme.font
            font.pixelSize: FiliTheme.size
            color: FiliTheme.textSecondary
        }
    }
    FiliTextField {
        id: path
        width: parent.width
        placeholder: Fili.tr("Or the path of a program: /opt/app/bin/app")
        clearable: true
        error: sheet.typedPath && sheet.interpreter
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
    Row {
        width: parent.width
        spacing: FiliTheme.space2
        Text {
            id: goLabel
            anchors.verticalCenter: parent.verticalCenter
            text: Fili.tr("Outgoing")
            font.family: FiliTheme.font
            font.pixelSize: FiliTheme.size
            color: FiliTheme.text
        }
        FiliSelect {
            width: parent.width - goLabel.width - FiliTheme.space2
            model: sheet.win.verdicts.map(v => ({ label: v.label, value: v.value }))
            current: sheet.allow
            onPicked: v => sheet.allow = v
        }
    }
    FiliTextField {
        id: sitesField
        width: parent.width
        visible: sheet.allow === "sites"
        placeholder: Fili.tr("Sites, separated by spaces: example.org www.example.org")
        clearable: true
    }
    FiliTextField {
        id: note
        width: parent.width
        placeholder: Fili.tr("Why, if you like (a note for later)")
        clearable: true
    }
    Text {
        width: parent.width
        wrapMode: Text.Wrap
        text: sheet.allow === "none" ? Fili.tr("Refusing asks for nothing; allowing more later asks for the password.") : Fili.tr("Allowing more than before asks for the password.")
        font.family: FiliTheme.font
        font.pixelSize: FiliTheme.sizeSmall
        color: FiliTheme.textSecondary
    }
}
