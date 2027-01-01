// The rule of the chosen program, beside the list: its name, path and package, "Ask Lia's Opinion…" (where the assistant
// is installed); where it may go (a choice applies at once,
// without a password unless the setting asks for it when allowing more), why (the note), where the rule comes from, its refusals
// of the last two weeks, and Delete. A program without a rule (from the Refused list) gets one by choosing a verdict.
import QtQuick
import Fili.Firewall
import Fili.UI

Rectangle {
    id: panel
    required property var win
    readonly property string program: win.selectedProgram
    readonly property var rule: win.selectedRule
    readonly property var refused: win.selectedRefusal
    readonly property bool typing: note.hasFocus
    property string pkg: ""
    // "Chosen sites only" picked, before its first site: the rule is written with that site
    property bool choosingSites: false
    readonly property var sites: rule && rule.allow === "sites" ? rule.sites : []
    function addSite() {
        const n = win.siteName(siteField.text);
        if (n === "" || win.busy)
            return;
        if (sites.indexOf(n) < 0)
            win.setRule(program, "sites", rule ? undefined : note.text, sites.concat([n]));
        siteField.text = "";
        choosingSites = false;
    }
    readonly property var entry: rule || refused
    // A name without a file (a process that ended too soon): no rule can be written for it
    readonly property bool identified: program.startsWith("/")
    readonly property bool interpreter: program !== "" && win.engine.isInterpreter(program)
    // An interpreter the user installed may have a rule of its own, once asked for: it is not the usual answer
    readonly property bool takesRule: program !== "" && win.engine.takesRule(program)
    property bool ownRule: false
    readonly property bool choosing: identified && (!interpreter || takesRule && (ownRule || rule !== null))
    // The applications that started an interpreter: [{program, name, icon, place, count, found, allow}]
    readonly property var startedBy: interpreter && refused ? refused.startedBy : []
    readonly property bool lia: Fili.liaAvailable()
    color: FiliTheme.background
    Rectangle { width: FiliTheme.borderWidth; height: parent.height; color: FiliTheme.divider }
    onProgramChanged: {
        pkg = program !== "" ? panel.win.engine.packageOf(program) : "";
        choosingSites = false;
        ownRule = false;
        note.text = rule ? rule.note : "";
    }
    onRuleChanged: if (!note.hasFocus) note.text = rule ? rule.note : ""
    function focusVerdict() { choices.focusChosen(); }
    function saveNote() {
        if (rule && note.text !== rule.note)
            win.setRule(program, rule.allow, note.text, rule.sites);
    }
    // The last 14 days, oldest first: [{day, n}]
    readonly property var days: {
        const out = [], counts = {};
        for (const d of (refused ? refused.days : []))
            counts[d[0]] = d[1];
        const now = new Date();
        for (let i = 13; i >= 0; i--) {
            const t = new Date(now.getFullYear(), now.getMonth(), now.getDate() - i);
            const key = t.getFullYear() + "-" + String(t.getMonth() + 1).padStart(2, "0") + "-" + String(t.getDate()).padStart(2, "0");
            out.push({ day: key, n: counts[key] || 0 });
        }
        return out;
    }
    readonly property int peak: days.reduce((m, d) => Math.max(m, d.n), 0)

    FiliIconButton {
        id: closer
        // Above the scrolled content, that would take its clicks
        z: 1
        anchors { top: parent.top; topMargin: FiliTheme.space2; right: parent.right; rightMargin: FiliTheme.space2 }
        name: "x"
        tip: Fili.tr("Close the details")
        hint: "Esc"
        onClicked: panel.win.select("")
    }
    Flickable {
        id: flick
        anchors { top: parent.top; bottom: parent.bottom; left: parent.left; leftMargin: FiliTheme.borderWidth; right: parent.right }
        clip: true
        boundsBehavior: Flickable.StopAtBounds
        contentWidth: width
        contentHeight: column.height + 2 * FiliTheme.space4
        KineticScroll {}
        Column {
            id: column
            x: FiliTheme.space4
            y: FiliTheme.space4
            width: flick.width - 2 * FiliTheme.space4
            spacing: FiliTheme.space2
            Item {
                width: parent.width - closer.width
                height: Math.max(32, title.implicitHeight)
                AppIcon {
                    id: picture
                    size: 32
                    anchors.verticalCenter: parent.verticalCenter
                    source: panel.entry ? panel.entry.icon : ""
                }
                Text {
                    id: title
                    anchors { left: picture.right; leftMargin: FiliTheme.space3; right: parent.right; verticalCenter: parent.verticalCenter }
                    wrapMode: Text.Wrap
                    textFormat: Text.PlainText
                    text: panel.program !== "" ? panel.win.nameOf(panel.program) : ""
                    font.family: FiliTheme.font
                    font.pixelSize: FiliTheme.sizeTitle
                    font.weight: FiliTheme.weightAccent
                    color: FiliTheme.text
                }
            }
            TextEdit {
                width: parent.width
                wrapMode: TextEdit.WrapAnywhere
                readOnly: true
                selectByMouse: true
                textFormat: TextEdit.PlainText
                text: panel.entry ? panel.entry.place : panel.program
                visible: panel.identified
                font.family: FiliTheme.mono
                font.pixelSize: FiliTheme.sizeSmall
                color: FiliTheme.textSecondary
                selectionColor: FiliTheme.selection
                selectedTextColor: FiliTheme.selectionText
            }
            Text {
                width: parent.width
                wrapMode: Text.Wrap
                text: !panel.identified ? Fili.tr("The program ended before Douane could find its file: no rule can be written for it.") : panel.pkg !== "" ? Fili.tr("Package %1").replace("%1", panel.pkg) : Fili.tr("Not from a package")
                font.family: FiliTheme.font
                font.pixelSize: FiliTheme.sizeSmall
                color: FiliTheme.textSecondary
            }
            // Lia says what to do with it, knowing what Douane knows; the choice stays below. Only where she is installed
            FiliButton {
                visible: panel.lia && panel.identified && !panel.interpreter
                iconName: "chat"
                label: Fili.tr("Ask Lia's Opinion…")
                onClicked: panel.win.askOpinion(panel.program)
            }
            Text {
                width: parent.width
                wrapMode: Text.Wrap
                visible: panel.rule !== null && !panel.rule.found
                text: Fili.tr("This file is gone: the rule is kept for when it comes back.")
                font.family: FiliTheme.font
                font.pixelSize: FiliTheme.sizeSmall
                color: FiliTheme.warning
            }

            // ---- An interpreter: what started it, whose rule counts ----
            FiliPanelSection { width: parent.width; text: Fili.tr("Started by"); visible: panel.identified && panel.interpreter }
            Text {
                width: parent.width
                wrapMode: Text.Wrap
                visible: panel.identified && panel.interpreter
                text: panel.startedBy.length > 0 ? Fili.tr("A script follows the rule of the application that started it. Give the rule to that application:")
                    : Fili.tr("A script follows the rule of the application that started it. Douane has not seen which one: it is noted at the next refusal.")
                font.family: FiliTheme.font
                font.pixelSize: FiliTheme.size
                color: FiliTheme.text
            }
            Repeater {
                model: panel.startedBy
                StarterRow {
                    required property var modelData
                    width: column.width
                    win: panel.win
                    entry: modelData
                }
            }

            // ---- Where it may go ----
            FiliPanelSection { width: parent.width; text: Fili.tr("May connect to"); visible: panel.identified && (!panel.interpreter || panel.takesRule) }
            Text {
                width: parent.width
                wrapMode: Text.Wrap
                visible: panel.interpreter && panel.takesRule
                text: panel.choosing ? Fili.tr("Every script it runs gets this rule, whatever starts it.")
                    : Fili.tr("For scripts that run on their own, detached from any application, it can have a rule itself. Every script it runs would then get it.")
                font.family: FiliTheme.font
                font.pixelSize: FiliTheme.sizeSmall
                color: panel.choosing ? FiliTheme.warning : FiliTheme.textSecondary
            }
            FiliButton {
                visible: panel.interpreter && panel.takesRule && !panel.choosing
                label: Fili.tr("Give It a Rule Anyway…")
                onClicked: {
                    panel.ownRule = true;
                    choices.focusChosen();
                }
            }
            Text {
                width: parent.width
                wrapMode: Text.Wrap
                visible: panel.choosing && panel.rule === null
                text: Fili.tr("No rule yet. Choose one:")
                font.family: FiliTheme.font
                font.pixelSize: FiliTheme.size
                color: FiliTheme.text
            }
            VerdictChoices {
                id: choices
                width: parent.width
                visible: panel.choosing
                win: panel.win
                value: panel.choosingSites ? "sites" : panel.rule ? panel.rule.allow : ""
                enabledState: !panel.win.busy
                onPicked: v => {
                    panel.choosingSites = v === "sites";
                    if (panel.choosingSites)
                        siteField.focusField();
                    else
                        panel.win.setRule(panel.program, v, panel.rule ? undefined : note.text);
                }
            }

            // ---- Sites ----
            FiliPanelSection { width: parent.width; text: Fili.tr("Sites"); visible: panel.choosingSites || panel.sites.length > 0 }
            Repeater {
                model: panel.choosingSites ? [] : panel.sites
                Item {
                    required property string modelData
                    width: parent.width
                    height: 28
                    Text {
                        anchors { left: parent.left; right: drop.left; rightMargin: FiliTheme.space2; verticalCenter: parent.verticalCenter }
                        elide: Text.ElideRight
                        text: parent.modelData
                        font.family: FiliTheme.font
                        font.pixelSize: FiliTheme.size
                        color: FiliTheme.text
                    }
                    FiliIconButton {
                        id: drop
                        anchors { right: parent.right; verticalCenter: parent.verticalCenter }
                        name: "x"
                        enabled: panel.sites.length > 1 && !panel.win.busy
                        tip: panel.sites.length > 1 ? Fili.tr("Remove this site") : Fili.tr("A rule keeps one site at least: choose another verdict instead")
                        onClicked: panel.win.setRule(panel.program, "sites", undefined, panel.sites.filter(s => s !== parent.modelData))
                    }
                }
            }
            Row {
                width: parent.width
                spacing: FiliTheme.space2
                visible: panel.choosingSites || panel.sites.length > 0
                FiliTextField {
                    id: siteField
                    width: parent.width - addButton.width - FiliTheme.space2
                    placeholder: Fili.tr("Add a site: example.org")
                    clearable: true
                    onAccepted: panel.addSite()
                }
                FiliButton {
                    id: addButton
                    label: Fili.tr("Add")
                    enabled: panel.win.siteName(siteField.text) !== "" && !panel.win.busy
                    onClicked: panel.addSite()
                }
            }

            Text {
                width: parent.width
                wrapMode: Text.Wrap
                visible: panel.choosingSites || panel.sites.length > 0
                text: panel.win.sitesNote
                font.family: FiliTheme.font
                font.pixelSize: FiliTheme.sizeSmall
                color: FiliTheme.textSecondary
            }

            // ---- Why ----
            FiliPanelSection { width: parent.width; text: Fili.tr("Note"); visible: panel.rule !== null }
            FiliTextField {
                id: note
                visible: panel.rule !== null
                width: parent.width
                placeholder: Fili.tr("Why (a PDF viewer has no reason to go online)")
                clearable: true
                onAccepted: panel.saveNote()
                onHasFocusChanged: if (!hasFocus) panel.saveNote()
            }
            Text {
                width: parent.width
                wrapMode: Text.Wrap
                visible: panel.rule !== null
                text: !panel.rule ? "" : (panel.rule.origin === "package" ? Fili.tr("Declared by the application. A choice of yours replaces it.") : panel.rule.origin === "asked" ? Fili.tr("Answered to a question") : Fili.tr("Written by you"))
                    + (panel.rule.date ? " · " + panel.win.day(panel.rule.date) : "")
                font.family: FiliTheme.font
                font.pixelSize: FiliTheme.sizeSmall
                color: FiliTheme.textSecondary
            }

            // ---- Refusals of the last two weeks ----
            FiliPanelSection { width: parent.width; text: Fili.tr("Refused, last 14 days") }
            Item {
                width: parent.width
                height: 40
                visible: panel.peak > 0
                Row {
                    anchors.fill: parent
                    spacing: 2
                    Repeater {
                        model: panel.days
                        Item {
                            required property var modelData
                            width: (panel.width - 2 * FiliTheme.space4 - 13 * 2) / 14
                            height: parent.height
                            Rectangle {
                                anchors.bottom: parent.bottom
                                width: parent.width
                                height: modelData.n > 0 ? Math.max(3, parent.height * modelData.n / panel.peak) : 1
                                radius: FiliTheme.radiusMark
                                color: modelData.n > 0 ? FiliTheme.danger : FiliTheme.divider
                            }
                            MouseArea {
                                anchors.fill: parent
                                hoverEnabled: true
                                onEntered: panel.win.showTip(parent, panel.win.day(modelData.day) + " · " + (modelData.n === 1 ? Fili.tr("1 refusal") : Fili.tr("%1 refusals").replace("%1", modelData.n)))
                                onExited: panel.win.hideTip(parent)
                            }
                        }
                    }
                }
            }
            Text {
                width: parent.width
                wrapMode: Text.Wrap
                text: !panel.refused ? Fili.tr("Nothing refused") : panel.refused.count === 1 ? Fili.tr("1 refusal in 30 days") : Fili.tr("%1 refusals in 30 days").replace("%1", panel.refused.count)
                font.family: FiliTheme.font
                font.pixelSize: FiliTheme.sizeSmall
                color: FiliTheme.textSecondary
            }

            Item { width: 1; height: FiliTheme.space2; visible: panel.rule !== null }
            FiliButton {
                visible: panel.rule !== null && panel.rule.origin !== "package"
                iconName: "trash"
                label: Fili.tr("Delete the Rule…")
                enabledState: !panel.win.busy
                onClicked: panel.win.removeRule(panel.program)
            }
            // What others may open towards this computer is set by port, not by program
            FiliButton {
                iconName: "router"
                label: Fili.tr("Incoming Connections…")
                onClicked: panel.win.setPage("ports")
            }
        }
    }
    FiliScrollBar { flick: flick; anchors { top: parent.top; bottom: parent.bottom; right: parent.right } }
}
