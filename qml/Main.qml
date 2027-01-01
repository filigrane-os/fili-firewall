// Window of Douane (fili-firewall): what each program may send to the network. The anatomy of every fili-* window
// (app-window.md of the filigrane-ui skill): sidebar (Outgoing: Programs, Refused; Incoming: Ports), the rule of the chosen
// program in a panel on the right, the mode in the footer. The window has no power of its own: every change runs
// `fili-firewall-engine` (outgoing) or `fili-firewall` (incoming); polkit decides there whether a change asks for the password.
// While open it follows the rules files and the refusal counts (inotify), without polling.
// Shortcuts: Ctrl+1…3 pages, Ctrl+N new rule (or port), Return the rule of the chosen program, Delete removes it (after a
// confirmation), Ctrl+R read again, Escape closes the details, Ctrl+B sidebar, Ctrl+W close.
import QtQuick
import QtQuick.Controls.Basic
import Fili.Firewall
import Fili.UI

ApplicationWindow {
    id: win
    // The kit reads the theme through the application's object. Evaluated first: the tokens must be right from the first binding
    readonly property bool kitReady: { FiliHost.backend = Fili; return true; }
    FontLoader { source: "qrc:/qt/qml/Fili/Firewall/fonts/Jost-Variable.ttf" }
    FontLoader { source: "qrc:/qt/qml/Fili/Firewall/fonts/JetBrainsMono-Variable.ttf" }
    FontLoader { source: "qrc:/qt/qml/Fili/Firewall/fonts/FiliIcons.ttf" }
    width: 1100
    height: 700
    minimumWidth: 640
    minimumHeight: 420
    visible: true
    color: FiliTheme.background
    title: "Douane"

    Douane { id: douane }
    // The same object for the other files of the window
    readonly property var engine: douane
    FiliSidebarState { id: sideState; windowWidth: win.width }

    // ---- State ---------------------------------------------------------------------------------------------------
    readonly property var rules: JSON.parse(douane.rules || "[]")
    readonly property var refusals: JSON.parse(douane.refusals || "[]")
    // Refused, still there and without a rule: what waits for the user
    readonly property var undecided: refusals.filter(r => r.allow === "" && r.found && !r.interpreter)
    readonly property var incoming: JSON.parse(douane.incoming || "null")
    readonly property string mode: douane.mode || "light"
    readonly property bool busy: douane.busy
    // The setting "Ask for the administrator password to allow a program" (off: no password for the rules)
    readonly property bool askPassword: douane.askPassword
    readonly property var pages: [
        { id: "programs", label: Fili.tr("Programs"), icon: "list" },
        { id: "refused", label: Fili.tr("Refused"), icon: "circle-off" },
        { id: "ports", label: Fili.tr("Ports"), icon: "router" }
    ]
    property string page: "programs"
    // The program in the detail panel ("" = none): it may have a rule, refusals, or both
    property string selectedProgram: ""
    readonly property var selectedRule: rules.find(r => r.program === selectedProgram) || null
    readonly property var selectedRefusal: refusals.find(r => r.program === selectedProgram) || null
    readonly property bool detailsShown: selectedProgram !== "" && page !== "ports"
    // What is asked before it runs: {title, text, label, tool, args}
    property var asking: null
    // The result of the last change ({ok, label, said})
    property var result: null
    readonly property string heading: pages.find(p => p.id === page).label
    property bool showHeader: Fili.header()
    property bool showFooter: Fili.footer()
    property bool windowButtons: Fili.windowButtons()
    property bool attentionOn: Fili.attention()
    property string attentionText: ""
    readonly property bool attending: attentionOn && attentionText !== ""
    readonly property color onAccent: (0.299 * FiliTheme.accentColor.r + 0.587 * FiliTheme.accentColor.g + 0.114 * FiliTheme.accentColor.b) > 0.55 ? "#14181f" : "#ffffff"
    readonly property color tintHover: FiliTheme.alpha(onAccent, 0.2)
    // The footer comes back for a change and its result
    readonly property bool footerShown: showFooter || attending || busy || result !== null
    readonly property bool shooting: Qt.application.arguments.indexOf("--shot") >= 0

    // ---- Words -----------------------------------------------------------------------------------------------------
    readonly property var verdicts: [
        { value: "all", label: Fili.tr("Internet and local network"), icon: "globe", text: Fili.tr("Any address, without limit.") },
        { value: "sites", label: Fili.tr("Chosen sites only"), icon: "link", text: Fili.tr("The names you list, nothing else.") },
        { value: "lan", label: Fili.tr("Local network only"), icon: "router", text: Fili.tr("This computer, the printer, the NAS, the phone; not the internet.") },
        { value: "none", label: Fili.tr("Blocked"), icon: "circle-off", text: Fili.tr("No connection at all, not even to the local network.") }
    ]
    readonly property string sitesNote: Fili.tr("Each name is taken whole: www.example.org is not example.org. Sites that share their addresses (a CDN) are opened together.")
    function verdict(v) { return verdicts.find(x => x.value === v) || null; }
    readonly property var modes: [
        { value: "light", label: Fili.tr("Light mode"), text: Fili.tr("Douane never asks. A program without a rule goes everywhere; only your rules refuse.") },
        { value: "medium", label: Fili.tr("Medium mode"), text: Fili.tr("The first connection of a program is announced once, with Refuse at hand; a program you own (built or downloaded) is asked first.") },
        { value: "strict", label: Fili.tr("Strict mode"), text: Fili.tr("A program without a rule is refused, then asked: allow, local network only or never.") }
    ]
    function modeLabel(m) { const x = modes.find(y => y.value === m); return x ? x.label : m; }
    // "3 refusals this week", "last on 12/14"
    function refusedText(week, last) {
        if (week > 0)
            return week === 1 ? Fili.tr("1 refusal this week") : Fili.tr("%1 refusals this week").replace("%1", week);
        return last ? Fili.tr("last refused on %1").replace("%1", day(last)) : "";
    }
    function day(d) {
        const p = (d || "").split("-");
        return p.length === 3 ? new Date(Number(p[0]), Number(p[1]) - 1, Number(p[2])).toLocaleDateString(Qt.locale(), Locale.ShortFormat) : d;
    }

    // "Today", "Yesterday", else the date in figures
    function dayWords(d) {
        const p = (d || "").split("-");
        if (p.length !== 3)
            return d || "";
        const then = new Date(Number(p[0]), Number(p[1]) - 1, Number(p[2])), now = new Date();
        const ago = Math.round((new Date(now.getFullYear(), now.getMonth(), now.getDate()) - then) / 86400000);
        return ago === 0 ? Fili.tr("Today") : ago === 1 ? Fili.tr("Yesterday") : day(d);
    }

    // ---- Changes ---------------------------------------------------------------------------------------------------
    function run(label, tool, args) {
        result = { ok: true, label: label, said: "" };
        douane.run(tool, JSON.stringify(args));
    }
    function confirmThen(title, text, label, tool, args) {
        asking = { title: title, text: text, label: label, tool: tool, args: args };
        confirm.open();
    }
    // A host name as Douane takes it (lowercase, two labels at least, no wildcard): the name, or "" when it is not one
    function siteName(text) {
        const n = text.trim().toLowerCase().replace(/^[a-z]+:\/\//, "").replace(/[\/:].*$/, "").replace(/\.$/, "");
        return /^([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$/.test(n) && n.length <= 253 ? n : "";
    }
    function setRule(program, allow, note, sites) {
        // A rule its application declares is not the user's yet: theirs is added beside it
        const known = rules.some(r => r.program === program && r.origin !== "package");
        const args = ["rule", known ? "set" : "add", program, allow];
        if (note !== undefined)
            args.push("--note", note);
        if (allow === "sites")
            for (const s of (sites || []))
                args.push("--site", s);
        run(Fili.tr("%1: %2").replace("%1", nameOf(program)).replace("%2", verdict(allow).label), "engine", args);
    }
    function removeRule(program) {
        if (!rules.some(r => r.program === program && r.origin !== "package"))
            return;
        confirmThen(Fili.tr("Delete the rule of %1?").replace("%1", nameOf(program)),
            Fili.tr("The program goes back to what the mode gives it: in light mode, everywhere.")
                + (win.askPassword ? " " + Fili.tr("Removing a refusal asks for the password.") : ""),
            Fili.tr("Delete"), "engine", ["rule", "rm", program]);
    }
    // "Ask Lia's Opinion…": Lia gets what Douane knows of the program and says what to do; the choice stays here
    function askOpinion(program) {
        if (program !== "" && Fili.liaAvailable())
            douane.askOpinion(program);
    }
    function nameOf(program) {
        const r = rules.find(x => x.program === program) || refusals.find(x => x.program === program);
        return r ? r.name : program.split("/").pop();
    }
    function setAskPassword(on) {
        if (on !== askPassword)
            run(on ? Fili.tr("Ask for the password") : Fili.tr("No password"), "engine", ["password", on ? "ask" : "skip"]);
    }
    function setMode(m) {
        if (m !== mode)
            run(modeLabel(m), "engine", ["mode", m]);
    }
    function select(program) {
        selectedProgram = program;
        Qt.callLater(publishContext);
    }
    function setPage(p) { page = p; }
    // New rule: on the Ports page a port, elsewhere a program (already chosen when one is selected without a rule)
    function newRule() {
        if (page === "ports")
            portSheet.openNew();
        else
            addSheet.openFor(selectedProgram !== "" && !selectedRule ? selectedProgram : "");
    }
    // The sheet for this very program (what started an interpreter)
    function ruleFor(program) { addSheet.openFor(program); }
    function closePort(p) {
        confirmThen(Fili.tr("Close port %1?").replace("%1", p.proto.toUpperCase() + " " + p.port),
            p.name !== "" ? Fili.tr("Opened for %1: it will no longer receive connections.").replace("%1", p.name) : Fili.tr("Nothing will be able to connect to it any more."),
            Fili.tr("Close"), "incoming", ["close", p.proto, p.port]);
    }
    function setPreset(name, on) {
        run(name, "incoming", [on ? "allow" : "block", name]);
    }

    function footerText() {
        if (busy)
            return Fili.tr("Working: %1…").replace("%1", result ? result.label : "");
        if (result && result.label !== "")
            return result.ok ? Fili.tr("Done: %1").replace("%1", result.label) : Fili.tr("Did not work: %1").replace("%1", result.said || result.label);
        if (!douane.installed)
            return Fili.tr("The engine is not installed: outgoing connections are not filtered");
        if (!douane.loaded)
            return Fili.tr("Douane is not in the kernel: the rules are kept but not applied");
        return Fili.tr("Douane is filtering outgoing connections");
    }
    function summary() {
        if (page === "programs")
            return rules.length === 0 ? Fili.tr("No rule: every program goes everywhere") : rules.length === 1 ? Fili.tr("1 rule") : Fili.tr("%1 rules").replace("%1", rules.length);
        if (page === "refused")
            return refusals.length === 0 ? Fili.tr("Nothing refused in the last 30 days") : refusals.length === 1 ? Fili.tr("1 program refused in the last 30 days") : Fili.tr("%1 programs refused in the last 30 days").replace("%1", refusals.length);
        if (!incoming || !incoming.available)
            return Fili.tr("The incoming firewall of Filigrane is not here");
        const n = incoming.ports.length;
        return (incoming.enabled ? Fili.tr("Incoming connections refused") : Fili.tr("Incoming connections not filtered")) + " · " + (n === 1 ? Fili.tr("1 open port") : Fili.tr("%1 open ports").replace("%1", n));
    }
    function quit() { Qt.quit(); }
    function attend(text) { attentionText = text || Fili.tr("Needs your attention"); alert(0); }
    function showTip(owner, text) { tooltip.show(owner, { text: text }); }
    function hideTip(owner) { tooltip.hide(owner); }
    function publishContext() {
        douane.publishContext(JSON.stringify({
            page: page,
            mode: mode,
            selected: selectedProgram === "" ? null : { program: selectedProgram, rule: selectedRule, refusals: selectedRefusal ? selectedRefusal.count : 0 }
        }));
    }

    onPageChanged: Qt.callLater(publishContext)
    Component.onCompleted: {
        // `--page NAME`, `--program PATH`: what the window opens on; `--add PATH`: the new rule sheet for it (a notification)
        const args = Qt.application.arguments, value = n => { const i = args.indexOf(n); return i >= 0 && i + 1 < args.length ? args[i + 1] : ""; };
        if (pages.some(p => p.id === value("--page")))
            page = value("--page");
        if (value("--program") !== "")
            selectedProgram = value("--program");
        douane.reload();
        if (value("--add") !== "")
            Qt.callLater(() => addSheet.openFor(value("--add")));
        // The first time, the three modes in one sentence each (`--modes` shows them again, for a picture)
        else if ((Fili.uiState("modes_seen") === "" && !shooting) || args.indexOf("--modes") >= 0)
            Qt.callLater(() => modesSheet.open());
    }
    Connections {
        target: douane
        function onFinished(ok, said) {
            win.result = { ok: ok, label: win.result ? win.result.label : "", said: said };
            clearResult.restart();
            if (!ok)
                win.attend(Fili.tr("The change did not work"));
        }
        function onChanged() {
            // A rule deleted elsewhere closes its details when nothing else is left to show
            if (win.selectedProgram !== "" && !win.selectedRule && !win.selectedRefusal && !addSheet.visible)
                win.selectedProgram = "";
            Qt.callLater(win.publishContext);
        }
    }
    // The result stays a while in the footer, then the footer goes back to its setting
    Timer { id: clearResult; interval: 15000; onTriggered: win.result = null }
    // `fili-firewall-window --shot FILE [MILLISECONDS]`: draws the window into a PNG and quits (documentation, tests without a screen)
    Timer {
        readonly property var args: Qt.application.arguments
        readonly property int at: args.indexOf("--shot")
        interval: at >= 0 && at + 2 < args.length && Number(args[at + 2]) > 0 ? Number(args[at + 2]) : 2500
        running: at >= 0 && at + 1 < args.length
        onTriggered: scene.grabToImage(r => { r.saveToFile(args[at + 1]); Qt.exit(0); })
    }
    Connections {
        target: Fili
        function onThemeChanged() {
            win.showHeader = Fili.header();
            win.showFooter = Fili.footer();
            win.attentionOn = Fili.attention();
        }
    }

    // ---- Commands: the menu of the fili-bar and the assistant (fili-firewall ctl) -------------------------------------
    readonly property var actions: ({
        "about": { on: () => true, run: () => about.show() },
        "programs": { on: () => true, run: () => win.setPage("programs") },
        "refused": { on: () => true, run: () => win.setPage("refused") },
        "ports": { on: () => true, run: () => win.setPage("ports") },
        // `new-rule [PATH]`: the sheet of a new rule, for this program when given
        "new-rule": { on: () => !win.busy, run: arg => arg !== "" ? addSheet.openFor(arg) : win.newRule() },
        "edit-rule": { on: () => win.selectedRule !== null, run: () => details.focusVerdict() },
        "ask-lia": { on: () => win.selectedProgram !== "" && Fili.liaAvailable() && !douane.isInterpreter(win.selectedProgram), run: () => win.askOpinion(win.selectedProgram) },
        "delete-rule": { on: () => !win.busy && win.selectedRule !== null && win.selectedRule.origin !== "package", run: () => win.removeRule(win.selectedProgram) },
        "open-port": { on: () => !win.busy && win.incoming !== null && win.incoming.available, run: () => { win.setPage("ports"); portSheet.openNew(); } },
        "modes": { on: () => true, run: () => modesSheet.open() },
        "settings": { on: () => true, run: () => Fili.openSettings() },
        "refresh": { on: () => true, run: () => douane.reload() },
        "close-details": { on: () => win.selectedProgram !== "", run: () => win.select("") },
        "toggle-sidebar": { on: () => true, run: () => sideState.toggle() },
        "toggle-header": { on: () => true, run: () => win.showHeader = !win.showHeader },
        "toggle-footer": { on: () => true, run: () => win.showFooter = !win.showFooter },
        "attention": { on: () => true, run: () => win.attend("") },
        "attention-clear": { on: () => win.attentionText !== "", run: () => win.attentionText = "" },
        "debug": { on: () => true, run: () => debug.open = !debug.open },
        "toggle-window-buttons": { on: () => true, run: () => { win.windowButtons = !win.windowButtons; Fili.setWindowButtons(win.windowButtons); } },
        "window-actions": { on: () => win.windowButtons, run: () => windowPanel.visible ? windowPanel.close() : windowPanel.open() },
        "close": { on: () => true, run: () => win.quit() }
    })
    function runAction(name, arg) {
        const a = actions[name];
        if (!a)
            return { ok: false, error: "unknown action: " + name + " (fili-firewall ctl actions lists them)" };
        if (!a.on())
            return { ok: false, error: "action disabled now: " + name };
        a.run(arg || "");
        return { ok: true };
    }
    Connections {
        target: Fili
        function onCommand(id, verb, arg) {
            let answer;
            if (verb === "action") {
                const parts = arg.split(" ");
                answer = win.runAction(parts[0], parts.slice(1).join(" "));
            } else if (verb === "actions")
                answer = { ok: true, actions: Object.keys(win.actions).map(n => ({ name: n, enabled: win.actions[n].on() })) };
            else if (verb === "state")
                answer = { ok: true, page: win.page, mode: win.mode, selected: win.selectedProgram, busy: win.busy, loaded: douane.loaded, rules: win.rules.length, refused: win.refusals.length };
            else
                answer = { ok: false, error: "unknown command: " + verb };
            Fili.reply(id, JSON.stringify(answer));
        }
    }

    // ---- Shortcuts -----------------------------------------------------------------------------------------------
    readonly property bool sheetOpen: about.visible || windowPanel.visible || confirm.visible || addSheet.visible || portSheet.visible || modesSheet.visible
    Shortcut { sequence: "Ctrl+W"; onActivated: win.quit() }
    Shortcut { sequence: "Ctrl+Q"; onActivated: win.quit() }
    Shortcut { sequence: "Ctrl+1"; onActivated: win.runAction("programs") }
    Shortcut { sequence: "Ctrl+2"; onActivated: win.runAction("refused") }
    Shortcut { sequence: "Ctrl+3"; onActivated: win.runAction("ports") }
    Shortcut { sequence: "Ctrl+N"; enabled: !win.sheetOpen; onActivated: win.runAction("new-rule") }
    Shortcut { sequence: "Delete"; enabled: !win.sheetOpen && !details.typing; onActivated: win.runAction("delete-rule") }
    Shortcut { sequence: "Ctrl+R"; onActivated: win.runAction("refresh") }
    Shortcut { sequence: "F5"; onActivated: win.runAction("refresh") }
    Shortcut { sequence: "Escape"; enabled: !win.sheetOpen; onActivated: win.runAction("close-details") }
    Shortcut { sequence: "Ctrl+B"; onActivated: win.runAction("toggle-sidebar") }
    Shortcut { sequence: "Ctrl+Shift+L"; onActivated: win.runAction("debug") }
    Shortcut { sequence: "Ctrl+Shift+W"; enabled: win.windowButtons; onActivated: win.runAction("window-actions") }

    // Everything that is drawn sits in one item, so that a picture of the window can be taken (--shot)
    Item {
        id: scene
        anchors.fill: parent
        Rectangle { anchors.fill: parent; color: FiliTheme.background; z: -1 }

        // ---- Header ---------------------------------------------------------------------------------------------------
        Rectangle {
            id: toolbar
            width: parent.width
            height: win.showHeader ? FiliTheme.toolbarHeight : 0
            visible: win.showHeader
            color: win.attending ? FiliTheme.accentColor : FiliTheme.background
            MouseArea { anchors.fill: parent; z: -1; enabled: win.attending; onClicked: win.attentionText = "" }
            Rectangle { anchors.bottom: parent.bottom; width: parent.width; height: FiliTheme.borderWidth; color: FiliTheme.divider }
            FiliSidebarToggle {
                id: sidebarButton
                side: sideState
                accented: win.attending
                ink: win.onAccent
                anchors { left: parent.left; leftMargin: FiliTheme.space3; verticalCenter: parent.verticalCenter }
            }
            Column {
                anchors { left: sidebarButton.right; leftMargin: FiliTheme.space3; right: addButton.left; rightMargin: FiliTheme.space3; verticalCenter: parent.verticalCenter }
                Text {
                    width: parent.width
                    elide: Text.ElideRight
                    textFormat: Text.PlainText
                    text: win.heading
                    font.family: FiliTheme.font
                    font.pixelSize: FiliTheme.sizeList
                    font.weight: FiliTheme.weightAccent
                    color: win.attending ? win.onAccent : FiliTheme.text
                }
                Text {
                    width: parent.width
                    elide: Text.ElideRight
                    text: win.summary()
                    font.family: FiliTheme.font
                    font.pixelSize: FiliTheme.sizeSmall
                    color: win.attending ? win.onAccent : FiliTheme.textSecondary
                }
            }
            Rectangle {
                id: closeButton
                visible: win.windowButtons
                anchors { right: parent.right; rightMargin: (toolbar.height - height) / 2; verticalCenter: parent.verticalCenter }
                width: 28
                height: 24
                radius: FiliTheme.radiusControl
                color: closeArea.pressed ? FiliTheme.danger : closeArea.containsMouse ? FiliTheme.alpha(FiliTheme.danger, 0.75) : "transparent"
                WindowGlyph { anchors.centerIn: parent; kind: "close"; width: 16; height: 16; color: closeArea.containsMouse ? "#ffffff" : win.attending ? win.onAccent : FiliTheme.text }
                MouseArea { id: closeArea; anchors.fill: parent; hoverEnabled: true; onClicked: win.quit() }
                Accessible.role: Accessible.Button
                Accessible.name: Fili.tr("Close window")
            }
            FiliWindowButton {
                id: windowButton
                visible: win.windowButtons
                panel: windowPanel
                anchors { right: closeButton.left; rightMargin: FiliTheme.space1; verticalCenter: parent.verticalCenter }
                ink: win.attending ? win.onAccent : FiliTheme.text
                hoverColor: win.attending ? win.tintHover : FiliTheme.hoverFill
            }
            FiliLiaButton {
                id: liaButton
                visible: Fili.liaAvailable()
                anchors { right: windowButton.visible ? windowButton.left : parent.right; rightMargin: windowButton.visible ? FiliTheme.space1 : FiliTheme.margin; verticalCenter: parent.verticalCenter }
                ink: win.attending ? win.onAccent : FiliTheme.text
            }
            FiliIconButton {
                id: refreshButton
                anchors { right: liaButton.visible ? liaButton.left : windowButton.visible ? windowButton.left : parent.right; rightMargin: liaButton.visible || windowButton.visible ? FiliTheme.space3 : FiliTheme.margin; verticalCenter: parent.verticalCenter }
                name: "refresh"
                tip: Fili.tr("Read again")
                hint: "Ctrl+R"
                ink: win.attending ? win.onAccent : FiliTheme.text
                onClicked: win.runAction("refresh")
            }
            FiliIconButton {
                id: addButton
                anchors { right: refreshButton.left; rightMargin: FiliTheme.space1; verticalCenter: parent.verticalCenter }
                name: "plus"
                tip: win.page === "ports" ? Fili.tr("Open a port…") : Fili.tr("New rule…")
                hint: "Ctrl+N"
                enabledState: !win.busy && (win.page !== "ports" || (win.incoming !== null && win.incoming.available))
                ink: win.attending ? win.onAccent : FiliTheme.text
                onClicked: win.runAction("new-rule")
            }
        }

        // ---- Sidebar --------------------------------------------------------------------------------------------------
        component PageRow: FiliSidebarRow {
            required property string pageId
            readonly property var entry: win.pages.find(p => p.id === pageId)
            width: parent.width
            label: entry.label
            iconName: entry.icon
            selected: win.page === pageId
            onClicked: win.setPage(pageId)
        }
        FiliSidebar {
            id: side
            anchors { top: toolbar.bottom; bottom: debug.top; left: parent.left }
            folded: sideState.folded
            FiliSidebarSection {
                width: parent.width
                title: Fili.tr("Outgoing")
                PageRow { pageId: "programs"; count: win.rules.length > 0 ? String(win.rules.length) : "" }
                PageRow { pageId: "refused"; count: win.undecided.length > 0 ? String(win.undecided.length) : "" }
            }
            FiliSidebarSection {
                width: parent.width
                title: Fili.tr("Incoming")
                PageRow { pageId: "ports"; count: win.incoming && win.incoming.available ? String(win.incoming.ports.length) : "" }
            }
        }

        // ---- Pages ----------------------------------------------------------------------------------------------------
        Item {
            id: pane
            anchors { top: toolbar.bottom; bottom: debug.top; left: side.right; right: details.visible ? details.left : parent.right }
            ProgramsPage { anchors.fill: parent; win: win; visible: win.page === "programs" }
            RefusedPage { anchors.fill: parent; win: win; visible: win.page === "refused" }
            PortsPage { anchors.fill: parent; win: win; visible: win.page === "ports" }
        }
        RulePanel {
            id: details
            visible: win.detailsShown
            anchors { top: toolbar.bottom; bottom: debug.top; right: parent.right }
            width: Math.min(340, Math.max(260, win.width * 0.3))
            win: win
        }

        FiliDebugPanel {
            id: debug
            anchors { bottom: statusbar.top; left: parent.left; right: parent.right }
        }

        // ---- Footer: the state of the engine or the last change, the mode on the right ----------------------------------
        Rectangle {
            id: statusbar
            anchors.bottom: parent.bottom
            width: parent.width
            height: win.footerShown ? FiliTheme.statusHeight : 0
            visible: win.footerShown
            color: win.attending ? FiliTheme.accentColor : FiliTheme.backgroundDeep
            Rectangle { width: parent.width; height: FiliTheme.borderWidth; color: FiliTheme.divider }
            MouseArea { anchors.fill: parent; enabled: win.attending; onClicked: win.attentionText = "" }
            FiliSpinner {
                id: spinner
                size: 16
                visible: win.busy
                anchors { left: parent.left; leftMargin: FiliTheme.margin; verticalCenter: parent.verticalCenter }
            }
            Rectangle {
                id: engineDot
                visible: !spinner.visible && !win.attending
                width: 8
                height: 8
                radius: 4
                color: douane.loaded ? FiliTheme.success : FiliTheme.warning
                anchors { left: parent.left; leftMargin: FiliTheme.margin; verticalCenter: parent.verticalCenter }
            }
            Text {
                anchors { left: spinner.visible ? spinner.right : engineDot.visible ? engineDot.right : parent.left; leftMargin: spinner.visible || engineDot.visible ? FiliTheme.space2 : FiliTheme.margin; right: modeButton.left; rightMargin: FiliTheme.space3; verticalCenter: parent.verticalCenter }
                elide: Text.ElideRight
                text: win.attending ? win.attentionText : win.footerText()
                font.family: FiliTheme.font
                font.pixelSize: FiliTheme.sizeSmall
                font.weight: win.attending || (win.result && !win.result.ok) ? FiliTheme.weightAccent : Font.Normal
                color: win.attending ? win.onAccent : win.result && !win.result.ok && win.result.said !== "" ? FiliTheme.danger : FiliTheme.textSecondary
            }
            // The mode, a click shows the three
            Rectangle {
                id: modeButton
                anchors { right: parent.right; rightMargin: FiliTheme.space3; verticalCenter: parent.verticalCenter }
                width: modeText.implicitWidth + 2 * FiliTheme.space2
                height: 22
                radius: FiliTheme.radiusControl
                color: modeArea.containsMouse ? (win.attending ? win.tintHover : FiliTheme.hoverFill) : "transparent"
                Text {
                    id: modeText
                    anchors.centerIn: parent
                    text: win.modeLabel(win.mode)
                    font.family: FiliTheme.font
                    font.pixelSize: FiliTheme.sizeSmall
                    color: win.attending ? win.onAccent : FiliTheme.textSecondary
                }
                MouseArea { id: modeArea; anchors.fill: parent; hoverEnabled: true; onClicked: win.runAction("modes") }
                Accessible.role: Accessible.Button
                Accessible.name: modeText.text
            }
        }

        // ---- Sheets ---------------------------------------------------------------------------------------------------
        AddSheet { id: addSheet; win: win }
        PortSheet { id: portSheet; win: win }
        ModesSheet { id: modesSheet; win: win }
        FiliDialog {
            id: confirm
            title: win.asking ? win.asking.title : ""
            confirmLabel: win.asking ? win.asking.label : ""
            cancelLabel: Fili.tr("Cancel")
            onAccepted: { const a = win.asking; win.asking = null; if (a) win.run(a.title, a.tool, a.args); }
            onRejected: win.asking = null
            Text {
                width: parent.width
                wrapMode: Text.Wrap
                text: win.asking ? win.asking.text : ""
                visible: text !== ""
                font.family: FiliTheme.font
                font.pixelSize: FiliTheme.size
                color: FiliTheme.text
            }
        }
        FiliWindowPanel {
            id: windowPanel
            anchorRight: width - (toolbar.height - closeButton.height) / 2
            anchorTop: toolbar.height + 1
        }
        FiliAboutCard {
            id: about
            appName: "Douane"
            tagline: Fili.tr("What each program may send to the network: everywhere, the local network only, or nothing")
            iconSource: "qrc:/qt/qml/Fili/Firewall/icons/fili-firewall.svg"
        }
        FiliTooltip { id: tooltip }
    }
}
