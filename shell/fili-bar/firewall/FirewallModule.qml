// Douane (fili-firewall): a shield. In the drawer while Douane filters and nothing new was refused (tray = "idle" in
// module.toml); in the bar with OFF while it does not filter (in the warning colour when it was not turned off but failed
// to load), or with the number of refusals since the panel was last opened. Click = the panel (switch, today's refusals,
// Open Douane), right click = menu. Nothing polls the engine: the counts of the day (~/.local/state/filigrane/fili-firewall/refusals.tsv,
// written by the watcher at each refusal), the stamp the engine keeps in /run while it is in the kernel and the rules of
// root (their mode) are watched with inotify; `fili-firewall-engine status --json` is read at the start and when one changes.
import QtQuick
import Quickshell
import Quickshell.Io
import qs
import qs.bar

BarModule {
    id: fw
    panel: "firewall"
    panelSource: Qt.resolvedUrl("FirewallPanel.qml")
    anchorItem: item
    // {loaded, off, mode, rules}, null until read (or without the engine)
    property var status: null
    // Refusals of today, from the counts file
    property int total: 0
    // The total when the panel was last opened: what is above it is new (the badge)
    property int seen: -1
    readonly property int fresh: seen < 0 ? 0 : Math.max(0, total - seen)
    readonly property string stateDir: (Quickshell.env("XDG_STATE_HOME") || Quickshell.env("HOME") + "/.local/state") + "/filigrane/fili-firewall"
    readonly property string glyph: "\uDB88\uDC0F"  // shield (Fili Icons)

    function refresh() {
        read.running = true;
    }
    function dayOf(d) {
        return Qt.formatDate(d, "yyyy-MM-dd");
    }
    function parseCounts(text) {
        const day = dayOf(new Date());
        let n = 0;
        for (const line of text.split("\n")) {
            const f = line.split("\t");
            if (f.length !== 3 || f[0] !== day)
                continue;
            n += parseInt(f[2]) || 0;
        }
        total = n;
        // The first reading is the starting point; a new day starts from nothing
        if (seen < 0 || seen > n)
            seen = seen < 0 ? n : 0;
    }
    function markSeen() {
        seen = total;
    }
    Process {
        id: read
        command: ["fili-firewall-engine", "status", "--json"]
        stdout: StdioCollector {
            onStreamFinished: {
                try {
                    fw.status = JSON.parse(text);
                } catch (e) {
                }
            }
        }
    }
    // The panel opened, by a click or from the keyboard: what it shows is no longer new, and the state is read again
    Connections {
        target: FiliPanel
        function onViewChanged() {
            if (FiliPanel.view === fw.panel) {
                fw.markSeen();
                fw.refresh();
            }
        }
    }
    Component.onCompleted: refresh()
    // No counts file yet (nothing ever refused): everything that comes is new
    Timer {
        running: true
        interval: 3000
        onTriggered: if (fw.seen < 0 && !counts.exists) fw.seen = 0
    }
    // A change of state is a file that appears, goes or changes: read the status again, once
    Timer {
        id: settle
        interval: 300
        onTriggered: fw.refresh()
    }
    BarWatched {
        path: "/run/fili-firewall.programs"
        onExistsChanged: settle.restart()
    }
    BarWatched {
        path: "/etc/filigrane/fili-firewall.toml"
        onContentChanged: settle.restart()
    }
    BarWatched {
        id: counts
        path: fw.stateDir + "/refusals.tsv"
        onContentChanged: fw.parseCounts(content)
    }
    // A new day: the counts of yesterday are no longer today's
    Timer {
        running: true
        repeat: true
        interval: 3600000
        onTriggered: fw.parseCounts(counts.content)
    }

    function modeName(m) {
        return m === "light" ? FiliI18n.tr("Light mode") : m === "medium" ? FiliI18n.tr("Medium mode") : m === "strict" ? FiliI18n.tr("Strict mode") : "";
    }
    function stateText() {
        if (!status)
            return FiliI18n.tr("unknown");
        return status.loaded ? FiliI18n.tr("on") : FiliI18n.tr("off");
    }
    readonly property string hint: FiliI18n.tr("click: Douane panel · right click: menu")

    BarRow {
        BarScript {
            id: item
            panelNeedsVisible: true
            objectName: "firewall"
            title: "Douane"
            colors: ({ idle: FiliTheme.barMuted, failed: FiliTheme.barWarn, fresh: FiliTheme.barAccent })
            value: {
                const rows = [[FiliI18n.tr("State"), fw.stateText()]];
                if (fw.status)
                    rows.push([FiliI18n.tr("Mode"), fw.modeName(fw.status.mode)]);
                rows.push([FiliI18n.tr("Refused today"), String(fw.total)]);
                const tip = { title: "Douane", rows: rows, hint: fw.hint };
                if (fw.status && !fw.status.loaded)
                    return { text: fw.glyph + " " + FiliI18n.tr("OFF"), "class": fw.status.off ? "" : "failed", tooltip: tip };
                if (fw.fresh > 0)
                    return { text: fw.glyph + " " + fw.fresh, "class": "fresh", tooltip: tip };
                return { text: fw.glyph, "class": "idle", tooltip: tip };
            }
            hover.onLeftClicked: fw.togglePanel(hover)
            hover.onRightClicked: fw.contextMenu([{ glyph: fw.glyph, text: FiliI18n.tr("Open Douane"), cmd: "fili-firewall-window", app: true },
                                                  fw.status && fw.status.loaded
                                                      ? { glyph: "\uf011", text: FiliI18n.tr("Turn Douane Off…"), cmd: "fili-firewall-engine off" }
                                                      : { glyph: "\uf011", text: FiliI18n.tr("Turn Douane On"), cmd: "fili-firewall-engine on" }], item)
        }
    }
}
