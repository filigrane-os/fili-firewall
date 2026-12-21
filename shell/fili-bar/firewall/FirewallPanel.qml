// fili-panel firewall (Douane): the switch (on, or off until turned on again; root through pkexec: turning off asks an
// administrator, turning on does not), the state and the mode, the programs refused today, then the button that opens
// the application. Read when the panel opens (`fili-firewall-engine status --json`, `refusals --days 1 --json`) and
// again after the switch.
import QtQuick
import QtQuick.Layouts
import Quickshell.Io
import qs.bar
import qs.controls
import qs

ColumnLayout {
    id: view
    spacing: FiliTheme.space1
    // Rows shown; the rest is counted on a line and listed by the application (Refused)
    readonly property int shown: 5
    property var status: null
    property var refused: []
    // "on" or "off" while the switch waits for root, else ""
    property string switching: ""
    property string error: ""

    function refresh() {
        readStatus.running = true;
        readRefused.running = true;
    }
    function modeName(m) {
        return m === "light" ? FiliI18n.tr("Light mode") : m === "medium" ? FiliI18n.tr("Medium mode") : m === "strict" ? FiliI18n.tr("Strict mode") : "";
    }
    function summary() {
        if (switching === "off")
            return FiliI18n.tr("Turning off…");
        if (switching === "on")
            return FiliI18n.tr("Turning on…");
        if (!status)
            return FiliI18n.tr("The engine of Douane is not installed");
        if (status.loaded)
            return FiliI18n.tr("Filtering outgoing connections") + " · " + modeName(status.mode);
        return status.off ? FiliI18n.tr("Off: every program reaches the network") : FiliI18n.tr("Not in the kernel: nothing is filtered");
    }
    function turn(on) {
        if (switching !== "")
            return;
        switching = on ? "on" : "off";
        error = "";
        toggle.command = ["fili-firewall-engine", switching];
        toggle.running = true;
    }
    function openApp() {
        FiliPanel.close();
        FiliTheme.run("fili-firewall-window");
    }

    Process {
        id: readStatus
        running: true
        command: ["fili-firewall-engine", "status", "--json"]
        stdout: StdioCollector {
            onStreamFinished: {
                try {
                    view.status = JSON.parse(text);
                } catch (e) {
                }
            }
        }
    }
    // The last day with refusals; today's only when today has some (the first row is checked against the counts)
    Process {
        id: readRefused
        running: true
        command: ["sh", "-c", "d=$(date +%F); f=\"${XDG_STATE_HOME:-$HOME/.local/state}/filigrane/fili-firewall/refusals.tsv\"; "
                 + "if grep -q \"^$d\t\" \"$f\" 2>/dev/null; then fili-firewall-engine refusals --days 1 --json; else echo '[]'; fi"]
        stdout: StdioCollector {
            onStreamFinished: {
                try {
                    view.refused = JSON.parse(text);
                } catch (e) {
                    view.refused = [];
                }
            }
        }
    }
    Process {
        id: toggle
        stderr: StdioCollector {
            id: toggleErr
        }
        onExited: code => {
            // Cancelled or refused by polkit: the engine says "not authorised"
            if (code !== 0)
                view.error = toggleErr.text.replace(/^fili-firewall: /, "").trim() || FiliI18n.tr("The change was not applied");
            view.switching = "";
            view.refresh();
        }
    }

    component Note: Text {
        Layout.fillWidth: true
        Layout.leftMargin: FiliTheme.space2
        Layout.rightMargin: FiliTheme.space2
        wrapMode: Text.Wrap
        color: FiliTheme.ardoise
        font { family: FiliTheme.font; pixelSize: FiliTheme.sizeList }
    }

    RowLayout {
        Layout.fillWidth: true
        Layout.leftMargin: FiliTheme.space2
        Layout.rightMargin: FiliTheme.space2
        Text {
            text: "Douane"
            color: FiliTheme.voile
            Layout.fillWidth: true
            elide: Text.ElideRight
            font { family: FiliTheme.font; pixelSize: FiliTheme.size; weight: FiliTheme.weightAccent }
        }
        PanelSwitch {
            objectName: "firewall-switch"
            visible: view.status !== null
            checked: view.switching !== "" ? view.switching === "on" : (view.status?.loaded ?? false)
            switchable: view.switching === ""
            onToggled: view.turn(!(view.status?.loaded ?? false))
        }
    }
    Note {
        objectName: "firewall-summary"
        text: view.summary()
        color: view.status && !view.status.loaded && !view.status.off && view.switching === "" ? FiliTheme.sable : FiliTheme.ardoise
    }
    Note {
        visible: view.error !== ""
        text: view.error
        color: FiliTheme.sable
    }

    PanelSection { text: FiliI18n.tr("REFUSED TODAY") }
    Note {
        visible: view.refused.length === 0
        text: FiliI18n.tr("Nothing refused today")
    }
    Repeater {
        model: view.refused.slice(0, view.shown)
        PanelButton {
            required property var modelData
            objectName: "firewall-refused"
            label: modelData.name || modelData.program
            detail: modelData.count === 1 ? FiliI18n.tr("1 time") : FiliI18n.tr("%1 times").replace("%1", modelData.count)
            onClicked: view.openApp()
        }
    }
    Note {
        visible: view.refused.length > view.shown
        text: FiliI18n.tr("and %1 more").replace("%1", view.refused.length - view.shown)
    }
    PanelButton {
        objectName: "firewall-open"
        glyph: "\uDB88\uDC0F"
        label: FiliI18n.tr("Open Douane")
        onClicked: view.openApp()
    }
}
