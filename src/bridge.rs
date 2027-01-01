// Objects exposed to QML (module Fili.Firewall): Fili, the environment (live theme, translations, window management, as in
// every fili-* application), and Douane, which reads the rules, the refusals and the incoming settings with the core library
// and changes them only through the programs that check them (`fili-firewall-engine` and the `fili-firewall` of Filigrane),
// so that the window has no power of its own: polkit decides there, as on the command line.
#[cxx_qt::bridge]
pub mod qobject {
    unsafe extern "C++" {
        include!("cxx-qt-lib/qstring.h");
        type QString = cxx_qt_lib::QString;
    }

    extern "RustQt" {
        #[qobject]
        #[qml_element]
        #[qml_singleton]
        #[qproperty(bool, light, READ, NOTIFY = theme_changed)]
        #[qproperty(QString, accent, READ, NOTIFY = theme_changed)]
        // Counts the changes of the settings files (fili-firewall.toml, theme.toml): bindings that read it, and the
        // headless header (Main.qml, onThemeChanged), follow a change made while the window is open
        #[qproperty(i32, settings_rev, cxx_name = "settingsRev", READ, NOTIFY = theme_changed)]
        #[qproperty(bool, key_nav, cxx_name = "keyNav")]
        type Fili = super::FiliRust;

        #[qsignal]
        #[cxx_name = "themeChanged"]
        fn theme_changed(self: Pin<&mut Fili>);
        // Command of `fili-firewall ctl` (the menu of the fili-bar, the assistant): number to reply with, verb, argument
        #[qsignal]
        fn command(self: Pin<&mut Fili>, id: i32, verb: &QString, arg: &QString);
        // Answer to a command (see Main.qml, onCommand)
        #[qinvokable]
        fn reply(self: &Fili, id: i32, answer: &QString);

        #[qinvokable]
        #[cxx_name = "themeJson"]
        fn theme_json(self: &Fili) -> QString;
        #[qinvokable]
        fn tr(self: &Fili, text: &QString) -> QString;
        // The answer of a question (`--ask`): written on standard output, where the watcher reads it
        #[qinvokable]
        fn answer(self: &Fili, key: &QString);
        #[qinvokable]
        #[cxx_name = "windowControl"]
        fn window_control(self: &Fili) -> bool;
        #[qinvokable]
        #[cxx_name = "windowState"]
        fn window_state(self: &Fili) -> QString;
        #[qinvokable]
        fn header(self: &Fili) -> bool;
        #[qinvokable]
        fn footer(self: &Fili) -> bool;
        #[qinvokable]
        fn attention(self: &Fili) -> bool;
        #[qinvokable]
        #[cxx_name = "windowButtons"]
        fn window_buttons(self: &Fili) -> bool;
        #[qinvokable]
        #[cxx_name = "setWindowButtons"]
        fn set_window_buttons(self: &Fili, on: bool);
        #[qinvokable]
        #[cxx_name = "windowAction"]
        fn window_action(self: &Fili, name: &QString) -> bool;
        // Small interface state kept between two launches, value as text, empty when absent
        #[qinvokable]
        #[cxx_name = "uiState"]
        fn ui_state(self: &Fili, key: &QString) -> QString;
        #[qinvokable]
        #[cxx_name = "setUiState"]
        fn set_ui_state(self: &Fili, key: &QString, value: &QString);
        #[qinvokable]
        #[cxx_name = "openSettings"]
        fn open_settings(self: &Fili);
        // About card: rows [[label, value]] as JSON
        #[qinvokable]
        #[cxx_name = "aboutRows"]
        fn about_rows(self: &Fili) -> QString;
        #[qinvokable]
        #[cxx_name = "copyText"]
        fn copy_text(self: &Fili, text: &QString);
        // Debug panel (src/logs.rs): the log entries after number `since` as JSON {"seq": last number, "entries": [[level,
        // text], ...]} (level 0 debug, 1 info, 2 warning, 3 error), the file of the log, a way to empty the panel, the file
        // opened by its application, and "Ask Lia": records an incident and asks Lia to look at it (its id, "" on failure)
        #[qinvokable]
        fn logs(self: &Fili, since: i32) -> QString;
        #[qinvokable]
        #[cxx_name = "logFile"]
        fn log_file(self: &Fili) -> QString;
        #[qinvokable]
        #[cxx_name = "clearLogs"]
        fn clear_logs(self: &Fili);
        #[qinvokable]
        #[cxx_name = "openPath"]
        fn open_path(self: &Fili, path: &QString);
        // "Ask Lia" header button: `fili-ai here` shows the small field of Lia scoped to this application; the button
        // shows only where the assistant (`fili-ai-daemon`) is installed
        #[qinvokable]
        #[cxx_name = "askLia"]
        fn ask_lia(self: &Fili);
        #[qinvokable]
        #[cxx_name = "liaAvailable"]
        fn lia_available(self: &Fili) -> bool;
        #[qinvokable]
        #[cxx_name = "reportProblem"]
        fn report_problem(self: &Fili, text: &QString) -> QString;
    }

    extern "RustQt" {
        #[qobject]
        #[qml_element]
        // The outgoing rules, as JSON: [{program, name, allow, note, origin, date, found, week, last}] (`week`: refusals of the
        // last 7 days, `last`: the last day with one)
        #[qproperty(QString, rules, READ, NOTIFY = changed)]
        // light, medium or strict
        #[qproperty(QString, mode, READ, NOTIFY = changed)]
        // Refusals of the last 30 days per program: [{program, name, count, week, last, days: [[day, n]], allow}]
        #[qproperty(QString, refusals, READ, NOTIFY = changed)]
        // The incoming settings of Filigrane: {available, enabled, presets: {ping, mdns, localsend}, ports: [{proto, port, scope, name}]}
        #[qproperty(QString, incoming, READ, NOTIFY = changed)]
        // The programs are in the kernel; the engine is installed
        #[qproperty(bool, loaded, READ, NOTIFY = changed)]
        #[qproperty(bool, installed, READ, NOTIFY = changed)]
        // Allowing a program asks for the administrator password (`fili-firewall-engine password ask`)
        #[qproperty(bool, ask_password, cxx_name = "askPassword", READ, NOTIFY = changed)]
        // A change is running (it may wait for the password)
        #[qproperty(bool, busy, READ, NOTIFY = busy_changed)]
        type Douane = super::DouaneRust;

        #[qsignal]
        fn changed(self: Pin<&mut Douane>);
        #[qsignal]
        #[cxx_name = "busyChanged"]
        fn busy_changed(self: Pin<&mut Douane>);
        // A change ended: what the program said (the reason when it failed)
        #[qsignal]
        fn finished(self: Pin<&mut Douane>, ok: bool, said: &QString);

        // Reads everything again (in a thread); the files are followed while the window is open
        #[qinvokable]
        fn reload(self: Pin<&mut Douane>);
        // Runs a change: `tool` "engine" (fili-firewall-engine) or "incoming" (fili-firewall), its arguments as a JSON list
        #[qinvokable]
        fn run(self: Pin<&mut Douane>, tool: &QString, args: &QString);
        // What a new rule can be for: the applications of the launcher and the programs running now, as JSON
        // [{name, path, place, icon, app, running, command}]
        #[qinvokable]
        fn candidates(self: &Douane) -> QString;
        // The package that installed a program ("name-version"), "" when none
        #[qinvokable]
        #[cxx_name = "packageOf"]
        fn package_of(self: &Douane, path: &QString) -> QString;
        #[qinvokable]
        #[cxx_name = "isInterpreter"]
        fn is_interpreter(self: &Douane, path: &QString) -> bool;
        // Not a shell, nor an interpreter of the system
        #[qinvokable]
        #[cxx_name = "takesRule"]
        fn takes_rule(self: &Douane, path: &QString) -> bool;
        // "Ask Lia's opinion…" on a program: hands Lia what Douane knows of it (core opinion.rs), in a session scoped to
        // Douane (`fili-ai here TEXT`); offered only where the assistant is installed (Fili.liaAvailable)
        #[qinvokable]
        #[cxx_name = "askOpinion"]
        fn ask_opinion(self: &Douane, path: &QString);
        #[qinvokable]
        #[cxx_name = "publishContext"]
        fn publish_context(self: &Douane, state: &QString);
    }

    impl cxx_qt::Initialize for Fili {}
    impl cxx_qt::Threading for Fili {}
    impl cxx_qt::Threading for Douane {}
    impl cxx_qt::Initialize for Douane {}
}

use std::{
    collections::BTreeMap,
    fs,
    path::{Path, PathBuf},
    pin::Pin,
    process::{Command, Stdio},
};

use cxx_qt::{CxxQtType, Threading};
use cxx_qt_lib::QString;

use crate::{context, i18n, theme, window};
use fili_firewall::{apps, opinion, root, rules, watch};

fn home() -> String {
    std::env::var("HOME").unwrap_or_default()
}

fn state_dir() -> PathBuf {
    PathBuf::from(std::env::var("XDG_STATE_HOME").unwrap_or_else(|_| format!("{}/.local/state", home()))).join("filigrane")
}

fn ui_file() -> PathBuf {
    state_dir().join("fili-firewall").join("ui")
}

// `key=value` lines: reading of a key
fn ui_get(text: &str, key: &str) -> String {
    text.lines().find_map(|l| l.split_once('=').filter(|(k, _)| *k == key).map(|(_, v)| v.trim().to_string())).unwrap_or_default()
}

// The same text with the key set (or removed when the value is empty)
fn ui_set(text: &str, key: &str, value: &str) -> String {
    let clean = |s: &str| s.replace(['\n', '\r'], " ");
    let (key, value) = (clean(key).replace('=', "-"), clean(value));
    let mut lines: Vec<String> =
        text.lines().filter(|l| l.split_once('=').is_none_or(|(k, _)| k != key)).map(String::from).collect();
    if !value.trim().is_empty() {
        lines.push(format!("{key}={}", value.trim()));
    }
    lines.sort();
    if lines.is_empty() { String::new() } else { lines.join("\n") + "\n" }
}

fn ui_store(key: &str, value: &str) {
    let path = ui_file();
    let text = ui_set(&std::fs::read_to_string(&path).unwrap_or_default(), key, value);
    if let Some(dir) = path.parent() {
        let _ = std::fs::create_dir_all(dir);
    }
    let _ = std::fs::write(path, text);
}

// State of fili-theme ("light" or "dark"), like FiliTheme.qml of the fili-shell
fn read_light() -> bool {
    std::fs::read_to_string(state_dir().join("theme")).is_ok_and(|t| t.trim() == "light")
}

fn read_accent() -> String {
    std::fs::read_to_string(state_dir().join("accent")).map_or_else(|_| "default".into(), |t| t.trim().to_string())
}

pub fn args() -> Vec<String> {
    std::env::args().skip(1).collect()
}

/// Waits for changes in a directory (inotify, blocked on read: nothing wakes up while nothing changes) and calls `then`
/// until it returns false.
fn watch_dir(dir: PathBuf, then: impl Fn() -> bool + Send + 'static) {
    std::thread::spawn(move || {
        let _ = std::fs::create_dir_all(&dir);
        let Some(mut events) = crate::sys::inotify(&dir, libc::IN_CLOSE_WRITE | libc::IN_MOVED_TO | libc::IN_CREATE) else {
            return;
        };
        let mut buf = [0u8; 4096];
        while matches!(std::io::Read::read(&mut events, &mut buf), Ok(n) if n > 0) && then() {}
    });
}

#[derive(Default)]
pub struct FiliRust {
    light: bool,
    accent: QString,
    settings_rev: i32,
    key_nav: bool,
}

impl cxx_qt::Initialize for qobject::Fili {
    fn initialize(mut self: Pin<&mut Self>) {
        self.as_mut().rust_mut().light = read_light();
        self.as_mut().rust_mut().accent = QString::from(&read_accent());
        // The settings directory (fili-firewall.toml, theme.toml written by `fili-theme font|header` or by hand)
        let qt = self.qt_thread();
        if let Some(dir) = theme::path().parent() {
            watch_dir(dir.to_path_buf(), move || {
                qt.queue(|mut f| {
                    let rev = f.settings_rev.wrapping_add(1);
                    f.as_mut().rust_mut().settings_rev = rev;
                    f.as_mut().theme_changed();
                })
                .is_ok()
            });
        }
        // The state directory (light or dark, accent)
        let qt = self.qt_thread();
        watch_dir(state_dir(), move || {
            let (light, accent) = (read_light(), read_accent());
            qt.queue(move |mut f| {
                if f.light != light || f.accent.to_string() != accent {
                    f.as_mut().rust_mut().light = light;
                    f.as_mut().rust_mut().accent = QString::from(&accent);
                    f.as_mut().theme_changed();
                }
            })
            .is_ok()
        });
        // Commands from `fili-firewall ctl` (not for a question of the watcher: it is not the window ctl talks to)
        if std::env::args().any(|a| a == "--ask") {
            return;
        }
        let qt = self.qt_thread();
        crate::ctl::serve(move |id, verb, arg| {
            let _ = qt.queue(move |mut f| f.as_mut().command(id, &QString::from(&verb), &QString::from(&arg)));
        });
    }
}

// QML invokables: cxx-qt exposes them as methods of the object, used or not
#[expect(clippy::unused_self)]
impl qobject::Fili {
    pub fn reply(&self, id: i32, answer: &QString) {
        crate::ctl::reply(id, &answer.to_string());
    }

    pub fn theme_json(&self) -> QString {
        QString::from(&theme::theme_json())
    }

    pub fn tr(&self, text: &QString) -> QString {
        QString::from(i18n::tr(&text.to_string()))
    }

    pub fn answer(&self, key: &QString) {
        use std::io::Write;
        let mut out = std::io::stdout();
        let _ = writeln!(out, "{key}");
        let _ = out.flush();
    }

    pub fn window_control(&self) -> bool {
        window::available()
    }

    pub fn window_state(&self) -> QString {
        QString::from(&window::state())
    }

    // Header of the window (toolbar): false = headless (settings and --no-header)
    pub fn header(&self) -> bool {
        theme::window_part("header", &args())
    }

    // Header and footer take the accent colour while the app needs the user (settings, --attention / --no-attention)
    pub fn attention(&self) -> bool {
        theme::window_part("attention", &args())
    }

    // Footer (status bar): false = hidden until it has something to say (settings and --no-footer)
    pub fn footer(&self) -> bool {
        theme::window_part("footer", &args())
    }

    pub fn window_buttons(&self) -> bool {
        ui_get(&std::fs::read_to_string(ui_file()).unwrap_or_default(), "window_buttons") != "0"
    }

    pub fn set_window_buttons(&self, on: bool) {
        ui_store("window_buttons", if on { "1" } else { "0" });
    }

    pub fn window_action(&self, name: &QString) -> bool {
        window::run(&name.to_string())
    }

    pub fn ui_state(&self, key: &QString) -> QString {
        QString::from(&ui_get(&std::fs::read_to_string(ui_file()).unwrap_or_default(), &key.to_string()))
    }

    // Settings…: the user's file (rules, mode, and the [theme] and [window] sections of the window), opened as text
    pub fn open_settings(&self) {
        let path = watch::user_rules_path();
        if !path.exists() {
            let _ = path.parent().map(fs::create_dir_all);
            let _ = fs::write(&path, "mode = \"light\"\n");
        }
        let _ = Command::new("xdg-open").arg(&path).stdin(Stdio::null()).stdout(Stdio::null()).stderr(Stdio::null()).spawn();
    }

    pub fn set_ui_state(&self, key: &QString, value: &QString) {
        ui_store(&key.to_string(), &value.to_string());
    }

    pub fn about_rows(&self) -> QString {
        let version =
            option_env!("FILI_FIREWALL_GIT").map(str::to_string).unwrap_or_else(|| env!("CARGO_PKG_VERSION").to_string());
        let rows = serde_json::json!([
            [i18n::tr("Also known as"), "fili-firewall"],
            [i18n::tr("Part of"), "Filigrane"],
            [i18n::tr("Version"), version],
            [i18n::tr("Rules"), watch::user_rules_path().display().to_string()],
        ]);
        QString::from(&rows.to_string())
    }

    pub fn logs(&self, since: i32) -> QString {
        let (seq, entries) = crate::logs::since(u64::from(since.max(0).unsigned_abs()));
        QString::from(&serde_json::json!({ "seq": seq, "entries": entries }).to_string())
    }

    pub fn log_file(&self) -> QString {
        QString::from(&crate::logs::path().display().to_string())
    }

    pub fn clear_logs(&self) {
        crate::logs::clear();
    }

    pub fn open_path(&self, path: &QString) {
        let _ = std::process::Command::new("xdg-open")
            .arg(path.to_string())
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .spawn();
    }

    pub fn ask_lia(&self) {
        let child = std::process::Command::new("fili-ai")
            .arg("here")
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .spawn();
        if let Ok(mut child) = child {
            std::thread::spawn(move || child.wait());
        }
    }

    pub fn lia_available(&self) -> bool {
        std::env::var_os("PATH").is_some_and(|p| std::env::split_paths(&p).any(|d| d.join("fili-ai-daemon").is_file()))
    }

    pub fn report_problem(&self, text: &QString) -> QString {
        let said = text.to_string();
        let message = if said.trim().is_empty() { "Problem reported from the Debug panel".to_string() } else { said };
        QString::from(&crate::logs::incident("manual", &message, true).unwrap_or_default())
    }

    pub fn copy_text(&self, text: &QString) {
        use std::io::Write;
        if let Ok(mut c) = std::process::Command::new("wl-copy")
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .spawn()
            && let Some(mut stdin) = c.stdin.take()
        {
            let _ = stdin.write_all(text.to_string().as_bytes());
        }
    }
}

// ---- Douane: what the window reads and changes ----------------------------------------------------------------------

// One flag per property the QML binds to
#[allow(clippy::struct_excessive_bools)]
#[derive(Default)]
pub struct DouaneRust {
    rules: QString,
    mode: QString,
    refusals: QString,
    incoming: QString,
    loaded: bool,
    installed: bool,
    ask_password: bool,
    busy: bool,
    // A reload was asked while one ran: once more after it
    reading: bool,
    again: bool,
}

/// The engine: `FILI_FIREWALL_ENGINE`, else next to this program (an installed package, `make run`), else from PATH
fn engine_bin() -> PathBuf {
    if let Some(p) = std::env::var_os("FILI_FIREWALL_ENGINE").filter(|p| !p.is_empty()) {
        return PathBuf::from(p);
    }
    let beside = std::env::current_exe().ok().and_then(|e| Some(e.parent()?.join("fili-firewall-engine")));
    beside
        .filter(|p| p.is_file())
        .or_else(|| apps::which("fili-firewall-engine"))
        .unwrap_or_else(|| "fili-firewall-engine".into())
}

/// The incoming firewall of Filigrane (`fili-firewall`, a script of the distribution); `FILI_FIREWALL_CLI` for the tests
fn incoming_bin() -> Option<PathBuf> {
    match std::env::var_os("FILI_FIREWALL_CLI").filter(|p| !p.is_empty()) {
        Some(p) => Some(PathBuf::from(p)),
        None => apps::which("fili-firewall"),
    }
}

/// The rules in use: the user's file, else the root copy (what the kernel has)
fn current_rules() -> rules::Rules {
    let user = watch::user_rules_path();
    let path = if user.exists() { user } else { std::path::PathBuf::from(root::root_rules_path()) };
    root::read_rules(&path).unwrap_or_default()
}

/// `fili-firewall list`: `enabled on|off`, `NAME on|off` (a preset), `port PROTO:PORT:SCOPE[:NAME]`
pub fn parse_incoming(text: &str, available: bool) -> serde_json::Value {
    let mut enabled = true;
    let mut presets = serde_json::Map::new();
    let mut ports = Vec::new();
    for line in text.lines() {
        let Some((key, value)) = line.split_once(' ') else { continue };
        match key {
            "enabled" => enabled = value == "on",
            "port" => {
                let mut f = value.splitn(4, ':');
                let (proto, port, scope, name) = (f.next(), f.next(), f.next(), f.next().unwrap_or(""));
                if let (Some(proto), Some(port), Some(scope)) = (proto, port, scope) {
                    ports.push(serde_json::json!({ "proto": proto, "port": port, "scope": scope, "name": name }));
                }
            }
            _ => {
                presets.insert(key.to_string(), serde_json::Value::Bool(value == "on"));
            }
        }
    }
    serde_json::json!({ "available": available, "enabled": enabled, "presets": presets, "ports": ports })
}

/// The last `n` days, from today back ("YYYY-MM-DD", oldest first)
fn last_days(today: &str, n: usize) -> Vec<String> {
    let mut out = Vec::new();
    let Some(mut t) = day_to_time(today) else { return out };
    for _ in 0..n {
        out.push(time_to_day(t));
        t -= 86_400;
    }
    out.reverse();
    out
}

fn day_to_time(day: &str) -> Option<i64> {
    let mut f = day.split('-').map(|x| x.parse::<i32>().ok());
    let (y, m, d) = (f.next()??, f.next()??, f.next()??);
    Some(fili_firewall::sys::utc_noon(y, m, d))
}

fn time_to_day(t: i64) -> String {
    let (y, m, d) = fili_firewall::sys::utc_ymd(t);
    format!("{y:04}-{m:02}-{d:02}")
}

/// Per program: refusals in 30 days, in the week, the last day, the days
type Usage<'a> = (u64, u64, &'a str, Vec<(&'a str, u64)>);

/// The path as shown: the home folder is `~`
fn place(path: &str) -> String {
    let home = std::env::var("HOME").unwrap_or_default();
    match path.strip_prefix(home.as_str()) {
        Some(rest) if home.len() > 1 && rest.starts_with('/') => format!("~{rest}"),
        _ => path.to_string(),
    }
}

/// Everything the window shows: (rules, mode, refusals, loaded)
pub fn read_state(
    r: &rules::Rules,
    counts: &watch::Counts,
    started: &watch::Started,
    today: &str,
    launchers: &[apps::Launcher],
) -> (String, String, String) {
    let week = last_days(today, 7);
    let since = week.first().cloned().unwrap_or_default();
    // Per program: total of 30 days, of the week, the last day, the days
    // Borrowed from `counts`: this runs on every refresh of the window
    let mut per: BTreeMap<&str, Usage<'_>> = BTreeMap::new();
    for ((day, prog), n) in counts {
        let e = per.entry(prog.as_str()).or_default();
        e.0 += n;
        if *day >= since {
            e.1 += n;
        }
        if day.as_str() > e.2 {
            e.2 = day.as_str();
        }
        e.3.push((day.as_str(), *n));
    }
    // The user's rules, then what the applications declare for the other programs (origin "package"); borrowed, not
    // copied
    let all: BTreeMap<&str, &rules::Rule> =
        r.declared.iter().filter(|(p, _)| !r.apps.contains_key(*p)).chain(r.apps.iter()).map(|(p, x)| (p.as_str(), x)).collect();
    let rules_json: Vec<serde_json::Value> = all
        .iter()
        .map(|(p, x)| {
            let c = per.get(*p);
            serde_json::json!({
                "program": p,
                "name": apps::name_of(p, launchers),
                "icon": apps::icon_of(p, launchers),
                "place": place(p),
                "allow": x.allow.name(),
                "sites": x.sites,
                "note": x.note,
                "origin": x.origin,
                "date": x.date,
                "found": Path::new(p).exists(),
                "week": c.map_or(0, |c| c.1),
                "last": c.map_or("", |c| c.2),
            })
        })
        .collect();
    let mut refused: Vec<serde_json::Value> = per
        .iter()
        .map(|(p, (count, w, last, days))| {
            // What started an interpreter: the rule to give is theirs
            let by: Vec<serde_json::Value> = watch::started_by(started, p)
                .iter()
                .map(|(b, n)| {
                    serde_json::json!({
                        "program": b,
                        "name": apps::name_of(b, launchers),
                        "icon": apps::icon_of(b, launchers),
                        "place": place(b),
                        "count": n,
                        "found": Path::new(b).exists(),
                        "allow": all.get(*b).map_or("", |x| x.allow.name()),
                    })
                })
                .collect();
            serde_json::json!({
                "interpreter": rules::is_interpreter(p),
                "startedBy": by,
                "program": p,
                "name": apps::name_of(p, launchers),
                "icon": apps::icon_of(p, launchers),
                "place": place(p),
                "count": count,
                "week": w,
                "last": last,
                "days": days,
                "found": p.starts_with('/') && Path::new(p).exists(),
                "allow": all.get(*p).map_or("", |x| x.allow.name()),
            })
        })
        .collect();
    // The most recent first, then the most refused
    refused.sort_by(|a, b| b["last"].as_str().cmp(&a["last"].as_str()).then(b["count"].as_u64().cmp(&a["count"].as_u64())));
    (serde_json::Value::Array(rules_json).to_string(), r.mode.name().to_string(), serde_json::Value::Array(refused).to_string())
}

/// The programs of the user running now (their executable, once each), without the interpreters: a rule for python would
/// be a rule for every script
/// The executable files of the folders of PATH, by name, the first folder winning (as the shell finds them)
pub fn path_commands() -> Vec<(String, String)> {
    path_commands_in(&std::env::var("PATH").unwrap_or_default())
}

fn path_commands_in(path: &str) -> Vec<(String, String)> {
    use std::os::unix::fs::PermissionsExt;
    let mut names: Vec<String> = Vec::new();
    let mut out = Vec::new();
    for dir in path.split(':').filter(|d| d.starts_with('/')) {
        let Ok(entries) = std::fs::read_dir(dir) else { continue };
        for e in entries.flatten() {
            let name = e.file_name().to_string_lossy().into_owned();
            let p = e.path();
            let exec = std::fs::metadata(&p).is_ok_and(|m| m.is_file() && m.permissions().mode() & 0o111 != 0);
            if !exec || names.contains(&name) {
                continue;
            }
            names.push(name.clone());
            out.push((name, p.to_string_lossy().into_owned()));
        }
    }
    out
}

fn running_programs() -> Vec<String> {
    use std::os::unix::fs::MetadataExt;
    let me = fili_firewall::sys::uid();
    let mut out: Vec<String> = Vec::new();
    let Ok(dir) = std::fs::read_dir("/proc") else { return out };
    for e in dir.flatten() {
        let name = e.file_name();
        if !name.to_string_lossy().bytes().all(|b| b.is_ascii_digit()) {
            continue;
        }
        if e.metadata().map(|m| m.uid()).ok() != Some(me) {
            continue;
        }
        let Ok(exe) = std::fs::read_link(e.path().join("exe")) else { continue };
        let p = exe.to_string_lossy().into_owned();
        if p.ends_with(" (deleted)") || rules::check_path(&p).is_err() || rules::is_interpreter(&p) {
            continue;
        }
        if !out.contains(&p) {
            out.push(p);
        }
    }
    out
}

/// A command and what it said: ok, then its last line (the error output first when it failed)
fn run_tool(bin: &Path, args: &[String]) -> (bool, String) {
    let out = Command::new(bin).args(args).stdin(Stdio::null()).output();
    match out {
        Err(e) => (false, format!("{}: {e}", bin.display())),
        Ok(o) => {
            let last =
                |b: &[u8]| String::from_utf8_lossy(b).lines().rev().find(|l| !l.trim().is_empty()).unwrap_or("").to_string();
            let said = if o.status.success() {
                last(&o.stdout)
            } else {
                Some(last(&o.stderr)).filter(|s| !s.is_empty()).unwrap_or_else(|| last(&o.stdout))
            };
            (o.status.success(), said)
        }
    }
}

// QML invokables: cxx-qt exposes them as methods of the object, used or not
#[expect(clippy::unused_self)]
impl qobject::Douane {
    pub fn reload(mut self: Pin<&mut Self>) {
        if self.reading {
            self.as_mut().rust_mut().again = true;
            return;
        }
        self.as_mut().rust_mut().reading = true;
        let qt = self.qt_thread();
        std::thread::spawn(move || {
            let launchers = apps::launchers();
            let r = current_rules();
            let counts = watch::read_counts(&watch::state_dir().join("refusals.tsv"));
            let (rules_json, mode, refusals) =
                read_state(&r, &counts, &watch::read_started(&watch::started_path()), &watch::today(), &launchers);
            let incoming = match incoming_bin() {
                Some(bin) => {
                    let out = Command::new(&bin).arg("list").stdin(Stdio::null()).stderr(Stdio::null()).output();
                    match out {
                        Ok(o) if o.status.success() => parse_incoming(&String::from_utf8_lossy(&o.stdout), true),
                        _ => parse_incoming("", false),
                    }
                }
                None => parse_incoming("", false),
            }
            .to_string();
            let loaded = fili_firewall::engine::loaded();
            let installed = engine_bin().is_file();
            let ask_password = std::path::Path::new(&fili_firewall::root::ask_mark_path()).exists();
            let _ = qt.queue(move |mut d| {
                {
                    let mut m = d.as_mut().rust_mut();
                    m.rules = QString::from(&rules_json);
                    m.mode = QString::from(&mode);
                    m.refusals = QString::from(&refusals);
                    m.incoming = QString::from(&incoming);
                    m.loaded = loaded;
                    m.installed = installed;
                    m.ask_password = ask_password;
                    m.reading = false;
                }
                d.as_mut().changed();
                if std::mem::take(&mut d.as_mut().rust_mut().again) {
                    d.reload();
                }
            });
        });
    }

    pub fn run(mut self: Pin<&mut Self>, tool: &QString, args: &QString) {
        let args: Vec<String> = serde_json::from_str(&args.to_string()).unwrap_or_default();
        let bin = match tool.to_string().as_str() {
            "engine" => Some(engine_bin()),
            "incoming" => incoming_bin(),
            _ => None,
        };
        let Some(bin) = bin.filter(|_| !args.is_empty()) else {
            self.as_mut().finished(false, &QString::from(i18n::tr("Nothing to run")));
            return;
        };
        log::info!("run {} {}", bin.display(), args.join(" "));
        self.as_mut().rust_mut().busy = true;
        self.as_mut().busy_changed();
        let qt = self.qt_thread();
        std::thread::spawn(move || {
            let (ok, said) = run_tool(&bin, &args);
            if !ok {
                log::warn!("{}: {said}", bin.display());
            }
            let _ = qt.queue(move |mut d| {
                d.as_mut().rust_mut().busy = false;
                d.as_mut().busy_changed();
                d.as_mut().finished(ok, &QString::from(&said));
                d.reload();
            });
        });
    }

    pub fn candidates(&self) -> QString {
        let launchers = apps::launchers();
        let mut seen: Vec<String> = Vec::new();
        let mut out = Vec::new();
        let running = running_programs();
        for l in &launchers {
            let p = l.exec.to_string_lossy().into_owned();
            if seen.contains(&p) || rules::is_interpreter(&p) {
                continue;
            }
            seen.push(p.clone());
            out.push(serde_json::json!({
                "name": apps::name_of(&p, &launchers), "path": p, "place": place(&p), "icon": apps::icon_of(&p, &launchers),
                "app": true, "running": running.contains(&p),
            }));
        }
        for p in running {
            if seen.contains(&p) {
                continue;
            }
            seen.push(p.clone());
            out.push(serde_json::json!({
                "name": apps::name_of(&p, &launchers), "path": p, "place": place(&p), "icon": apps::icon_of(&p, &launchers),
                "app": false, "running": true,
            }));
        }
        // The commands of PATH (curl, git…): offered once something is typed, after the rest
        for (name, p) in path_commands() {
            if seen.contains(&p) || rules::is_interpreter(&p) {
                continue;
            }
            seen.push(p.clone());
            out.push(serde_json::json!({
                "name": name, "path": p, "place": place(&p), "icon": "", "app": false, "running": false, "command": true,
            }));
        }
        out.sort_by(|a, b| {
            // The applications of the launcher first, then the programs only seen running, then the commands
            let n = |v: &serde_json::Value| {
                (
                    v["command"].as_bool() == Some(true),
                    v["app"].as_bool() != Some(true),
                    v["name"].as_str().unwrap_or("").to_lowercase(),
                )
            };
            n(a).cmp(&n(b))
        });
        QString::from(&serde_json::Value::Array(out).to_string())
    }

    pub fn package_of(&self, path: &QString) -> QString {
        let out = Command::new("xbps-query").args(["-o", &path.to_string()]).stdin(Stdio::null()).stderr(Stdio::null()).output();
        let text = out.map(|o| String::from_utf8_lossy(&o.stdout).into_owned()).unwrap_or_default();
        QString::from(text.lines().next().and_then(|l| l.split_once(':')).map_or("", |(p, _)| p.trim()))
    }

    pub fn is_interpreter(&self, path: &QString) -> bool {
        rules::is_interpreter(&path.to_string())
    }

    pub fn takes_rule(&self, path: &QString) -> bool {
        rules::takes_rule(&path.to_string())
    }

    pub fn ask_opinion(&self, path: &QString) {
        let path = path.to_string();
        if path.is_empty() || !opinion::available() {
            return;
        }
        // xbps-query and the processes are read away from the interface
        std::thread::spawn(move || {
            let name = apps::name_of(&path, &apps::launchers());
            opinion::ask(&opinion::brief(&opinion::gather(&path, &name, None, None, false)), true);
        });
    }

    pub fn publish_context(&self, state: &QString) {
        context::publish(&state.to_string());
    }
}

impl cxx_qt::Initialize for qobject::Douane {
    fn initialize(self: Pin<&mut Self>) {
        // The rules (fili-firewall.toml), the incoming settings (firewall.toml) and the refusals (state of Douane): a change
        // made anywhere (the command line, Settings, the watcher) shows at once
        let dirs = [
            watch::user_rules_path().parent().map(Path::to_path_buf),
            Some(watch::state_dir()),
            Path::new(&root::root_rules_path()).parent().map(Path::to_path_buf),
        ];
        for dir in dirs.into_iter().flatten() {
            let qt = self.qt_thread();
            if dir.starts_with("/etc") && !dir.is_dir() {
                continue;
            }
            watch_dir(dir, move || qt.queue(qobject::Douane::reload).is_ok());
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn incoming_settings_are_read() {
        let v = parse_incoming("enabled on\nping off\nmdns on\nport tcp:7300:lan:Sidecar: wide\nport udp:5000:any\n", true);
        assert_eq!(v["enabled"], true);
        assert_eq!(v["presets"]["ping"], false);
        assert_eq!(v["presets"]["mdns"], true);
        assert_eq!(v["ports"][0]["name"], "Sidecar: wide");
        assert_eq!(v["ports"][1]["scope"], "any");
        assert_eq!(v["ports"][1]["name"], "");
        assert_eq!(parse_incoming("", false)["available"], false);
    }

    #[test]
    fn days_back_from_today() {
        assert_eq!(last_days("2026-03-02", 3), vec!["2026-02-28", "2026-03-01", "2026-03-02"]);
        assert!(last_days("nonsense", 3).is_empty());
    }

    #[test]
    fn refusals_per_program() {
        let r = rules::parse("[apps.\"/usr/bin/a\"]\nallow = \"none\"\n").unwrap();
        let mut c = watch::Counts::new();
        c.insert(("2026-12-01".into(), "/usr/bin/a".into()), 5);
        c.insert(("2026-12-14".into(), "/usr/bin/a".into()), 2);
        c.insert(("2026-12-15".into(), "/usr/bin/b".into()), 1);
        c.insert(("2026-12-13".into(), "/home/u/ruby".into()), 4);
        let mut s = watch::Started::new();
        s.insert(("2026-12-13".into(), "/home/u/ruby".into(), "/usr/bin/a".into()), 4);
        let (rules_json, mode, refused) = read_state(&r, &c, &s, "2026-12-15", &[]);
        let rules_v: serde_json::Value = serde_json::from_str(&rules_json).unwrap();
        let refused_v: serde_json::Value = serde_json::from_str(&refused).unwrap();
        assert_eq!(mode, "light");
        assert_eq!(rules_v[0]["week"], 2, "only the last 7 days");
        assert_eq!(rules_v[0]["last"], "2026-12-14");
        assert_eq!(refused_v[0]["program"], "/usr/bin/b", "the most recent first");
        assert_eq!(refused_v[0]["allow"], "");
        assert_eq!(refused_v[0]["found"], false);
        assert_eq!(refused_v[0]["place"], "/usr/bin/b");
        assert_eq!(refused_v[1]["count"], 7);
        assert_eq!(refused_v[1]["allow"], "none");
        assert_eq!(refused_v[1]["interpreter"], false);
        assert_eq!(refused_v[2]["interpreter"], true);
        assert_eq!(refused_v[2]["startedBy"][0]["program"], "/usr/bin/a");
        assert_eq!(refused_v[2]["startedBy"][0]["allow"], "none");
    }
    #[test]
    fn commands_come_from_path_first_folder_first() {
        use std::os::unix::fs::PermissionsExt;
        let root = std::env::temp_dir().join(format!("douane-path-{}", std::process::id()));
        let (a, b) = (root.join("a"), root.join("b"));
        for d in [&a, &b] {
            std::fs::create_dir_all(d).unwrap();
        }
        let make = |p: std::path::PathBuf, mode: u32| {
            std::fs::write(&p, "").unwrap();
            std::fs::set_permissions(&p, std::fs::Permissions::from_mode(mode)).unwrap();
        };
        make(a.join("curl"), 0o755);
        make(b.join("curl"), 0o755);
        make(b.join("wget"), 0o755);
        make(b.join("notes.txt"), 0o644);
        let mut found = path_commands_in(&format!("{}:relative:{}", a.display(), b.display()));
        found.sort();
        let _ = std::fs::remove_dir_all(&root);
        assert_eq!(
            found,
            vec![
                ("curl".to_string(), a.join("curl").to_string_lossy().into_owned()),
                ("wget".to_string(), b.join("wget").to_string_lossy().into_owned()),
            ]
        );
    }
}
