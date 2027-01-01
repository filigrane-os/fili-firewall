// The watcher of the user (`fili-firewall-engine watch`, started at login): it waits on the ring buffer of refusals, nothing
// runs in between. For each refusal it adds one to the counts of the day (~/.local/state/filigrane/fili-firewall/refusals.tsv),
// publishes a `fili-event` and says why, with the address refused (shown, never written down): a refused application
// looks broken otherwise, and its own error ("could not connect") does not say who refused it. A process with a terminal
// gets one line there, under the command that failed; the others a notification, one per program and address per hour
// (per day in light mode), one a minute at most per program. The mode decides for the programs without a rule: in medium their first connection is
// announced once (Refuse, Local network only), in strict they are refused and asked, in a window of its own with the facts
// of the connection and what each answer does (`fili-firewall-window --ask`; a notification where it cannot open, the
// cross or Escape decide nothing and the question comes back later, CLOSED_WAIT): Allow once, Deny once, Always allow,
// Local network only, Never, and "Ask Lia's opinion…" where the assistant is installed: it decides nothing, hands Lia
// what Douane knows (opinion.rs) and asks the same question again at once; "Deny once" keeps the program refused and unasked while it runs, nothing written; any other
// answer but "Allow once" becomes a rule of origin "asked" (`fili-firewall-engine rule answer`); no answer asks for a password unless the setting `password ask` is on. It also watches the folders of the programs that have a rule: a package update puts a
// new file (a new inode) in place, and the kernel would no longer recognise the program; the watcher then asks root to read
// the rules again (`refresh`, allowed without a password, it changes nothing but the map).
// Kernel ABI: eBPF instructions, BTF records and bpf attributes have fixed-width fields; descriptors, offsets and
// immediates are stored as the kernel defines them, sign and width reinterpreted on purpose
#![allow(clippy::cast_possible_truncation, clippy::cast_possible_wrap, clippy::cast_sign_loss)]
use crate::{apps, bpf, engine, i18n::tr, ident, opinion, progs, root, rules};
use std::fmt::Write as _;
use std::{
    collections::{BTreeMap, BTreeSet, HashMap},
    env, fs, io,
    net::IpAddr,
    os::unix::io::{AsRawFd, RawFd},
    path::{Path, PathBuf},
    process::{Command, Stdio},
    sync::{Arc, Mutex},
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

pub fn state_dir() -> PathBuf {
    let base = env::var("XDG_STATE_HOME")
        .map_or_else(|_| PathBuf::from(env::var("HOME").unwrap_or_default()).join(".local/state"), PathBuf::from);
    base.join("filigrane/fili-firewall")
}

pub fn today() -> String {
    let secs = SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |d| i64::try_from(d.as_secs()).unwrap_or(i64::MAX));
    let (y, m, d) = crate::sys::local_ymd(secs);
    format!("{y:04}-{m:02}-{d:02}")
}

// ---- counts: "day<TAB>program<TAB>count", the last 30 days ----

pub type Counts = BTreeMap<(String, String), u64>;

pub fn read_counts(path: &Path) -> Counts {
    let mut c = Counts::new();
    for line in fs::read_to_string(path).unwrap_or_default().lines() {
        let f: Vec<&str> = line.split('\t').collect();
        if let [day, prog, n] = f[..]
            && let Ok(n) = n.parse()
        {
            c.insert((day.to_string(), prog.to_string()), n);
        }
    }
    c
}

// The first of the last 30 days with refusals ("" when there are fewer)
fn oldest_kept(c: &Counts) -> &str {
    let mut days: Vec<&String> = c.keys().map(|(d, _)| d).collect();
    days.dedup();
    days.iter().rev().nth(29).map_or("", |d| d.as_str())
}

fn write_counts(path: &Path, c: &Counts) -> io::Result<()> {
    let keep = oldest_kept(c);
    let text = c.iter().filter(|((d, _), _)| d.as_str() >= keep).fold(String::new(), |mut text, ((d, p), n)| {
        let _ = writeln!(text, "{d}\t{p}\t{n}");
        text
    });
    fs::create_dir_all(path.parent().unwrap())?;
    let tmp = path.with_extension("tmp");
    fs::write(&tmp, text)?;
    fs::rename(tmp, path)
}

// ---- what started the interpreters: "day<TAB>interpreter<TAB>application<TAB>count", as long as the counts ----

// An interpreter refused says nothing by itself: the rule to give is the one of the application that started it
pub type Started = BTreeMap<(String, String, String), u64>;

pub fn started_path() -> PathBuf {
    state_dir().join("started.tsv")
}

pub fn read_started(path: &Path) -> Started {
    let mut s = Started::new();
    for line in fs::read_to_string(path).unwrap_or_default().lines() {
        let f: Vec<&str> = line.split('\t').collect();
        if let [day, prog, by, n] = f[..]
            && let Ok(n) = n.parse()
        {
            s.insert((day.to_string(), prog.to_string(), by.to_string()), n);
        }
    }
    s
}

// The days the counts no longer keep are dropped
fn write_started(path: &Path, s: &Started, counts: &Counts) -> io::Result<()> {
    let first = oldest_kept(counts);
    let text = s.iter().filter(|((d, _, _), _)| d.as_str() >= first).fold(String::new(), |mut text, ((d, p, by), n)| {
        let _ = writeln!(text, "{d}\t{p}\t{by}\t{n}");
        text
    });
    fs::create_dir_all(path.parent().unwrap())?;
    let tmp = path.with_extension("tmp");
    fs::write(&tmp, text)?;
    fs::rename(tmp, path)
}

// The applications that started an interpreter, the most refused first
pub fn started_by<'a>(s: &'a Started, program: &str) -> Vec<(&'a str, u64)> {
    let mut per: BTreeMap<&str, u64> = BTreeMap::new();
    for ((_, p, by), n) in s {
        if p == program {
            *per.entry(by).or_insert(0) += n;
        }
    }
    let mut out: Vec<_> = per.into_iter().collect();
    out.sort_by(|a, b| b.1.cmp(&a.1).then(a.0.cmp(b.0)));
    out
}

// ---- the ring buffer, read as the kernel lays it out: a consumer page, then a producer page and the data twice ----

struct Ring {
    fd: std::os::unix::io::OwnedFd,
    consumer: *mut u64,
    producer: *const u64,
    data: *const u8,
    mask: u64,
}

impl Ring {
    fn open() -> io::Result<Ring> {
        let fd = bpf::get(&engine::events_pin(), 0)?;
        // SAFETY: the sizes are those of the ring buffer the engine created; the kernel checks them
        unsafe {
            let page = libc::sysconf(libc::_SC_PAGESIZE) as usize;
            let size = engine::EVENTS_SIZE as usize;
            let c =
                libc::mmap(std::ptr::null_mut(), page, libc::PROT_READ | libc::PROT_WRITE, libc::MAP_SHARED, fd.as_raw_fd(), 0);
            if c == libc::MAP_FAILED {
                return Err(io::Error::last_os_error());
            }
            let p =
                libc::mmap(std::ptr::null_mut(), page + 2 * size, libc::PROT_READ, libc::MAP_SHARED, fd.as_raw_fd(), page as i64);
            if p == libc::MAP_FAILED {
                return Err(io::Error::last_os_error());
            }
            Ok(Ring {
                fd,
                consumer: c.cast::<u64>(),
                producer: p as *const u64,
                data: (p as *const u8).add(page),
                mask: size as u64 - 1,
            })
        }
    }

    // Every complete record since the last call
    fn drain(&mut self) -> Vec<progs::Event> {
        const BUSY: u32 = 1 << 31;
        const DISCARD: u32 = 1 << 30;
        let mut out = Vec::new();
        // SAFETY: positions and records are read from the mapped pages with the ordering the kernel documents
        unsafe {
            let mut cons = std::ptr::read_volatile(self.consumer);
            loop {
                std::sync::atomic::fence(std::sync::atomic::Ordering::Acquire);
                let prod = std::ptr::read_volatile(self.producer);
                if cons >= prod {
                    break;
                }
                let head = self.data.add((cons & self.mask) as usize);
                // The kernel aligns every record header of the ring buffer to 8 bytes
                #[allow(clippy::cast_ptr_alignment)]
                let len = std::ptr::read_volatile(head.cast::<u32>());
                if len & BUSY != 0 {
                    break;
                }
                let n = (len & !(BUSY | DISCARD)) as usize;
                if len & DISCARD == 0 {
                    let rec = std::slice::from_raw_parts(head.add(8), n);
                    out.extend(progs::Event::from_bytes(rec));
                }
                cons += ((n + 8 + 7) & !7) as u64;
                std::sync::atomic::fence(std::sync::atomic::Ordering::Release);
                std::ptr::write_volatile(self.consumer, cons);
            }
        }
        out
    }
}

// ---- who was refused ----

fn program_of(e: &progs::Event) -> String {
    exe_of(e.pid).or_else(|| by_name(e)).unwrap_or_else(|| e.program())
}

fn exe_of(pid: u32) -> Option<String> {
    fs::read_link(format!("/proc/{pid}/exe")).ok().map(|p| p.to_string_lossy().trim_end_matches(" (deleted)").to_string())
}

// The program of an event when /proc does not tell it: it has ended, or it holds capabilities (ping), which hides its
// exe from the user. Its name is looked up in PATH, and kept only if it is the very file the kernel saw
fn by_name(e: &progs::Event) -> Option<String> {
    let name = e.program();
    if name.is_empty() || name.contains('/') {
        return None;
    }
    let path = env::var("PATH").unwrap_or_default();
    path.split(':')
        .filter(|d| d.starts_with('/'))
        .map(|d| format!("{d}/{name}"))
        .find(|p| fs::canonicalize(p).ok().and_then(|p| ident::of(&p).ok()).is_some_and(|id| id.dev == e.dev && id.ino == e.ino))
        .and_then(|p| fs::canonicalize(p).ok())
        .map(|p| p.to_string_lossy().into_owned())
}

pub fn user_rules_path() -> PathBuf {
    let base = env::var("XDG_CONFIG_HOME")
        .map_or_else(|_| PathBuf::from(env::var("HOME").unwrap_or_default()).join(".config"), PathBuf::from);
    base.join("filigrane/fili-firewall.toml")
}

fn mode() -> rules::Mode {
    fs::read_to_string(user_rules_path()).ok().and_then(|t| rules::parse(&t).ok()).map_or(rules::Mode::Light, |r| r.mode)
}

// A child in the background; a thread waits for it, so that none is left a zombie
fn spawn(cmd: &str, args: &[&str]) {
    if let Ok(mut child) = Command::new(cmd).args(args).stdin(Stdio::null()).stdout(Stdio::null()).stderr(Stdio::null()).spawn() {
        std::thread::spawn(move || child.wait());
    }
}

// The program a question is about: the process itself, or the first of its parents that is not an interpreter (a script
// inherits the rule of the application that runs it). None when it already ended
fn program_to_ask(e: &progs::Event) -> Option<String> {
    let mut pid = e.pid;
    for level in 0..progs::DEPTH {
        let exe = match exe_of(pid) {
            Some(exe) => exe,
            None if level == 0 => {
                return by_name(e)
                    .filter(|p| !rules::is_interpreter(p))
                    .map(|p| apps::stable(Path::new(&p)).to_string_lossy().into_owned());
            }
            None => return None,
        };
        if !rules::is_interpreter(&exe) {
            return Some(apps::stable(Path::new(&exe)).to_string_lossy().into_owned());
        }
        let stat = fs::read_to_string(format!("/proc/{pid}/stat")).ok()?;
        // pid (comm) state ppid ...: the name may hold spaces and brackets, the fields start after the last ')'
        pid = stat.rsplit_once(')')?.1.split_whitespace().nth(1)?.parse().ok()?;
    }
    None
}

// What the answers of the strict question leave for a while, nothing written: the programs refused once ("Deny once"), not
// asked again while they run (forgotten when they quit), and the questions closed without an answer (the cross, Escape),
// asked again when the program still tries, later at each close (CLOSED_WAIT); both forgotten when the program quits, the
// closes also when an answer is chosen. For "Ask Lia's opinion…", the addresses each program without a rule tried (in
// memory only, forgotten with the rest: Douane never writes an address down) and its last process
#[derive(Default)]
struct Pending {
    denied: BTreeSet<String>,
    closed: HashMap<String, Closed>,
    tried: HashMap<String, (u32, Vec<opinion::Tried>)>,
}

// The programs whose attempts are kept, at most (the oldest question is not dropped for a new one: a new one waits)
const MAX_TRIED_PROGRAMS: usize = 64;

fn note_attempt(p: &mut Pending, path: &str, pid: u32, addr: Option<IpAddr>, port: u16) {
    if !p.tried.contains_key(path) && p.tried.len() >= MAX_TRIED_PROGRAMS {
        return;
    }
    let entry = p.tried.entry(path.to_string()).or_insert((pid, Vec::new()));
    entry.0 = pid;
    opinion::note_tried(&mut entry.1, addr, port);
}
type Answers = Arc<Mutex<Pending>>;

#[derive(Clone, Copy, Debug, PartialEq)]
struct Closed {
    since: Option<Instant>, // None while the question asked again is open
    times: usize,
}

// The wait after the first close, the second, then every next one
const CLOSED_WAIT: [Duration; 3] = [Duration::from_mins(5), Duration::from_mins(15), Duration::from_hours(1)];

fn closed_wait(times: usize) -> Duration {
    CLOSED_WAIT[times.clamp(1, CLOSED_WAIT.len()) - 1]
}

// A question closed without an answer (the cross, Escape, the bubble dismissed): one more close
fn note_closed(p: &mut Pending, path: &str, now: Instant) {
    let c = p.closed.entry(path.to_string()).or_insert(Closed { since: None, times: 0 });
    c.times += 1;
    c.since = Some(now);
}

// For a refused program without a rule: None when its question may be asked now, Some(false) to stay silent; Some(true)
// when a question closed without an answer is due again (the usual limits then do not hold)
fn question_state(p: &mut Pending, path: &str, now: Instant) -> Option<bool> {
    if p.denied.contains(path) {
        return Some(false);
    }
    let c = p.closed.get_mut(path)?;
    match c.since {
        Some(t) if now.duration_since(t) >= closed_wait(c.times) => {
            c.since = None;
            Some(true)
        }
        _ => Some(false),
    }
}

// One answer of a question: its key (what the watcher does with it), its label, and what it does, said in full (under the
// label in the window; a bubble has no room for it)
#[derive(Clone, Debug, PartialEq)]
struct Choice {
    key: &'static str,
    label: String,
    hint: String,
}

fn choice(key: &'static str, label: String, hint: String) -> Choice {
    Choice { key, label, hint }
}

// What an answer that lets the program out costs when the setting asks for it (`fili-firewall-engine password ask`)
fn with_password(text: String, password: bool) -> String {
    if password { format!("{text} {}", tr("Asks for the administrator password.", &[])) } else { text }
}

fn password_asked() -> bool {
    Path::new(&root::ask_mark_path()).exists()
}

// The answers of the strict question, "Allow once" and "Deny once" first: neither is a rule. "Ask Lia's opinion…" last,
// where the assistant is installed: not an answer, the question comes back at once
fn strict_choices(lia: bool, password: bool) -> Vec<Choice> {
    let mut c = vec![
        choice(
            "once",
            tr("Allow once", &[]),
            with_password(tr("It may connect until it quits; nothing is kept, and Douane asks again next time.", &[]), password),
        ),
        choice(
            "deny",
            tr("Deny once", &[]),
            tr("It stays refused until it quits, without more questions; nothing is kept, and Douane asks again next time.", &[]),
        ),
        choice(
            "all",
            tr("Always allow", &[]),
            with_password(tr("A rule: it may connect anywhere, to the Internet too.", &[]), password),
        ),
        choice(
            "lan",
            tr("Local network only", &[]),
            with_password(tr("A rule: this computer and the local network (printers, NAS), never the Internet.", &[]), password),
        ),
        choice("none", tr("Never", &[]), tr("A rule: every connection refused, with no more questions about it.", &[])),
    ];
    if lia {
        c.push(choice(
            LIA,
            tr("Ask Lia's Opinion…", &[]),
            tr(
                "Lia reads what Douane knows of this program and answers in her window. It decides nothing: you choose here.",
                &[],
            ),
        ));
    }
    c
}

// The key of "Ask Lia's opinion…"; "default" is the click on a bubble, which asks her too where she is offered
const LIA: &str = "lia";

// A question: what it is about, the facts of the connection (label, value) and the answers. `more` is said in a
// notification only: in the window each answer says what it does
#[derive(Clone, Debug, PartialEq)]
struct Question {
    title: String,
    body: String,
    more: String,
    rows: Vec<(String, String)>,
    choices: Vec<Choice>,
}

impl Question {
    fn offers_lia(&self) -> bool {
        self.choices.iter().any(|c| c.key == LIA)
    }

    // What the question becomes once Lia was asked: the same question, without asking her again, and a word that the
    // choice is still to make
    fn after_lia(&self) -> Question {
        Question {
            choices: self.choices.iter().filter(|c| c.key != LIA).cloned().collect(),
            body: format!("{} {}", self.body, tr("Lia gives her opinion in her window; the choice stays yours, here.", &[])),
            ..self.clone()
        }
    }

    // What the window reads (`fili-firewall-window --ask JSON`, qml/AskWindow.qml)
    fn json(&self) -> String {
        let rows: Vec<String> = self.rows.iter().map(|(k, v)| format!("[{},{}]", json_string(k), json_string(v))).collect();
        let choices: Vec<String> = self
            .choices
            .iter()
            .map(|c| {
                format!(
                    "{{\"key\":{},\"label\":{},\"hint\":{}}}",
                    json_string(c.key),
                    json_string(&c.label),
                    json_string(&c.hint)
                )
            })
            .collect();
        format!(
            "{{\"title\":{},\"text\":{},\"rows\":[{}],\"choices\":[{}]}}",
            json_string(&self.title),
            json_string(&self.body),
            rows.join(","),
            choices.join(",")
        )
    }

    // The same as a notification (when the window cannot open): the buttons of a bubble are few (four in the fili-shell),
    // so "Ask Lia's opinion…" is also the click on the bubble, and said
    fn notify_args(&self) -> Vec<String> {
        let mut args: Vec<String> = ["-a", "Douane", "-i", "fili-firewall", "-u", "critical"].map(String::from).to_vec();
        for c in &self.choices {
            args.push("-A".into());
            args.push(format!("{}={}", c.key, c.label));
        }
        let mut body = if self.more.is_empty() { self.body.clone() } else { format!("{} {}", self.body, self.more) };
        if self.offers_lia() {
            args.push("-A".into());
            args.push(format!("default={}", tr("Ask Lia's Opinion…", &[])));
            body = format!("{body} {}", tr("Click the bubble to ask Lia's opinion.", &[]));
        }
        args.push(self.title.clone());
        args.push(body);
        args
    }
}

// What is known of the connection, shown in the window so the answer can be an informed one: the program, its command
// line (cut, the values of secret-looking options hidden), where it went and what that probably is
fn details(e: &progs::Event, path: &str) -> Vec<(String, String)> {
    let mut rows = vec![(tr("Program", &[]), path.to_string())];
    let line = opinion::command_of(e.pid);
    if !line.is_empty() && line != path {
        rows.push((tr("Command", &[]), line));
    }
    let mut value = destination(e.address(), e.port());
    match e.address() {
        Some(a) if a.is_loopback() => value = format!("{value} ({})", tr("this computer", &[])),
        Some(a) if opinion::is_local(a) => value = format!("{value} ({})", tr("local network", &[])),
        Some(_) => value = format!("{value} ({})", tr("Internet", &[])),
        None => {}
    }
    let service = opinion::service(e.port());
    if !service.is_empty() {
        value = format!("{value}, {service}");
    }
    rows.push((tr("Destination", &[]), value));
    rows
}

// Keeps the programs refused once that still run
fn forget_gone(denied: &mut BTreeSet<String>, runs: impl Fn(&str) -> bool) {
    denied.retain(|p| runs(p));
}

// The question in a window of its own: Some(the key chosen), Some("") when closed without an answer (the cross, Escape),
// None when the window could not open (no Qt, no display: the notification then asks)
fn in_window(q: &Question) -> Option<String> {
    let out = Command::new("fili-firewall-window")
        .args(["--ask", &q.json()])
        .stdin(Stdio::null())
        .stderr(Stdio::null())
        .output()
        .ok()?;
    out.status.success().then(|| String::from_utf8_lossy(&out.stdout).trim().to_string())
}

// The question in a notification with buttons: the key of the button, "default" for the click on the bubble ("lia" where
// she is offered), "" when dismissed; None without notify-send
fn in_bubble(q: &Question) -> Option<String> {
    let out = Command::new("notify-send").args(q.notify_args()).stdin(Stdio::null()).stderr(Stdio::null()).output().ok()?;
    let choice = String::from_utf8_lossy(&out.stdout).trim().to_string();
    Some(if choice == "default" && q.offers_lia() { LIA.to_string() } else { choice })
}

// A question, waited for in a thread: the strict one (`question`) in its window, or in a notification where the window
// cannot open; the first connection announced in medium mode always in a notification. The answer chosen (all, lan or none)
// becomes the rule of `path`; "once" allows it while it runs, "deny" keeps it refused and unasked while it runs. A strict
// question closed without an answer (`question`) is asked again after CLOSED_WAIT. "lia" hands Lia the brief of the
// program (`name`), then asks the same question again: the program stays refused meanwhile
fn ask(q: Question, path: &str, name: &str, answers: &Answers, question: bool) {
    let Ok(exe) = env::current_exe() else { return };
    let (path, name) = (path.to_string(), name.to_string());
    let answers = Arc::clone(answers);
    std::thread::spawn(move || {
        let mut q = q;
        let choice = loop {
            let shown = if question { in_window(&q) } else { None };
            let Some(choice) = shown.or_else(|| in_bubble(&q)) else { return };
            if choice != LIA || !q.offers_lia() {
                break choice;
            }
            // Read when asked, so that the attempts made since the question are in it
            let (pid, tried) = answers
                .lock()
                .ok()
                .and_then(|a| a.tried.get(&path).cloned())
                .map_or((None, Vec::new()), |(pid, t)| (Some(pid), t));
            opinion::ask(&opinion::brief(&opinion::gather(&path, &name, pid, Some(tried), true)), false);
            q = q.after_lia();
        };
        let answered = matches!(choice.as_str(), "once" | "deny" | "all" | "lan" | "none");
        if let Ok(mut a) = answers.lock() {
            if answered {
                a.closed.remove(&path);
                a.tried.remove(&path);
            } else if question {
                note_closed(&mut a, &path, Instant::now());
            }
            if choice == "deny" {
                a.denied.insert(path.clone());
            }
        }
        if choice == "once" {
            let _ = Command::new(exe).args(["rule", "once", &path]).stdin(Stdio::null()).status();
        } else if matches!(choice.as_str(), "all" | "lan" | "none") {
            let _ = Command::new(exe).args(["rule", "answer", &path, &choice]).stdin(Stdio::null()).status();
        }
    });
}

fn json_string(s: &str) -> String {
    let mut o = String::from("\"");
    for c in s.chars() {
        match c {
            '"' => o.push_str("\\\""),
            '\\' => o.push_str("\\\\"),
            c if (c as u32) < 0x20 => {
                let _ = write!(o, "\\u{:04x}", c as u32);
            }
            c => o.push(c),
        }
    }
    o.push('"');
    o
}

// Who an event is about: the program, and the one its question is about (program_to_ask)
#[derive(Clone, Debug, PartialEq)]
struct Origin {
    path: String,
    asked: Option<String>,
}

// The processes already identified, with the file the kernel saw. A burst of refusals outlives the process that made it
// (`bundle update` gives up within a moment): what its first event told holds for the next ones
type Known = HashMap<u32, (u32, u64, Origin)>;
const MAX_KNOWN: usize = 256;

fn origin(known: &mut Known, e: &progs::Event) -> Origin {
    let now = Origin { path: program_of(e), asked: program_to_ask(e) };
    if exe_of(e.pid).is_some() {
        if known.len() >= MAX_KNOWN {
            known.clear();
        }
        known.insert(e.pid, (e.dev, e.ino, now.clone()));
        return now;
    }
    match known.get(&e.pid) {
        Some((dev, ino, before)) if (*dev, *ino) == (e.dev, e.ino) => before.clone(),
        _ => now,
    }
}

struct Notifier {
    known: Known,
    last: HashMap<String, Instant>,
    last_to: HashMap<(String, Option<IpAddr>), Instant>,
    told: HashMap<u32, Instant>, // processes told in their terminal
    launchers: Vec<apps::Launcher>,
    // Programs whose first connection was announced (medium), kept across boots: announced.txt, one path per line
    announced: BTreeSet<String>,
    answers: Answers,
}

fn announced_path() -> PathBuf {
    state_dir().join("announced.txt")
}

impl Notifier {
    // A batch of the ring buffer. Every process is identified first: handling an event takes long enough for the next to end
    fn handle(&mut self, events: &[progs::Event], counts: &mut Counts, started: &mut Started) {
        let who: Vec<Option<Origin>> =
            events.iter().map(|e| (e.verdict != progs::ALL).then(|| origin(&mut self.known, e))).collect();
        for (e, who) in events.iter().zip(who) {
            match who {
                None => self.announce(e),
                Some(who) => self.refused(e, who, counts, started),
            }
        }
    }

    // Medium: the first connection of a program without a rule, allowed, said once
    fn announce(&mut self, e: &progs::Event) {
        let Some(path) = program_to_ask(e) else { return };
        if !self.announced.insert(path.clone()) {
            return;
        }
        let text = self.announced.iter().fold(String::new(), |mut text, p| {
            text.push_str(p);
            text.push('\n');
            text
        });
        let _ = fs::create_dir_all(state_dir()).and_then(|()| fs::write(announced_path(), text));
        let name = apps::name_of(&path, &self.launchers);
        let q = Question {
            title: tr("{} used the network for the first time", &[&name]),
            body: tr(
                "It has no rule, so Douane let it through. Refuse it, or keep it to the local network; nothing to do to let it go on.",
                &[],
            ),
            more: String::new(),
            rows: Vec::new(),
            choices: vec![
                choice("none", tr("Refuse", &[]), String::new()),
                choice("lan", tr("Local network only", &[]), String::new()),
            ],
        };
        ask(q, &path, &name, &self.answers, false);
    }

    fn refused(&mut self, e: &progs::Event, who: Origin, counts: &mut Counts, started: &mut Started) {
        let Origin { path, asked: by } = who;
        *counts.entry((today(), path.clone())).or_insert(0) += 1;
        if rules::is_interpreter(&path)
            && let Some(by) = &by
        {
            *started.entry((today(), path.clone(), by.clone())).or_insert(0) += 1;
        }
        let data =
            format!("{{\"program\":{},\"pid\":{},\"family\":{},\"port\":{}}}", json_string(&path), e.pid, e.family, e.port());
        spawn("fili-event", &["emit", "firewall.refused", &data]);
        // Strict, no rule: the program to ask; refused once and still running, or its question closed a moment ago: silent
        let asked = by.filter(|_| e.unruled == progs::UNRULED);
        let mut due = false;
        if let Some(asked) = &asked
            && let Ok(mut a) = self.answers.lock()
        {
            note_attempt(&mut a, asked, e.pid, e.address(), e.port());
            match question_state(&mut a, asked, Instant::now()) {
                Some(false) => return,
                Some(true) => due = true,
                None => {}
            }
        }
        // From a terminal: said there, under the command that failed, and not in a notification
        if e.unruled != progs::UNRULED && self.tell_terminal(e, &path) {
            return;
        }
        let every = if mode() == rules::Mode::Light { Duration::from_hours(24) } else { Duration::from_secs(3600) };
        let to = (path.clone(), e.address());
        if !due
            && (self.last_to.get(&to).is_some_and(|t| t.elapsed() < every)
                || self.last.get(&path).is_some_and(|t| t.elapsed() < Duration::from_secs(60)))
        {
            return;
        }
        // A question is asked once per program
        if !due && e.unruled == progs::UNRULED && self.last.get(&path).is_some_and(|t| t.elapsed() < every) {
            return;
        }
        self.last.insert(path.clone(), Instant::now());
        self.last_to.insert(to, Instant::now());
        // Strict: no rule yet, so a question; the answer is the rule
        if let Some(asked) = asked {
            let name = apps::name_of(&asked, &self.launchers);
            let q = Question {
                title: tr("{} wants the network", &[&name]),
                body: tr("No rule yet, so its connection was refused.", &[]),
                more: tr(
                    "Your answer becomes its rule, but for Allow once and Deny once: they last until it quits, nothing is kept, and Douane asks again next time.",
                    &[],
                ),
                rows: details(e, &asked),
                choices: strict_choices(opinion::available(), password_asked()),
            };
            ask(q, &asked, &name, &self.answers, true);
            return;
        }
        let name = apps::name_of(&path, &self.launchers);
        let body = if e.unruled == progs::UNRULED {
            tr(
                "It has no rule, and strict mode refuses the programs without one. Douane cannot tell which program it is, so it cannot ask.",
                &[],
            )
        } else {
            format!("{} {}", why(e, &sites_of(&path)), tr("Change the rule in Douane, or: fili-firewall rule set {}", &[&path]))
        };
        spawn("notify-send", &["-a", "Douane", "-i", "fili-firewall", &tr("{} was refused the network", &[&name]), &body]);
    }
}

impl Notifier {
    // One line in the controlling terminal of the refused process, once per process; false when it has none (or one
    // that is not the user's)
    fn tell_terminal(&mut self, e: &progs::Event, path: &str) -> bool {
        use std::io::Write;
        use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
        let Some(tty) = terminal_of(e) else { return false };
        self.told.retain(|_, t| t.elapsed() < Duration::from_secs(60));
        if self.told.contains_key(&e.pid) {
            return true;
        }
        let Ok(mut f) = fs::OpenOptions::new().write(true).custom_flags(libc::O_NOCTTY | libc::O_NONBLOCK).open(&tty) else {
            return false;
        };
        if f.metadata().map_or(true, |m| m.uid() != crate::sys::uid()) {
            return false;
        }
        let name = apps::name_of(path, &self.launchers);
        let line = format!(
            "\x1b[33m{}\x1b[0m {} {}\n",
            tr("Douane refused {}:", &[&name]),
            why(e, &sites_of(path)),
            tr("Change the rule in Douane, or: fili-firewall rule set {}", &[path])
        );
        if f.write_all(line.as_bytes()).is_err() {
            return false;
        }
        self.told.insert(e.pid, Instant::now());
        true
    }
}

// The terminal of a process, when it is a pseudo-terminal (majors 136 to 143)
fn terminal_of(e: &progs::Event) -> Option<PathBuf> {
    (136..=143).contains(&e.tty_major).then(|| PathBuf::from(format!("/dev/pts/{}", e.tty_index)))
}

fn sites_of(path: &str) -> String {
    crate::root::read_rules(Path::new(&crate::root::root_rules_path()))
        .ok()
        .and_then(|r| r.apps.get(path).or_else(|| r.declared.get(path)).map(|x| x.sites.join(", ")))
        .unwrap_or_default()
}

// Why a program with a rule was refused, and where it tried to go
fn why(e: &progs::Event, sites: &str) -> String {
    let to = destination(e.address(), e.port());
    match e.verdict {
        progs::LAN => tr("Its rule keeps it to the local network, and {} is on the Internet.", &[&to]),
        progs::SITES if e.port() == 53 => {
            tr("Its rule allows chosen sites only, and {} is not a name server of the system.", &[&to])
        }
        progs::SITES if sites.is_empty() => tr("Its rule allows chosen sites only, and {} is not one of them.", &[&to]),
        progs::SITES => tr("Its rule allows {} only, and {} is not one of their addresses.", &[sites, &to]),
        _ => tr("Its rule refuses every connection; it tried {}.", &[&to]),
    }
}

fn destination(addr: Option<IpAddr>, port: u16) -> String {
    match addr {
        Some(IpAddr::V4(a)) => format!("{a}:{port}"),
        Some(IpAddr::V6(a)) => format!("[{a}]:{port}"),
        None => tr("port {}", &[&port.to_string()]),
    }
}

// ---- package updates ----

const IN_CLOSE_WRITE: u32 = 0x8;
const IN_MOVED_TO: u32 = 0x80;
const IN_CREATE: u32 = 0x100;
const IN_ATTRIB: u32 = 0x4;
const IN_DELETE: u32 = 0x200;

fn root_rules() -> rules::Rules {
    crate::root::read_rules(Path::new(&crate::root::root_rules_path())).unwrap_or_default()
}

// (descriptor of the watch, file name) of every program with a rule or a declaration, plus the rules file of root itself;
// the folder of the declarations is watched whole (name ""): an application installed or removed changes them
fn watch_folders(fd: RawFd, r: &rules::Rules) -> Vec<(i32, String)> {
    let mut out = Vec::new();
    let root = crate::root::root_rules_path();
    let declared = crate::declared::dir();
    if let Ok(c) = std::ffi::CString::new(declared.as_os_str().as_encoded_bytes()) {
        // SAFETY: a valid descriptor and path
        let wd =
            unsafe { libc::inotify_add_watch(fd, c.as_ptr(), IN_CLOSE_WRITE | IN_MOVED_TO | IN_CREATE | IN_ATTRIB | IN_DELETE) };
        if wd >= 0 {
            out.push((wd, String::new()));
        }
    }
    // resolv.conf: the name servers a "sites" rule may ask change with the network
    let resolv = engine::resolv_path();
    let extra = [root.as_str(), resolv.as_str()];
    for path in r.apps.keys().chain(r.declared.keys()).map(String::as_str).chain(extra) {
        let p = Path::new(path);
        let (Some(dir), Some(name)) = (p.parent(), p.file_name()) else { continue };
        let Ok(c) = std::ffi::CString::new(dir.as_os_str().as_encoded_bytes()) else { continue };
        // SAFETY: a valid descriptor and path; the same folder twice returns the same watch
        let wd = unsafe { libc::inotify_add_watch(fd, c.as_ptr(), IN_CLOSE_WRITE | IN_MOVED_TO | IN_CREATE | IN_ATTRIB) };
        if wd >= 0 {
            out.push((wd, name.to_string_lossy().into_owned()));
        }
    }
    out
}

fn refresh_by_root() {
    let _ = crate::root::run_root(&["refresh"], None);
}

const RECHECK: Duration = Duration::from_secs(10);

fn pin_inode() -> Option<u64> {
    use std::os::unix::fs::MetadataExt;
    fs::metadata(engine::events_pin()).ok().map(|m| m.ino())
}

#[allow(clippy::too_many_lines)] // the loop of the watcher: set-up, then one branch per source of events
pub fn run() -> io::Result<()> {
    let mut ring = loop {
        match Ring::open() {
            Ok(r) => break r,
            // The engine is loaded at boot; a watcher started before it, or after an `unload`, waits for it
            Err(_) => std::thread::sleep(Duration::from_secs(30)),
        }
    };
    // SAFETY: plain descriptors, owned by this function until the process ends
    let (ep, ino) =
        unsafe { (libc::epoll_create1(libc::EPOLL_CLOEXEC), libc::inotify_init1(libc::IN_CLOEXEC | libc::IN_NONBLOCK)) };
    if ep < 0 || ino < 0 {
        return Err(io::Error::last_os_error());
    }
    for (fd, tag) in [(ring.fd.as_raw_fd(), 0u64), (ino, 1u64)] {
        let mut ev = libc::epoll_event { events: libc::EPOLLIN as u32, u64: tag };
        // SAFETY: valid descriptors
        if unsafe { libc::epoll_ctl(ep, libc::EPOLL_CTL_ADD, fd, &raw mut ev) } != 0 {
            return Err(io::Error::last_os_error());
        }
    }
    let mut watched = watch_folders(ino, &root_rules());
    let announced = fs::read_to_string(announced_path()).unwrap_or_default().lines().map(String::from).collect();
    let mut notifier = Notifier {
        known: Known::new(),
        last: HashMap::new(),
        last_to: HashMap::new(),
        told: HashMap::new(),
        launchers: apps::launchers(),
        announced,
        answers: Answers::default(),
    };
    let counts_path = state_dir().join("refusals.tsv");
    let mut pending: Option<Instant> = None;
    let mut events = [libc::epoll_event { events: 0, u64: 0 }; 4];
    // The engine may be reloaded (a new version): its ring buffer is then a new one, pinned in place of the old
    let mut ring_pin = pin_inode();
    let mut checked = Instant::now();
    let mut once_dropped: Vec<String> = Vec::new();
    loop {
        if checked.elapsed() >= RECHECK {
            checked = Instant::now();
            // Allowed once: when the program no longer runs (as far as the user's processes show), root drops it
            let once = engine::once_list();
            let gone: Vec<String> = once
                .iter()
                .filter(|p| ident::of(Path::new(p.as_str())).map_or(true, |id| !engine::running(&id)))
                .cloned()
                .collect();
            if gone.iter().any(|p| !once_dropped.contains(p)) {
                refresh_by_root();
            }
            once_dropped = gone;
            // Refused once: forgotten when the program quits, so its next launch is asked again
            if let Ok(mut a) = notifier.answers.lock() {
                let runs = |p: &str| ident::of(Path::new(p)).is_ok_and(|id| engine::running(&id));
                forget_gone(&mut a.denied, runs);
                a.closed.retain(|p, _| runs(p));
                a.tried.retain(|p, _| runs(p));
            }
            let now = pin_inode();
            if now.is_some()
                && now != ring_pin
                && let Ok(new) = Ring::open()
            {
                let mut ev = libc::epoll_event { events: libc::EPOLLIN as u32, u64: 0 };
                // SAFETY: valid descriptors; the old one is removed before it is closed
                unsafe {
                    libc::epoll_ctl(ep, libc::EPOLL_CTL_DEL, ring.fd.as_raw_fd(), std::ptr::null_mut());
                    libc::epoll_ctl(ep, libc::EPOLL_CTL_ADD, new.fd.as_raw_fd(), &raw mut ev);
                }
                ring = new;
                ring_pin = now;
            }
        }
        let wait = pending.map_or(RECHECK.as_millis() as i32, |t| 2000i32.saturating_sub(t.elapsed().as_millis() as i32).max(0));
        let timeout = wait.min(RECHECK.saturating_sub(checked.elapsed()).as_millis() as i32);
        // SAFETY: the buffer holds 4 events
        let n = unsafe { libc::epoll_wait(ep, events.as_mut_ptr(), 4, timeout) };
        if n < 0 {
            let e = io::Error::last_os_error();
            if e.kind() == io::ErrorKind::Interrupted {
                continue;
            }
            return Err(e);
        }
        for ev in &events[..n as usize] {
            if ev.u64 == 0 {
                let refused = ring.drain();
                if !refused.is_empty() {
                    let mut counts = read_counts(&counts_path);
                    let mut started = read_started(&started_path());
                    let before = started.clone();
                    notifier.handle(&refused, &mut counts, &mut started);
                    // Before the counts: the window reads both again when either changes, and counts without what started
                    // them would show for a moment
                    if started != before {
                        let _ = write_started(&started_path(), &started, &counts);
                    }
                    let _ = write_counts(&counts_path, &counts);
                }
            } else {
                let mut buf = [0u8; 4096];
                loop {
                    // SAFETY: reads into the buffer
                    let len = unsafe { libc::read(ino, buf.as_mut_ptr().cast(), buf.len()) };
                    if len <= 0 {
                        break;
                    }
                    let mut at = 0usize;
                    while at + 16 <= len as usize {
                        let wd = i32::from_ne_bytes(buf[at..at + 4].try_into().unwrap());
                        let nlen = u32::from_ne_bytes(buf[at + 12..at + 16].try_into().unwrap()) as usize;
                        let name = String::from_utf8_lossy(&buf[at + 16..at + 16 + nlen]).trim_end_matches('\0').to_string();
                        if watched.iter().any(|(w, n)| *w == wd && (*n == name || n.is_empty())) {
                            pending = Some(Instant::now());
                        }
                        at += 16 + nlen;
                    }
                }
            }
        }
        if pending.is_some_and(|t| t.elapsed() >= Duration::from_secs(2)) {
            pending = None;
            refresh_by_root();
            watched = watch_folders(ino, &root_rules());
            notifier.launchers = apps::launchers();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // "Deny once" comes right after "Allow once", before the answers that become rules; each says what it does, the
    // password only when the setting asks for it, never for "Never"
    #[test]
    fn deny_once_follows_allow_once() {
        let c = strict_choices(false, false);
        let keys: Vec<&str> = c.iter().map(|c| c.key).collect();
        assert_eq!(keys, ["once", "deny", "all", "lan", "none"]);
        assert!(c.iter().all(|c| !c.hint.is_empty() && !c.hint.contains("password")));
        let asked: Vec<&str> =
            strict_choices(false, true).iter().filter(|c| c.hint.contains("password")).map(|c| c.key).collect();
        assert_eq!(asked, ["once", "all", "lan"]);
    }

    // "Ask Lia's opinion…" only where she is installed, last; once asked, the same question comes back without it,
    // saying the choice is still to make
    #[test]
    fn asking_lia_keeps_the_question() {
        let q = Question {
            title: "a wants the network".into(),
            body: "No rule yet.".into(),
            more: String::new(),
            rows: vec![("Program".into(), "/usr/bin/a".into())],
            choices: strict_choices(true, false),
        };
        assert_eq!(q.choices.last().map(|c| (c.key, c.label.as_str())), Some((LIA, "Ask Lia's Opinion…")));
        let again = q.after_lia();
        let keys: Vec<&str> = again.choices.iter().map(|c| c.key).collect();
        assert_eq!(keys, ["once", "deny", "all", "lan", "none"]);
        assert!(again.body.starts_with("No rule yet. ") && again.body.contains("the choice stays yours"));
        assert_eq!((again.title.as_str(), &again.rows), (q.title.as_str(), &q.rows));
        assert!(!again.offers_lia() && !again.after_lia().body.is_empty());
    }

    // The bubble (no window) has all the answers as buttons; Lia also on the click of the bubble, said in its text
    #[test]
    fn bubble_when_no_window() {
        let q = Question {
            title: "t".into(),
            body: "b".into(),
            more: "m".into(),
            rows: Vec::new(),
            choices: strict_choices(true, false),
        };
        let args = q.notify_args();
        let buttons: Vec<&str> =
            args.iter().filter_map(|a| a.split_once('=').map(|(k, _)| k)).filter(|k| !k.contains(' ')).collect();
        assert_eq!(buttons, ["once", "deny", "all", "lan", "none", LIA, "default"]);
        assert!(args.last().is_some_and(|b| b.starts_with("b m ") && b.contains("Click the bubble")));
        let plain = q.after_lia().notify_args();
        assert!(!plain.iter().any(|a| a.starts_with("default=")) && !plain.last().unwrap().contains("Click the bubble"));
    }

    // What the window reads: valid JSON with the facts and, for each answer, its key, label and what it does
    #[test]
    fn window_reads_the_question() {
        let q = Question {
            title: "\"a\" wants".into(),
            body: "line\nnext".into(),
            more: "not in the window".into(),
            rows: vec![("Program".into(), "/usr/bin/a".into())],
            choices: vec![choice("none", tr("Never", &[]), "x".into())],
        };
        assert_eq!(
            q.json(),
            r#"{"title":"\"a\" wants","text":"line\u000anext","rows":[["Program","/usr/bin/a"]],"choices":[{"key":"none","label":"Never","hint":"x"}]}"#
        );
    }

    // The attempts of a pending question are counted per address, for a bounded number of programs, and dropped with it
    #[test]
    fn attempts_kept_for_the_brief() {
        let mut p = Pending::default();
        let a: Option<IpAddr> = Some("9.9.9.9".parse().unwrap());
        note_attempt(&mut p, "/usr/bin/a", 10, a, 443);
        note_attempt(&mut p, "/usr/bin/a", 11, a, 443);
        assert_eq!(p.tried["/usr/bin/a"].0, 11);
        assert_eq!(p.tried["/usr/bin/a"].1[0].times, 2);
        for i in 0..MAX_TRIED_PROGRAMS + 5 {
            note_attempt(&mut p, &format!("/usr/bin/p{i}"), 1, a, 53);
        }
        assert_eq!(p.tried.len(), MAX_TRIED_PROGRAMS);
    }

    // A program refused once is kept while it runs, forgotten when it quits
    #[test]
    fn denied_once_forgotten_when_gone() {
        let mut d: BTreeSet<String> = ["/usr/bin/a", "/usr/bin/b"].map(String::from).into();
        forget_gone(&mut d, |p| p == "/usr/bin/a");
        assert_eq!(d.into_iter().collect::<Vec<_>>(), ["/usr/bin/a"]);
    }

    // Refused once: silent. Closed without an answer: silent, then asked again past the usual limits after 5 min, 15 min,
    // then every hour; silent while that question is open
    #[test]
    fn closed_question_comes_back_later_each_time() {
        let t0 = Instant::now();
        let mut p = Pending::default();
        assert_eq!(question_state(&mut p, "/usr/bin/a", t0), None);
        p.denied.insert("/usr/bin/a".into());
        assert_eq!(question_state(&mut p, "/usr/bin/a", t0), Some(false));
        let b = "/usr/bin/b";
        let mut t = t0;
        for wait in [5, 15, 60, 60] {
            note_closed(&mut p, b, t);
            let due = t + Duration::from_mins(wait);
            assert_eq!(question_state(&mut p, b, t + Duration::from_secs(wait * 60 - 1)), Some(false));
            assert_eq!(question_state(&mut p, b, due), Some(true));
            assert_eq!(question_state(&mut p, b, due + Duration::from_mins(90)), Some(false), "asked, still open");
            t = due + Duration::from_secs(30);
        }
    }

    // A program whose /proc entry cannot be read (ended, or holding capabilities) is found in PATH by its name, only
    // when it is the very file of the event
    #[test]
    fn program_found_by_name() {
        let sh = fs::canonicalize("/bin/sh").unwrap();
        let id = ident::of(&sh).unwrap();
        let mut e = progs::Event { pid: u32::MAX, dev: id.dev, ino: id.ino, ..Default::default() };
        e.comm[..2].copy_from_slice(b"sh");
        assert_eq!(program_of(&e), sh.to_string_lossy());
        e.ino += 1;
        assert_eq!(program_of(&e), "sh");
    }

    // The refusals of a process that ended since its first one are still its own, and never those of another file
    #[test]
    fn a_process_that_ended_is_still_known() {
        let mut known = Known::new();
        let before = Origin { path: "/home/u/ruby/bin/ruby".into(), asked: Some("/usr/bin/make".into()) };
        known.insert(u32::MAX, (7, 42, before.clone()));
        let mut e = progs::Event { pid: u32::MAX, dev: 7, ino: 42, ..Default::default() };
        e.comm[..4].copy_from_slice(b"ruby");
        assert_eq!(origin(&mut known, &e), before);
        e.ino = 43;
        assert_ne!(origin(&mut known, &e), before);
    }

    #[test]
    fn what_started_an_interpreter_is_kept_with_the_counts() {
        let dir = env::temp_dir().join(format!("fili-firewall-started-{}", std::process::id()));
        let path = dir.join("started.tsv");
        let (mut c, mut s) = (Counts::new(), Started::new());
        for d in 1..=40 {
            let day = format!("2026-11-{d:02}");
            c.insert((day.clone(), "/r/ruby".into()), 3);
            s.insert((day.clone(), "/r/ruby".into(), "/usr/bin/make".into()), 1);
            s.insert((day, "/r/ruby".into(), "/usr/bin/foot".into()), 2);
        }
        write_started(&path, &s, &c).unwrap();
        let back = read_started(&path);
        assert_eq!(back.keys().next().unwrap().0, "2026-11-11");
        assert_eq!(started_by(&back, "/r/ruby"), [("/usr/bin/foot", 60), ("/usr/bin/make", 30)]);
        assert!(started_by(&back, "/r/node").is_empty());
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn counts_keep_thirty_days() {
        let dir = env::temp_dir().join(format!("fili-firewall-test-{}", std::process::id()));
        let path = dir.join("refusals.tsv");
        let mut c = Counts::new();
        for d in 1..=40 {
            c.insert((format!("2026-11-{d:02}"), "/usr/bin/curl".into()), d);
        }
        write_counts(&path, &c).unwrap();
        let back = read_counts(&path);
        assert_eq!(back.len(), 30);
        assert_eq!(back.keys().next().unwrap().0, "2026-11-11");
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn refusals_say_why_and_where() {
        let e = |verdict, addr: [u8; 16]| progs::Event { verdict, port: u32::from(443u16.to_be()), addr, ..Default::default() };
        let mut v4 = [0u8; 16];
        v4[10..].copy_from_slice(&[0xff, 0xff, 185, 15, 59, 224]);
        let v6: [u8; 16] = "2001:db8::1".parse::<std::net::Ipv6Addr>().unwrap().octets();
        assert!(why(&e(progs::SITES, v4), "example.org").contains("example.org only, and 185.15.59.224:443 is not"));
        assert!(why(&e(progs::LAN, v6), "").contains("[2001:db8::1]:443 is on the Internet"));
        assert!(why(&e(progs::NONE, [0; 16]), "").contains("port 443"));
    }

    #[test]
    fn only_pseudo_terminals_are_told() {
        let e = |tty_major, tty_index| progs::Event { tty_major, tty_index, ..Default::default() };
        assert_eq!(terminal_of(&e(136, 4)), Some(PathBuf::from("/dev/pts/4")));
        assert_eq!(terminal_of(&e(4, 1)), None); // a console
        assert_eq!(terminal_of(&e(0, 0)), None); // none
    }

    #[test]
    fn strings_are_escaped_for_json() {
        assert_eq!(json_string("a\"b\\c\n"), "\"a\\\"b\\\\c\\u000a\"");
    }
}
