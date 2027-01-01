// "Ask Lia's opinion…": what Douane hands the assistant (Lia, `fili-ai`) about one program, so that she can say what to do
// with it knowing what Douane knows. A self-contained brief on one line (the assistant takes one line): the program, the
// package that owns it and its repository, the process and its parent, the addresses it tried (only the watcher knows
// them, in memory: Douane never writes an address down), its refusals, the mode and its rule; then the question. Lia
// answers only: the choice stays with the user, on the buttons of the question or in the window. Sent through the
// documented command of the assistant (`fili-ai ask TEXT`, `fili-ai here TEXT`, docs/api.md of Filigrane), only where it
// is installed (`fili-ai-daemon` in PATH): Douane works the same without it.
use crate::{declared, i18n::tr, rules, watch};
use std::{
    env, fs,
    net::IpAddr,
    process::{Command, Stdio},
};

// Kept per program while its question is pending: the distinct addresses, the most tried first once written
pub const MAX_TRIED: usize = 12;
const MAX_COMMAND: usize = 300;

#[derive(Clone, Debug, PartialEq)]
pub struct Tried {
    pub addr: Option<IpAddr>,
    pub port: u16,
    pub times: u32,
}

// One more attempt of a program to an address: counted when already seen, else added while there is room
pub fn note_tried(list: &mut Vec<Tried>, addr: Option<IpAddr>, port: u16) {
    if let Some(t) = list.iter_mut().find(|t| t.addr == addr && t.port == port) {
        t.times = t.times.saturating_add(1);
    } else if list.len() < MAX_TRIED {
        list.push(Tried { addr, port, times: 1 });
    }
}

#[derive(Clone, Debug, PartialEq)]
pub struct Process {
    pub pid: u32,
    pub command: String,
    // pid, program, command line of the process that started it
    pub parent: Option<(u32, String, String)>,
}

#[derive(Clone, Debug, PartialEq)]
pub struct Facts {
    pub path: String,
    pub name: String,
    pub package: String,    // "name-version", "" when no package owns the file
    pub repository: String, // where xbps installed it from, "" when unknown
    pub process: Option<Process>,
    // None: not known here (the window: Douane keeps no address)
    pub tried: Option<Vec<Tried>>,
    pub today: u64,
    pub month: u64,
    pub mode: rules::Mode,
    pub rule: Option<rules::Rule>,
    pub question: bool, // asked from the strict question, else from the window
}

// The assistant is installed: the command of its daemon is in PATH (docs/api.md, "The assistant")
pub fn available() -> bool {
    env::var_os("PATH").is_some_and(|p| env::split_paths(&p).any(|d| d.join("fili-ai-daemon").is_file()))
}

// Hands the brief to Lia: `here` (from the window: a session scoped to Douane, the focused application) or `ask` (from the
// question: a new session). One argument, never through a shell; a thread waits for the child
pub fn ask(text: &str, here: bool) {
    let verb = if here { "here" } else { "ask" };
    if let Ok(mut child) =
        Command::new("fili-ai").args([verb, text]).stdin(Stdio::null()).stdout(Stdio::null()).stderr(Stdio::null()).spawn()
    {
        std::thread::spawn(move || child.wait());
    }
}

fn package_of(path: &str) -> (String, String) {
    let out = |args: &[&str]| {
        Command::new("xbps-query")
            .args(args)
            .stdin(Stdio::null())
            .stderr(Stdio::null())
            .output()
            .map(|o| String::from_utf8_lossy(&o.stdout).into_owned())
            .unwrap_or_default()
    };
    let pkg = out(&["-o", path]).lines().next().and_then(|l| l.split_once(':')).map_or("", |(p, _)| p.trim()).to_string();
    if pkg.is_empty() {
        return (pkg, String::new());
    }
    let repo = out(&["-p", "repository", &pkg]).trim().to_string();
    (pkg, repo)
}

// An argument that may hold a secret (a password, a token, a key): its value is hidden, the one after it too when it is
// a bare option (`--password X`)
fn redact(args: &[String]) -> Vec<String> {
    let secret = |a: &str| {
        let a = a.to_ascii_lowercase();
        ["pass", "token", "secret", "key", "auth", "cookie", "session"].iter().any(|w| a.contains(w))
    };
    let mut out = Vec::new();
    let mut hide_next = false;
    for a in args {
        if hide_next && !a.starts_with('-') {
            out.push("[hidden]".to_string());
            hide_next = false;
            continue;
        }
        hide_next = false;
        match a.split_once('=') {
            Some((k, _)) if secret(k) => out.push(format!("{k}=[hidden]")),
            None if a.starts_with('-') && secret(a) => {
                out.push(a.clone());
                hide_next = true;
            }
            _ => out.push(a.clone()),
        }
    }
    out
}

pub(crate) fn command_of(pid: u32) -> String {
    let raw = fs::read(format!("/proc/{pid}/cmdline")).unwrap_or_default();
    let args: Vec<String> =
        raw.split(|b| *b == 0).filter(|a| !a.is_empty()).map(|a| String::from_utf8_lossy(a).into_owned()).collect();
    let line = redact(&args).join(" ");
    if line.chars().count() > MAX_COMMAND { line.chars().take(MAX_COMMAND).collect::<String>() + "…" } else { line }
}

fn exe_of(pid: u32) -> Option<String> {
    fs::read_link(format!("/proc/{pid}/exe")).ok().map(|p| p.to_string_lossy().trim_end_matches(" (deleted)").to_string())
}

fn process(pid: u32) -> Option<Process> {
    let stat = fs::read_to_string(format!("/proc/{pid}/stat")).ok()?;
    let parent_pid: u32 = stat.rsplit_once(')')?.1.split_whitespace().nth(1)?.parse().ok()?;
    let parent = (parent_pid > 1).then(|| {
        let comm = fs::read_to_string(format!("/proc/{parent_pid}/comm")).unwrap_or_default().trim().to_string();
        (parent_pid, exe_of(parent_pid).unwrap_or(comm), command_of(parent_pid))
    });
    Some(Process { pid, command: command_of(pid), parent })
}

// A running process of this program (the given one when it still runs it), None when none of the user's runs it
fn find_process(path: &str, pid: Option<u32>) -> Option<u32> {
    let real = fs::canonicalize(path).map_or_else(|_| path.to_string(), |p| p.to_string_lossy().into_owned());
    let same = |pid: u32| exe_of(pid).is_some_and(|e| e == path || e == real);
    if let Some(pid) = pid.filter(|p| same(*p)) {
        return Some(pid);
    }
    fs::read_dir("/proc").ok()?.filter_map(|d| d.ok()?.file_name().to_str()?.parse::<u32>().ok()).find(|p| same(*p))
}

// Everything Douane knows of a program, read now: `pid` the process of the question, `tried` the addresses the watcher saw
pub fn gather(path: &str, name: &str, pid: Option<u32>, tried: Option<Vec<Tried>>, question: bool) -> Facts {
    let (package, repository) = package_of(path);
    let user = fs::read_to_string(watch::user_rules_path()).ok().and_then(|t| rules::parse(&t).ok()).unwrap_or_default();
    let rule = user.apps.get(path).cloned().or_else(|| declared::load().get(path).cloned());
    let counts = watch::read_counts(&watch::state_dir().join("refusals.tsv"));
    let today = watch::today();
    let (mut n_today, mut month) = (0, 0);
    for ((day, prog), n) in &counts {
        if prog == path {
            month += n;
            if *day == today {
                n_today += n;
            }
        }
    }
    Facts {
        path: path.to_string(),
        name: name.to_string(),
        package,
        repository,
        process: find_process(path, pid).and_then(process),
        tried,
        today: n_today,
        month,
        mode: user.mode,
        rule,
        question,
    }
}

pub(crate) fn is_local(a: IpAddr) -> bool {
    match a {
        IpAddr::V4(a) => a.is_loopback() || a.is_private() || a.is_link_local() || a.is_broadcast() || a.is_multicast(),
        IpAddr::V6(a) => {
            a.to_ipv4_mapped().is_some_and(|v4| is_local(IpAddr::V4(v4)))
                || a.is_loopback()
                || a.is_multicast()
                || (a.segments()[0] & 0xfe00) == 0xfc00 // unique local
                || (a.segments()[0] & 0xffc0) == 0xfe80 // link-local
        }
    }
}

pub(crate) fn service(port: u16) -> &'static str {
    match port {
        22 => "SSH",
        25 | 465 | 587 => "SMTP",
        53 => "DNS",
        80 => "HTTP",
        123 => "NTP",
        143 | 993 => "IMAP",
        443 => "HTTPS",
        853 => "DNS over TLS",
        5353 => "mDNS",
        _ => "",
    }
}

fn tried_text(t: &Tried) -> String {
    let at = match t.addr {
        Some(IpAddr::V6(a)) if a.to_ipv4_mapped().is_none() => format!("[{a}]:{}", t.port),
        Some(IpAddr::V6(a)) => format!("{}:{}", a.to_ipv4_mapped().map_or_else(String::new, |v| v.to_string()), t.port),
        Some(a) => format!("{a}:{}", t.port),
        None => tr("port {}", &[&t.port.to_string()]),
    };
    let mut what: Vec<String> = Vec::new();
    if !service(t.port).is_empty() {
        what.push(service(t.port).to_string());
    }
    if let Some(a) = t.addr {
        what.push(if is_local(a) { tr("local network", &[]) } else { tr("Internet", &[]) });
    }
    let times = if t.times == 1 { tr("once", &[]) } else { tr("{} times", &[&t.times.to_string()]) };
    if what.is_empty() { format!("{at}, {times}") } else { format!("{at} ({}), {times}", what.join(", ")) }
}

fn verdict_text(rule: &rules::Rule) -> String {
    match rule.allow {
        rules::Verdict::All => tr("everywhere", &[]),
        rules::Verdict::Sites => tr("only the sites {}", &[&rule.sites.join(", ")]),
        rules::Verdict::Lan => tr("the local network only", &[]),
        rules::Verdict::None => tr("no network at all", &[]),
    }
}

// The brief, one paragraph: the question first, then the facts, then where to read more
pub fn brief(f: &Facts) -> String {
    let mut s: Vec<String> = Vec::new();
    s.push(if f.question {
        tr("Douane, the firewall of Filigrane, asks your opinion: {} wants the network and has no rule. Should it be allowed once (until it quits), always, on the local network only, or refused? Say which and why, in a few sentences.", &[&f.name])
    } else {
        tr("Douane, the firewall of Filigrane, asks your opinion on {}: should it go everywhere, to some sites only, to the local network only, or nowhere? Say which and why, in a few sentences.", &[&f.name])
    });
    s.push(tr("Answer only: do not change the rules of Douane yourself, I choose in Douane.", &[]));
    s.push(tr("Program: {}.", &[&f.path]));
    if f.package.is_empty() {
        s.push(tr("No package of xbps owns this file.", &[]));
        if f.path.starts_with("/home") || f.path.starts_with("/opt") {
            s.push(tr("It lies outside the system folders: installed by hand, or it updates itself.", &[]));
        }
    } else if f.repository.is_empty() {
        s.push(tr("Package {}, installed by xbps.", &[&f.package]));
    } else {
        s.push(tr(
            "Package {}, installed by xbps from {} (xbps checks the signature of the repository).",
            &[&f.package, &f.repository],
        ));
    }
    match &f.process {
        Some(p) => {
            s.push(tr("Process {}: {}.", &[&p.pid.to_string(), &p.command]));
            if let Some((pid, exe, command)) = &p.parent {
                s.push(tr("Started by {} (process {}): {}.", &[exe, &pid.to_string(), command]));
            }
        }
        None => s.push(tr("It does not run now.", &[])),
    }
    match &f.tried {
        Some(t) if !t.is_empty() => {
            let list: Vec<String> = t.iter().map(tried_text).collect();
            s.push(tr("Refused just now: {}. Douane does not tell TCP from UDP.", &[&list.join("; ")]));
        }
        _ => s.push(tr("Douane keeps no address, only counts: the addresses it tried are not known here.", &[])),
    }
    s.push(tr("Refused {} times today, {} times in the last 30 days.", &[&f.today.to_string(), &f.month.to_string()]));
    s.push(match f.mode {
        rules::Mode::Light => tr("Light mode: a program without a rule goes everywhere.", &[]),
        rules::Mode::Medium => tr("Medium mode: a program without a rule goes everywhere, its first connection announced.", &[]),
        rules::Mode::Strict => tr("Strict mode: a program without a rule is refused, and Douane asks.", &[]),
    });
    match &f.rule {
        None => s.push(tr("It has no rule.", &[])),
        Some(r) if r.origin == "package" => s.push(tr("Its application declares: {}.", &[&verdict_text(r)])),
        Some(r) => s.push(tr("Its rule: {}.", &[&verdict_text(r)])),
    }
    if let Some(r) = f.rule.as_ref().filter(|r| !r.note.is_empty()) {
        s.push(tr("Its note: {}.", &[&r.note]));
    }
    if !f.question {
        s.push(tr("To propose a rule, you may open its sheet in the window of Douane for me to confirm: fili-firewall ctl action new-rule {}.", &[&f.path]));
    }
    s.push(tr("More with fili-firewall rule list --json and fili-firewall refusals --json.", &[]));
    s.join(" ").split_whitespace().collect::<Vec<_>>().join(" ")
}

#[cfg(test)]
mod tests {
    use super::*;

    fn facts() -> Facts {
        Facts {
            path: "/usr/bin/curl".into(),
            name: "curl".into(),
            package: "curl-8.24.0_1".into(),
            repository: "https://repo-default.voidlinux.org/current".into(),
            process: Some(Process {
                pid: 4242,
                command: "curl https://example.org".into(),
                parent: Some((4000, "/usr/bin/zsh".into(), "zsh".into())),
            }),
            tried: Some(vec![
                Tried { addr: Some("::ffff:93.184.215.14".parse().unwrap()), port: 443, times: 3 },
                Tried { addr: Some("192.168.1.1".parse().unwrap()), port: 53, times: 1 },
            ]),
            today: 4,
            month: 9,
            mode: rules::Mode::Strict,
            rule: None,
            question: true,
        }
    }

    // The brief of the question holds everything Douane knows, on one line, and tells Lia to answer only
    #[test]
    fn the_brief_of_a_question_says_everything() {
        let b = brief(&facts());
        for part in [
            "curl wants the network",
            "Answer only",
            "/usr/bin/curl",
            "curl-8.24.0_1",
            "repo-default.voidlinux.org",
            "Process 4242: curl https://example.org",
            "Started by /usr/bin/zsh (process 4000)",
            "93.184.215.14:443 (HTTPS, Internet), 3 times",
            "192.168.1.1:53 (DNS, local network), once",
            "Refused 4 times today, 9 times",
            "Strict mode",
            "It has no rule",
        ] {
            assert!(b.contains(part), "missing {part:?} in {b}");
        }
        assert!(!b.contains('\n'));
        assert!(!b.contains("new-rule"), "the question is answered on its buttons, not in the window");
    }

    // From the window: no address is known (none is kept), the rule and its note are told, a rule may be proposed
    #[test]
    fn the_brief_of_the_window_has_no_address() {
        let mut f = facts();
        f.question = false;
        f.tried = None;
        f.process = None;
        f.package = String::new();
        f.path = "/home/me/.local/bin/tool".into();
        f.rule = Some(rules::Rule {
            allow: rules::Verdict::Lan,
            sites: vec![],
            note: "backups to the NAS".into(),
            origin: "written".into(),
            date: String::new(),
        });
        let b = brief(&f);
        for part in [
            "asks your opinion on curl",
            "No package of xbps owns this file",
            "installed by hand",
            "It does not run now",
            "addresses it tried are not known",
            "Its rule: the local network only",
            "Its note: backups to the NAS",
            "new-rule /home/me/.local/bin/tool",
        ] {
            assert!(b.contains(part), "missing {part:?} in {b}");
        }
    }

    #[test]
    fn attempts_are_counted_per_address() {
        let mut l = Vec::new();
        let a: Option<IpAddr> = Some("1.1.1.1".parse().unwrap());
        note_tried(&mut l, a, 443);
        note_tried(&mut l, a, 443);
        note_tried(&mut l, a, 80);
        assert_eq!(l.iter().map(|t| t.times).collect::<Vec<_>>(), [2, 1]);
        for p in 0..40 {
            note_tried(&mut l, None, p);
        }
        assert_eq!(l.len(), MAX_TRIED);
    }

    // A secret on the command line never reaches the assistant
    #[test]
    fn secrets_of_the_command_line_are_hidden() {
        let v = |a: &[&str]| redact(&a.iter().map(|s| (*s).to_string()).collect::<Vec<_>>()).join(" ");
        assert_eq!(v(&["app", "--token=abc", "--password", "hunter2", "-v"]), "app --token=[hidden] --password [hidden] -v");
        assert_eq!(v(&["app", "API_KEY=xyz", "file.txt"]), "app API_KEY=[hidden] file.txt");
    }
}
