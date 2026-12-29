// The rules file, ~/.config/filigrane/fili-firewall.toml (the user's) and /etc/filigrane/fili-firewall.toml (the copy root
// installed and the kernel enforces). A small, strict subset of TOML: anything else is refused, never guessed.
//
//   mode = "light"                       # light, medium or strict
//
//   [apps."/usr/bin/fili-preview"]
//   allow = "none"                       # all, lan (local network only) or none
//   note = "PDF viewer, no reason to go online"
//   origin = "written"                   # written by the user, or "asked" (an answer to a question)
//   date = "2026-12-15"
use std::collections::BTreeMap;
use std::fmt::Write as _;

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Mode {
    Light,
    Medium,
    Strict,
}

impl Mode {
    pub fn parse(s: &str) -> Option<Mode> {
        match s {
            "light" => Some(Mode::Light),
            "medium" => Some(Mode::Medium),
            "strict" => Some(Mode::Strict),
            _ => None,
        }
    }
    pub fn name(self) -> &'static str {
        match self {
            Mode::Light => "light",
            Mode::Medium => "medium",
            Mode::Strict => "strict",
        }
    }
    // What a program without a rule may do: light and medium let it through (medium announces its first connection),
    // strict refuses it and asks (the watcher, watch.rs)
    pub fn default_verdict(self) -> Verdict {
        match self {
            Mode::Light | Mode::Medium => Verdict::All,
            Mode::Strict => Verdict::None,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Verdict {
    All,
    Sites, // the addresses its resolver gave for the names of `Rule::sites` (and loopback, and DNS to the resolvers)
    Lan,
    None,
}

impl Verdict {
    pub fn parse(s: &str) -> Option<Verdict> {
        match s {
            "all" => Some(Verdict::All),
            "sites" => Some(Verdict::Sites),
            "lan" => Some(Verdict::Lan),
            "none" => Some(Verdict::None),
            _ => None,
        }
    }
    pub fn name(self) -> &'static str {
        match self {
            Verdict::All => "all",
            Verdict::Sites => "sites",
            Verdict::Lan => "lan",
            Verdict::None => "none",
        }
    }
    pub fn kernel(self) -> u32 {
        match self {
            Verdict::All => crate::progs::ALL,
            Verdict::Sites => crate::progs::SITES,
            Verdict::Lan => crate::progs::LAN,
            Verdict::None => crate::progs::NONE,
        }
    }
}

#[derive(Clone, Debug, PartialEq)]
pub struct Rule {
    pub allow: Verdict,
    pub sites: Vec<String>, // the names of a "sites" rule, empty for the others
    pub note: String,
    pub origin: String, // "written", "asked", or "package" (declared by the application, declared.rs; never in a file)
    pub date: String,   // YYYY-MM-DD
}

#[derive(Clone, Debug, PartialEq)]
pub struct Rules {
    pub mode: Mode,
    pub apps: BTreeMap<String, Rule>,
    // What the applications declare (declared.rs): below `apps`, never written to a rules file
    pub declared: BTreeMap<String, Rule>,
}

impl Default for Rules {
    fn default() -> Rules {
        Rules { mode: Mode::Light, apps: BTreeMap::new(), declared: BTreeMap::new() }
    }
}

pub const MAX_RULES: usize = 512;
const MAX_NOTE: usize = 200;
pub const MAX_SITES: usize = 32;

// A site: a host name as DNS answers it (letters, digits, hyphens, at least two labels), lowercased. No wildcard: the
// kernel compares whole names
pub fn site(name: &str) -> Result<String, String> {
    let n = name.trim().trim_end_matches('.').to_ascii_lowercase();
    let label = |l: &str| {
        !l.is_empty()
            && l.len() <= 63
            && !l.starts_with('-')
            && !l.ends_with('-')
            && l.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
    };
    if n.len() <= 253 && n.contains('.') && n.split('.').all(label) { Ok(n) } else { Err(format!("not a host name: {name}")) }
}

// A name as DNS writes it (labels after their length, a zero at the end), padded with zeros: the key of the kernel
pub fn wire(name: &str) -> [u8; WIRE] {
    let mut out = [0u8; WIRE];
    let mut at = 0;
    for l in name.split('.') {
        // A label of a checked site: at most 63 bytes (see `site`)
        #[allow(clippy::cast_possible_truncation)]
        let len = l.len() as u8;
        out[at] = len;
        out[at + 1..at + 1 + l.len()].copy_from_slice(l.as_bytes());
        at += 1 + l.len();
    }
    out
}
pub const WIRE: usize = 256;

// ["a", "b"] at the start of `s`, and the rest
fn string_list(s: &str) -> Result<(Vec<String>, &str), String> {
    let mut rest = s.strip_prefix('[').ok_or("[ expected")?.trim_start();
    let mut out = Vec::new();
    loop {
        if let Some(r) = rest.strip_prefix(']') {
            return Ok((out, r));
        }
        let (v, r) = string(rest)?;
        out.push(v);
        rest = r.trim_start();
        if let Some(r) = rest.strip_prefix(',') {
            rest = r.trim_start();
        } else if !rest.starts_with(']') {
            return Err(", or ] expected".into());
        }
    }
}

// A quoted string at the start of `s`: its value and the rest after the closing quote
fn string(s: &str) -> Result<(String, &str), String> {
    let mut chars = s.char_indices();
    if chars.next().map(|(_, c)| c) != Some('"') {
        return Err("a quoted string was expected".into());
    }
    let mut out = String::new();
    while let Some((i, c)) = chars.next() {
        match c {
            '"' => return Ok((out, &s[i + 1..])),
            '\\' => match chars.next().map(|(_, c)| c) {
                Some('"') => out.push('"'),
                Some('\\') => out.push('\\'),
                Some('n') => out.push('\n'),
                Some('t') => out.push('\t'),
                _ => return Err("unknown escape in a string".into()),
            },
            c if c.is_control() => return Err("control character in a string".into()),
            c => out.push(c),
        }
    }
    Err("unterminated string".into())
}

fn quote(s: &str) -> String {
    let mut out = String::from("\"");
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\t' => out.push_str("\\t"),
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

/// The quoted value after `key =`, with nothing but a comment after it
pub fn value(s: &str) -> Result<String, String> {
    let (value, rest) = string(s.trim_start())?;
    end(rest)?;
    Ok(value)
}

// Nothing but a comment (or nothing) may follow a value
fn end(rest: &str) -> Result<(), String> {
    let rest = rest.trim_start();
    if rest.is_empty() || rest.starts_with('#') { Ok(()) } else { Err(format!("unexpected text: {rest}")) }
}

// The sections of the window in the same file (its theme and its settings, as every fili-* application keeps them in
// ~/.config/filigrane/<app>.toml): not rules, skipped here and kept as they are when the rules are written again
fn window_section(line: &str) -> bool {
    ["[theme]", "[theme.", "[window]"].iter().any(|s| line.starts_with(s))
}

/// The window's sections of a rules file, verbatim ("" when none)
pub fn window_sections(text: &str) -> String {
    let mut out = String::new();
    let mut inside = false;
    for raw in text.lines() {
        let line = raw.trim();
        if line.starts_with('[') {
            inside = window_section(line);
        }
        if inside {
            out.push_str(raw);
            out.push('\n');
        }
    }
    out
}

#[allow(clippy::too_many_lines)] // one pass over the lines of the file, a branch per kind of line
pub fn parse(text: &str) -> Result<Rules, String> {
    type Open = (String, Option<Verdict>, String, String, String, Vec<String>);
    let mut rules = Rules::default();
    let mut skipping = false;
    let mut current: Option<Open> = None;
    let close = |rules: &mut Rules, cur: Option<Open>| -> Result<(), String> {
        if let Some((path, allow, note, origin, date, sites)) = cur {
            let allow = allow.ok_or_else(|| format!("{path}: no allow"))?;
            if (allow == Verdict::Sites) == sites.is_empty() {
                return Err(format!("{path}: sites goes with allow = \"sites\", and only with it"));
            }
            let origin = if origin.is_empty() { "written".to_string() } else { origin };
            rules.apps.insert(path, Rule { allow, sites, note, origin, date });
        }
        Ok(())
    };
    for (n, raw) in text.lines().enumerate() {
        let at = |e: String| format!("line {}: {e}", n + 1);
        let line = raw.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        if line.starts_with('[') {
            skipping = window_section(line);
            if skipping {
                close(&mut rules, current.take())?;
                continue;
            }
        } else if skipping {
            continue;
        }
        if let Some(head) = line.strip_prefix("[apps.") {
            let (path, rest) = string(head).map_err(at)?;
            let rest = rest.strip_prefix(']').ok_or_else(|| at("] expected".into()))?;
            end(rest).map_err(at)?;
            check_path(&path).map_err(at)?;
            if rules.apps.contains_key(&path) || current.as_ref().is_some_and(|c| c.0 == path) {
                return Err(at(format!("{path} twice")));
            }
            close(&mut rules, current.take())?;
            current = Some((path, None, String::new(), String::new(), String::new(), Vec::new()));
            continue;
        }
        if line.starts_with('[') {
            return Err(at(format!("unknown section {line}")));
        }
        let (key, value) = line.split_once('=').ok_or_else(|| at("key = \"value\" expected".into()))?;
        if key.trim() == "sites" {
            let c = current.as_mut().ok_or_else(|| at("sites outside a rule".into()))?;
            let (list, rest) = string_list(value.trim_start()).map_err(at)?;
            end(rest).map_err(at)?;
            if list.is_empty() || list.len() > MAX_SITES {
                return Err(at(format!("sites: from 1 to {MAX_SITES} names")));
            }
            for n in list {
                let n = site(&n).map_err(at)?;
                if !c.5.contains(&n) {
                    c.5.push(n);
                }
            }
            continue;
        }
        let (value, rest) = string(value.trim_start()).map_err(at)?;
        end(rest).map_err(at)?;
        match (key.trim(), current.as_mut()) {
            ("mode", None) => {
                rules.mode =
                    Mode::parse(&value).ok_or_else(|| at(format!("mode must be light, medium or strict, not {value}")))?;
            }
            ("allow", Some(c)) => {
                c.1 = Some(
                    Verdict::parse(&value).ok_or_else(|| at(format!("allow must be all, sites, lan or none, not {value}")))?,
                );
            }
            ("note", Some(c)) => {
                if value.chars().count() > MAX_NOTE || value.contains('\n') {
                    return Err(at(format!("note: one line of at most {MAX_NOTE} characters")));
                }
                c.2 = value;
            }
            ("origin", Some(c)) => {
                if value != "written" && value != "asked" {
                    return Err(at(format!("origin must be written or asked, not {value}")));
                }
                c.3 = value;
            }
            ("date", Some(c)) => {
                let ok = value.len() == 10
                    && value.bytes().enumerate().all(|(i, b)| if i == 4 || i == 7 { b == b'-' } else { b.is_ascii_digit() });
                if !ok {
                    return Err(at(format!("date must be YYYY-MM-DD, not {value}")));
                }
                c.4 = value;
            }
            (k, _) => return Err(at(format!("unknown key {k}"))),
        }
    }
    close(&mut rules, current)?;
    if rules.apps.len() > MAX_RULES {
        return Err(format!("too many rules (at most {MAX_RULES})"));
    }
    Ok(rules)
}

// An absolute, plain path: no `..`, no `.` component, no control character
pub fn check_path(p: &str) -> Result<(), String> {
    let ok = p.starts_with('/')
        && p.len() < 4096
        && !p.chars().any(char::is_control)
        && !p.split('/').skip(1).any(|c| c.is_empty() || c == "." || c == "..");
    if ok { Ok(()) } else { Err(format!("not an absolute path: {p}")) }
}

pub fn write(r: &Rules) -> String {
    let mut s = String::from(
        "# Douane (fili-firewall): what each program may send to the network. Edited by the window and by\n\
         # `fili-firewall rule` (allow: all, sites, lan or none; mode: light, medium or strict).\n",
    );
    let _ = writeln!(s, "mode = {}", quote(r.mode.name()));
    for (path, rule) in &r.apps {
        let _ = writeln!(s, "\n[apps.{}]\nallow = {}", quote(path), quote(rule.allow.name()));
        if !rule.sites.is_empty() {
            let _ = writeln!(s, "sites = [{}]", rule.sites.iter().map(|n| quote(n)).collect::<Vec<_>>().join(", "));
        }
        if !rule.note.is_empty() {
            let _ = writeln!(s, "note = {}", quote(&rule.note));
        }
        let _ = writeln!(s, "origin = {}", quote(&rule.origin));
        if !rule.date.is_empty() {
            let _ = writeln!(s, "date = {}", quote(&rule.date));
        }
    }
    s
}

// What a program may do under these rules: the user's rule, else what its application declares, else the mode
pub fn effective(r: &Rules, path: &str) -> Verdict {
    effective_rule(r, path).0
}
fn effective_rule<'a>(r: &'a Rules, path: &str) -> (Verdict, &'a [String]) {
    r.apps.get(path).or_else(|| r.declared.get(path)).map_or((r.mode.default_verdict(), &[]), |rule| (rule.allow, &rule.sites))
}

// The first thing `new` allows that `old` did not, if any. Notes, dates and origins are free to change
pub fn widening(old: &Rules, new: &Rules) -> Option<String> {
    if new.mode < old.mode {
        return Some(format!("mode {} → {}", old.mode.name(), new.mode.name()));
    }
    for path in old.apps.keys().chain(new.apps.keys()).chain(old.declared.keys()).chain(new.declared.keys()) {
        let ((a, sa), (b, sb)) = (effective_rule(old, path), effective_rule(new, path));
        // Sites and local network allow different addresses: one to the other widens
        let wider = b < a || (a == Verdict::Sites && b == Verdict::Lan);
        if wider {
            return Some(format!("{path}: {} → {}", a.name(), b.name()));
        }
        if let Some(n) = sb.iter().find(|n| a == Verdict::Sites && b == Verdict::Sites && !sa.contains(n)) {
            return Some(format!("{path}: site {n}"));
        }
    }
    None
}

fn base_name(path: &str) -> &str {
    path.rsplit('/').next().unwrap_or(path).trim_end_matches(|c: char| c.is_ascii_digit() || c == '.')
}

// The shells, and `env`: they start everything, a rule for one would be a rule for the whole session
fn is_shell(path: &str) -> bool {
    matches!(base_name(path), "sh" | "bash" | "dash" | "zsh" | "fish" | "ksh" | "env")
}

// The programs that run the scripts of others: a script inherits the rule of the application that runs it, and a question
// is about that application, never about the interpreter
pub fn is_interpreter(path: &str) -> bool {
    is_shell(path) || matches!(base_name(path), "python" | "perl" | "node" | "ruby" | "lua" | "luajit" | "php" | "tclsh")
}

// Whether a program may have a rule of its own. Of the interpreters, only a language the user installed (the ruby of a
// version manager), for what it runs detached from any application. Never a shell, nor the interpreters of the system, that
// its own tools share: links are followed, as the kernel knows the file and not its name (the python of a virtual
// environment is /usr/bin/python3)
pub fn takes_rule(path: &str) -> bool {
    let real = std::fs::canonicalize(path).map_or_else(|_| path.to_string(), |p| p.to_string_lossy().into_owned());
    let system = |p: &str| ["/usr/", "/bin/", "/sbin/"].iter().any(|d| p.starts_with(d));
    [path, real.as_str()].iter().all(|p| !(is_shell(p) || is_interpreter(p) && system(&real)))
}

#[cfg(test)]
mod tests {
    use super::*;

    const SAMPLE: &str = r#"
# comment
mode = "medium"  # trailing comment

[apps."/usr/bin/fili-preview"]
allow = "none"
note = "PDF \"viewer\""
date = "2026-12-15"

[apps."/home/u/.local/bin/tool"]
allow = "lan"
origin = "asked"
"#;

    #[test]
    fn a_file_is_read_and_written_back() {
        let r = parse(SAMPLE).unwrap();
        assert_eq!(r.mode, Mode::Medium);
        assert_eq!(r.apps["/usr/bin/fili-preview"].allow, Verdict::None);
        assert_eq!(r.apps["/usr/bin/fili-preview"].note, "PDF \"viewer\"");
        assert_eq!(r.apps["/usr/bin/fili-preview"].origin, "written");
        assert_eq!(r.apps["/home/u/.local/bin/tool"].origin, "asked");
        assert_eq!(parse(&write(&r)).unwrap(), r);
        assert_eq!(parse("").unwrap(), Rules::default());
    }

    #[test]
    fn the_window_sections_are_skipped_and_kept() {
        let text = "mode = \"light\"\n[theme]\naccent = \"blue\"\n[apps.\"/usr/bin/a\"]\nallow = \"none\"\n[theme.dark]\nbackground = \"#000\"\n[window]\nheader = \"off\"\n";
        let r = parse(text).unwrap();
        assert_eq!(r.apps.len(), 1);
        assert_eq!(r.apps["/usr/bin/a"].allow, Verdict::None);
        let own = window_sections(text);
        assert_eq!(own, "[theme]\naccent = \"blue\"\n[theme.dark]\nbackground = \"#000\"\n[window]\nheader = \"off\"\n");
        // Written again with them, read the same
        assert_eq!(parse(&format!("{}\n{own}", write(&r))).unwrap(), r);
        assert!(parse("[themes]\n").is_err(), "only the window's own sections");
    }

    #[test]
    fn anything_unexpected_is_refused() {
        for bad in [
            "mode = \"loose\"",
            "mode = light",
            "colour = \"red\"",
            "[apps.\"relative/path\"]\nallow = \"none\"",
            "[apps.\"/a/../b\"]\nallow = \"none\"",
            "[apps.\"/a\"]\nallow = \"some\"",
            "[apps.\"/a\"]\nnote = \"no verdict\"",
            "[apps.\"/a\"]\nallow = \"none\"\n[apps.\"/a\"]\nallow = \"all\"",
            "[apps.\"/a\"]\nallow = \"none\" extra",
            "[apps.\"/a\"]\nallow = \"none\"\ndate = \"15/12/2026\"",
            "[apps.\"/a\"]\nallow = \"none\"\nmode = \"light\"",
            "[other]",
            "mode = \"light",
        ] {
            assert!(parse(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn tightening_and_widening_are_told_apart() {
        let old = parse(SAMPLE).unwrap();
        let mut new = old.clone();
        new.apps.get_mut("/home/u/.local/bin/tool").unwrap().allow = Verdict::None;
        new.apps.get_mut("/usr/bin/fili-preview").unwrap().note = "changed".into();
        assert_eq!(widening(&old, &new), None);
        new.apps.insert(
            "/usr/bin/curl".into(),
            Rule { allow: Verdict::Lan, sites: Vec::new(), note: String::new(), origin: "written".into(), date: String::new() },
        );
        assert_eq!(widening(&old, &new), None);
        let mut wide = old.clone();
        wide.apps.remove("/usr/bin/fili-preview");
        assert!(widening(&old, &wide).unwrap().contains("fili-preview"));
        let mut light = old.clone();
        light.mode = Mode::Light;
        assert!(widening(&old, &light).is_some());
        let mut strict = old.clone();
        strict.mode = Mode::Strict;
        assert_eq!(widening(&old, &strict), None);
    }

    #[test]
    fn only_the_languages_of_the_user_take_a_rule() {
        for p in ["/home/u/.local/share/mise/installs/ruby/4.0.10/bin/ruby", "/home/u/.local/opt/tool/node", "/usr/bin/curl"] {
            assert!(takes_rule(p), "{p}");
        }
        for p in ["/usr/bin/python3", "/usr/bin/ruby", "/bin/sh", "/usr/bin/env", "/home/u/bin/bash", "/home/u/bin/zsh"] {
            assert!(!takes_rule(p), "{p}");
        }
        // A link in the home to a program of the system is that program
        let dir = std::env::temp_dir().join(format!("douane-takes-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        for name in ["python", "tool"] {
            let link = dir.join(name);
            let _ = std::fs::remove_file(&link);
            std::os::unix::fs::symlink("/bin/sh", &link).unwrap();
            // /bin/sh leads to a shell whatever its name (dash, bash)
            assert!(!takes_rule(&link.to_string_lossy()), "{name}");
        }
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn interpreters_are_recognised() {
        for p in ["/usr/bin/python3", "/usr/bin/python3.12", "/bin/sh", "/usr/bin/node", "/usr/bin/env"] {
            assert!(is_interpreter(p), "{p}");
        }
        for p in ["/usr/bin/curl", "/usr/bin/fili-preview", "/usr/bin/shotwell"] {
            assert!(!is_interpreter(p), "{p}");
        }
    }

    #[test]
    fn sites_are_read_written_and_checked() {
        let text =
            "mode = \"light\"\n[apps.\"/usr/bin/curl\"]\nallow = \"sites\"\nsites = [\"One.One.one.one.\", \"example.org\"]\n";
        let r = parse(text).unwrap();
        assert_eq!(r.apps["/usr/bin/curl"].sites, vec!["one.one.one.one", "example.org"]);
        assert_eq!(parse(&write(&r)).unwrap(), r);
        assert!(parse("[apps.\"/a\"]\nallow = \"sites\"\n").is_err(), "sites without names");
        assert!(parse("[apps.\"/a\"]\nallow = \"all\"\nsites = [\"a.b\"]\n").is_err(), "names without sites");
        assert!(parse("[apps.\"/a\"]\nallow = \"sites\"\nsites = [\"*.b\"]\n").is_err(), "a wildcard");
        assert!(site("localhost").is_err() && site("a-.b").is_err() && site("a.b").is_ok());
        let w = wire("ab.c");
        assert_eq!(&w[..6], &[2, b'a', b'b', 1, b'c', 0]);
        let mut wider = r.clone();
        wider.apps.get_mut("/usr/bin/curl").unwrap().sites.push("evil.example".into());
        assert!(widening(&r, &wider).is_some());
        let mut narrower = r.clone();
        narrower.apps.get_mut("/usr/bin/curl").unwrap().sites.pop();
        assert!(widening(&r, &narrower).is_none());
        let mut lan = r.clone();
        lan.apps.get_mut("/usr/bin/curl").unwrap().allow = Verdict::Lan;
        lan.apps.get_mut("/usr/bin/curl").unwrap().sites.clear();
        assert!(widening(&r, &lan).is_some() && widening(&lan, &r).is_some(), "sites and lan allow different addresses");
    }
}
