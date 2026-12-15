// Douane (fili-firewall): which program may send what to the network. The engine is a set of programs in the kernel,
// loaded at boot by root; this binary loads them (root verbs) and edits the rules (user verbs).
mod apps;
mod bpf;
mod btf;
mod engine;
mod i18n;
mod ident;
mod progs;
mod rules;
mod watch;

use i18n::tr;
use std::{
    env, fs,
    io::{self, Read, Write},
    path::Path,
    process::{Command, ExitCode, Stdio},
};

const USAGE: &str = "usage: fili-firewall-engine VERB
  rule add PROGRAM all|lan|none [--note TEXT]   a rule for a program (path, command or application name)
  rule set PROGRAM all|lan|none [--note TEXT]   change a rule
  rule rm PROGRAM                               remove a rule
  rule list [--json]                            the rules
  mode [light|medium|strict]                    show or change the mode
  refusals [--days N] [--json]                  refused connections, per program
  status [--json]                               whether the engine is in the kernel
  watch                                         notify refusals, follow package updates (started at login)
root:
  load [--cgroup PATH]   unload   apply   tighten   refresh";

// The copy of the rules the kernel enforces: written by root only
pub fn root_rules_path() -> String {
    env::var("FILI_FIREWALL_ROOT_RULES").unwrap_or_else(|_| "/etc/filigrane/fili-firewall.toml".into())
}

fn read_rules(path: &Path) -> Result<rules::Rules, String> {
    match fs::read_to_string(path) {
        Ok(t) => rules::parse(&t).map_err(|e| format!("{}: {e}", path.display())),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(rules::Rules::default()),
        Err(e) => Err(format!("{}: {e}", path.display())),
    }
}

fn write_atomic(path: &Path, text: &str, mode: u32) -> io::Result<()> {
    use std::os::unix::fs::PermissionsExt;
    if let Some(dir) = path.parent() {
        fs::create_dir_all(dir)?;
    }
    let tmp = path.with_extension(format!("tmp{}", std::process::id()));
    fs::write(&tmp, text)?;
    fs::set_permissions(&tmp, fs::Permissions::from_mode(mode))?;
    fs::rename(&tmp, path)
}

// Runs this binary as root through pkexec (polkit decides: `tighten` and `refresh` need no password, `apply` does).
// FILI_FIREWALL_SUDO names another command (`sudo`), or `none` when already root (the test bench)
pub fn run_root(args: &[&str], input: Option<&str>) -> Result<(), String> {
    let exe = env::current_exe().map_err(|e| e.to_string())?;
    let how = env::var("FILI_FIREWALL_SUDO").unwrap_or_else(|_| "pkexec".into());
    let mut cmd = if how == "none" {
        Command::new(&exe)
    } else {
        let mut c = Command::new(&how);
        c.arg(&exe);
        c
    };
    cmd.args(args).stdin(if input.is_some() { Stdio::piped() } else { Stdio::null() });
    let mut child = cmd.spawn().map_err(|e| format!("{how}: {e}"))?;
    if let (Some(text), Some(mut stdin)) = (input, child.stdin.take()) {
        stdin.write_all(text.as_bytes()).map_err(|e| e.to_string())?;
    }
    let status = child.wait().map_err(|e| e.to_string())?;
    match status.code() {
        Some(0) => Ok(()),
        // pkexec: the password was not given, or polkit said no
        Some(126) | Some(127) if how == "pkexec" => Err(tr("not authorised", &[])),
        _ => Err(tr("the change was not applied", &[])),
    }
}

fn need_root() -> Result<(), String> {
    // SAFETY: plain query
    if unsafe { libc::geteuid() } != 0 {
        return Err(tr("this verb is for root (the service, or pkexec)", &[]));
    }
    Ok(())
}

// ---- root verbs ----

fn stdin_rules() -> Result<rules::Rules, String> {
    let mut text = String::new();
    io::stdin().take(1 << 20).read_to_string(&mut text).map_err(|e| e.to_string())?;
    rules::parse(&text)
}

fn install(new: &rules::Rules) -> Result<(), String> {
    rules::check(new)?;
    write_atomic(Path::new(&root_rules_path()), &rules::write(new), 0o644).map_err(|e| e.to_string())?;
    if engine::loaded() {
        engine::sync(new).map_err(|e| e.to_string())?;
    }
    Ok(())
}

fn root_verb(verb: &str, args: &[String]) -> Result<(), String> {
    need_root()?;
    match verb {
        "load" => {
            let cgroup = match args {
                [] => engine::ROOT_CGROUP.to_string(),
                [flag, path] if flag == "--cgroup" => path.clone(),
                _ => return Err(USAGE.into()),
            };
            let r = read_rules(Path::new(&root_rules_path()))?;
            let missing = engine::load(&cgroup, &r).map_err(|e| e.to_string())?;
            println!("{}", tr("Douane is in the kernel: {} rules", &[&(r.apps.len() - missing.len()).to_string()]));
            for m in missing {
                println!("  {}", tr("not found, kept for later: {}", &[&m]));
            }
            Ok(())
        }
        "unload" => engine::unload().map_err(|e| e.to_string()),
        "refresh" => {
            if engine::loaded() {
                engine::sync(&read_rules(Path::new(&root_rules_path()))?).map_err(|e| e.to_string())?;
            }
            Ok(())
        }
        // The whole new rules, read on standard input
        "apply" => install(&stdin_rules()?),
        // The same, refused when it allows anything the current rules do not: polkit lets it through without a password
        "tighten" => {
            let new = stdin_rules()?;
            let old = read_rules(Path::new(&root_rules_path()))?;
            if let Some(w) = rules::widening(&old, &new) {
                return Err(tr("this allows more than before ({}): use apply", &[&w]));
            }
            install(&new)
        }
        _ => Err(USAGE.into()),
    }
}

// ---- user verbs ----

fn save(new: &rules::Rules) -> Result<(), String> {
    rules::check(new)?;
    let old = read_rules(Path::new(&root_rules_path()))?;
    let text = rules::write(new);
    let verb = if rules::widening(&old, new).is_some() { "apply" } else { "tighten" };
    run_root(&[verb], Some(&text))?;
    write_atomic(&watch::user_rules_path(), &text, 0o644).map_err(|e| e.to_string())
}

fn user_rules() -> Result<rules::Rules, String> {
    // The user's file is the one edited; it starts from the copy root holds when it does not exist yet
    let user = watch::user_rules_path();
    if user.exists() { read_rules(&user) } else { read_rules(Path::new(&root_rules_path())) }
}

fn program(what: &str, launchers: &[apps::Launcher]) -> Result<String, String> {
    let path = apps::resolve(what, launchers).ok_or_else(|| tr("no program found for {}", &[what]))?;
    let path = path.to_string_lossy().into_owned();
    rules::check_path(&path)?;
    if rules::is_interpreter(&path) {
        return Err(tr("{} runs scripts for other programs: give the rule to the application that starts it", &[&path]));
    }
    Ok(path)
}

fn json_string(s: &str) -> String {
    let mut o = String::from("\"");
    for c in s.chars() {
        match c {
            '"' => o.push_str("\\\""),
            '\\' => o.push_str("\\\\"),
            c if (c as u32) < 0x20 => o.push_str(&format!("\\u{:04x}", c as u32)),
            c => o.push(c),
        }
    }
    o.push('"');
    o
}

fn rule_verb(args: &[String]) -> Result<(), String> {
    let launchers = apps::launchers();
    let mut r = user_rules()?;
    match args {
        [v, what, allow, rest @ ..] if v == "add" || v == "set" => {
            let path = program(what, &launchers)?;
            let allow = rules::Verdict::parse(allow).ok_or_else(|| tr("allow must be all, lan or none", &[]))?;
            let note = match rest {
                [] => None,
                [flag, text] if flag == "--note" => Some(text.clone()),
                _ => return Err(USAGE.into()),
            };
            let exists = r.apps.contains_key(&path);
            if v == "add" && exists {
                return Err(tr("{} already has a rule: use rule set", &[&path]));
            }
            if v == "set" && !exists {
                return Err(tr("{} has no rule: use rule add", &[&path]));
            }
            let old = r.apps.get(&path).cloned();
            let rule = rules::Rule {
                allow,
                note: note.or_else(|| old.as_ref().map(|o| o.note.clone())).unwrap_or_default(),
                origin: "written".into(),
                date: watch::today(),
            };
            r.apps.insert(path.clone(), rule);
            rules::parse(&rules::write(&r))?; // a note the file could not hold is refused here
            save(&r)?;
            println!("{}", tr("{}: {}", &[&apps::name_of(&path, &launchers), allow.name()]));
            Ok(())
        }
        [v, what] if v == "rm" => {
            let path = program(what, &launchers).or_else(|_| {
                if r.apps.contains_key(what.as_str()) { Ok(what.clone()) } else { Err(tr("{} has no rule", &[what])) }
            })?;
            if r.apps.remove(&path).is_none() {
                return Err(tr("{} has no rule", &[&path]));
            }
            save(&r)
        }
        [v, rest @ ..] if v == "list" => {
            let json = matches!(rest, [f] if f == "--json");
            if json {
                let items: Vec<String> = r
                    .apps
                    .iter()
                    .map(|(p, x)| {
                        format!(
                            "{{\"program\":{},\"name\":{},\"allow\":{},\"note\":{},\"origin\":{},\"date\":{},\"found\":{}}}",
                            json_string(p),
                            json_string(&apps::name_of(p, &launchers)),
                            json_string(x.allow.name()),
                            json_string(&x.note),
                            json_string(&x.origin),
                            json_string(&x.date),
                            Path::new(p).exists()
                        )
                    })
                    .collect();
                println!("{{\"mode\":{},\"rules\":[{}]}}", json_string(r.mode.name()), items.join(","));
            } else {
                println!("{}", tr("mode: {}", &[r.mode.name()]));
                for (p, x) in &r.apps {
                    let note = if x.note.is_empty() { String::new() } else { format!("  ({})", x.note) };
                    println!("{:5} {} — {}{note}", x.allow.name(), apps::name_of(p, &launchers), p);
                }
            }
            Ok(())
        }
        _ => Err(USAGE.into()),
    }
}

fn mode_verb(args: &[String]) -> Result<(), String> {
    let mut r = user_rules()?;
    match args {
        [] => {
            println!("{}", r.mode.name());
            Ok(())
        }
        [m] => {
            r.mode = rules::Mode::parse(m).ok_or_else(|| tr("mode must be light, medium or strict", &[]))?;
            save(&r)
        }
        _ => Err(USAGE.into()),
    }
}

fn refusals_verb(args: &[String]) -> Result<(), String> {
    let (mut days, mut json) = (7usize, false);
    let mut it = args.iter();
    while let Some(a) = it.next() {
        match a.as_str() {
            "--json" => json = true,
            "--days" => days = it.next().and_then(|n| n.parse().ok()).filter(|n| *n > 0).ok_or_else(|| USAGE.to_string())?,
            _ => return Err(USAGE.into()),
        }
    }
    let counts = watch::read_counts(&watch::state_dir().join("refusals.tsv"));
    let mut all: Vec<&String> = counts.keys().map(|(d, _)| d).collect();
    all.dedup();
    let since = all.iter().rev().nth(days - 1).map(|d| d.as_str()).unwrap_or("");
    let mut per: std::collections::BTreeMap<&str, u64> = Default::default();
    for ((d, p), n) in &counts {
        if d.as_str() >= since {
            *per.entry(p).or_insert(0) += n;
        }
    }
    let mut list: Vec<(&str, u64)> = per.into_iter().collect();
    list.sort_by(|a, b| b.1.cmp(&a.1).then(a.0.cmp(b.0)));
    let launchers = apps::launchers();
    if json {
        let items: Vec<String> = list
            .iter()
            .map(|(p, n)| {
                format!(
                    "{{\"program\":{},\"name\":{},\"count\":{n}}}",
                    json_string(p),
                    json_string(&apps::name_of(p, &launchers))
                )
            })
            .collect();
        println!("[{}]", items.join(","));
    } else if list.is_empty() {
        println!("{}", tr("no refusal", &[]));
    } else {
        for (p, n) in list {
            println!("{n:6} {} — {p}", apps::name_of(p, &launchers));
        }
    }
    Ok(())
}

fn status_verb(args: &[String]) -> Result<(), String> {
    let loaded = engine::loaded();
    let r = read_rules(Path::new(&root_rules_path()))?;
    let missing: Vec<&String> = r.apps.keys().filter(|p| !Path::new(p.as_str()).exists()).collect();
    if matches!(args, [f] if f == "--json") {
        let m: Vec<String> = missing.iter().map(|p| json_string(p)).collect();
        println!(
            "{{\"loaded\":{loaded},\"mode\":{},\"rules\":{},\"missing\":[{}]}}",
            json_string(r.mode.name()),
            r.apps.len(),
            m.join(",")
        );
    } else {
        println!(
            "{}",
            if loaded { tr("Douane is in the kernel", &[]) } else { tr("Douane is not in the kernel: nothing is filtered", &[]) }
        );
        println!("{}", tr("mode: {}", &[r.mode.name()]));
        println!("{}", tr("rules: {}", &[&r.apps.len().to_string()]));
        for p in missing {
            println!("  {}", tr("not found, kept for later: {}", &[p]));
        }
    }
    if loaded { Ok(()) } else { Err(String::new()) }
}

fn main() -> ExitCode {
    let args: Vec<String> = env::args().skip(1).collect();
    let Some((verb, rest)) = args.split_first() else {
        eprintln!("{USAGE}");
        return ExitCode::from(2);
    };
    let done = match verb.as_str() {
        "load" | "unload" | "apply" | "tighten" | "refresh" => root_verb(verb, rest),
        "rule" => rule_verb(rest),
        "mode" => mode_verb(rest),
        "refusals" => refusals_verb(rest),
        "status" => status_verb(rest),
        "watch" if rest.is_empty() => watch::run().map_err(|e| e.to_string()),
        "-h" | "--help" | "help" => {
            println!("{USAGE}");
            Ok(())
        }
        _ => Err(USAGE.into()),
    };
    match done {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            if !e.is_empty() {
                eprintln!("fili-firewall: {e}");
            }
            ExitCode::FAILURE
        }
    }
}
