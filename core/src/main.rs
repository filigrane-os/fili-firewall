// Douane (fili-firewall): which program may send what to the network. The engine is a set of programs in the kernel,
// loaded at boot by root; this binary loads them (root verbs) and edits the rules (user verbs).
use fili_firewall::root::{ask_mark_path, off_mark_path, read_rules, root_rules_path, run_root, write_atomic};
use fili_firewall::{apps, engine, i18n::tr, rules, watch};
use std::fmt::Write as _;
use std::{
    env,
    io::{self, Read},
    path::Path,
    process::ExitCode,
};

const USAGE: &str = "usage: fili-firewall-engine VERB
  rule add PROGRAM all|lan|none [--note TEXT]   a rule for a program (path, command or application name)
  rule add PROGRAM sites --site NAME...         only the addresses of these names (one.one.one.one, example.org)
  rule set PROGRAM VERDICT [--site NAME...] [--note TEXT]   change a rule
  rule rm PROGRAM                               remove a rule
  rule answer PROGRAM all|lan|none              the answer to a question of Douane, kept as a rule
  rule once PROGRAM                             allow a program while it runs, without a rule
  rule list [--json]                            the rules
  mode [light|medium|strict]                    show or change the mode
  refusals [--days N] [--json]                  refused connections, per program
  status [--json]                               whether the engine is in the kernel
  on | off                                      put Douane in the kernel, or take it out until turned on again
  password [ask|skip]                           whether allowing a program asks for the administrator password
  declared check FILE...                        check declarations of applications (shell/firewall/*.toml)
  watch                                         notify refusals, follow package updates (started at login)
root:
  load [--cgroup PATH]   unload   apply   tighten   refresh   once PATH   password-ask   password-skip";

// The copy of the rules the kernel enforces: written by root only
fn need_root() -> Result<(), String> {
    if fili_firewall::sys::euid() != 0 {
        return Err(tr("this verb is for root (the service, or pkexec)", &[]));
    }
    Ok(())
}

// ---- root verbs ----

fn stdin_rules() -> Result<rules::Rules, String> {
    let mut text = String::new();
    io::stdin().take(1 << 20).read_to_string(&mut text).map_err(|e| e.to_string())?;
    let mut r = rules::parse(&text)?;
    r.declared = fili_firewall::declared::load();
    Ok(r)
}

fn install(new: &rules::Rules) -> Result<(), String> {
    write_atomic(Path::new(&root_rules_path()), &rules::write(new), 0o644).map_err(|e| e.to_string())?;
    if engine::loaded() {
        engine::sync_or_reload(new).map_err(|e| e.to_string())?;
    }
    Ok(())
}

fn root_verb(verb: &str, args: &[String]) -> Result<(), String> {
    need_root()?;
    match verb {
        "load" => {
            let cgroup = match args {
                // Turned off (`off`): the service leaves the kernel alone until `on`
                [] if Path::new(&off_mark_path()).exists() => {
                    println!("{}", tr("Douane is turned off: nothing is filtered", &[]));
                    return Ok(());
                }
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
                engine::sync_or_reload(&read_rules(Path::new(&root_rules_path()))?).map_err(|e| e.to_string())?;
            }
            Ok(())
        }
        // Allow once: the program, while it runs (polkit treats it as apply: it allows more)
        "once" => {
            let [path] = args else { return Err(USAGE.into()) };
            if !path.starts_with('/') || rules::is_interpreter(path) {
                return Err(tr("{} cannot have a rule of its own", &[path]));
            }
            fili_firewall::ident::of(Path::new(path)).map_err(|e| format!("{path}: {e}"))?;
            if !engine::loaded() {
                return Err(tr("Douane is not in the kernel: nothing is filtered", &[]));
            }
            engine::allow_once(path, &read_rules(Path::new(&root_rules_path()))?).map_err(|e| e.to_string())
        }
        // The whole new rules, read on standard input
        "apply" => install(&stdin_rules()?),
        // The same, refused when it allows anything the current rules do not: polkit never asks for it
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
    let old = read_rules(Path::new(&root_rules_path()))?;
    let text = rules::write(new);
    let verb = if rules::widening(&old, new).is_some() { "apply" } else { "tighten" };
    run_root(&[verb], Some(&text))?;
    // The theme and the settings of the window, in the same file, stay
    let user = watch::user_rules_path();
    let own = rules::window_sections(&std::fs::read_to_string(&user).unwrap_or_default());
    let text = if own.is_empty() { text } else { format!("{text}\n{own}") };
    write_atomic(&user, &text, 0o644).map_err(|e| e.to_string())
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
    if !rules::takes_rule(&path) {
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
            c if (c as u32) < 0x20 => {
                let _ = write!(o, "\\u{:04x}", c as u32);
            }
            c => o.push(c),
        }
    }
    o.push('"');
    o
}

#[allow(clippy::too_many_lines)] // one branch per sub-verb of `rule`
fn rule_verb(args: &[String]) -> Result<(), String> {
    let launchers = apps::launchers();
    let mut r = user_rules()?;
    match args {
        [v, what, allow, rest @ ..] if v == "add" || v == "set" => {
            let path = program(what, &launchers)?;
            let allow = rules::Verdict::parse(allow).ok_or_else(|| tr("allow must be all, sites, lan or none", &[]))?;
            let mut note = None;
            let mut sites = Vec::new();
            let mut rest = rest;
            while let [flag, value, more @ ..] = rest {
                match flag.as_str() {
                    "--note" => note = Some(value.clone()),
                    "--site" => {
                        let n = rules::site(value)?;
                        if !sites.contains(&n) {
                            sites.push(n);
                        }
                    }
                    _ => return Err(USAGE.into()),
                }
                rest = more;
            }
            if !rest.is_empty() {
                return Err(USAGE.into());
            }
            if (allow == rules::Verdict::Sites) == sites.is_empty() {
                return Err(tr("sites needs at least one --site NAME, and --site only goes with sites", &[]));
            }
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
                sites,
                note: note.or_else(|| old.as_ref().map(|o| o.note.clone())).unwrap_or_default(),
                origin: "written".into(),
                date: watch::today(),
            };
            if rules::is_interpreter(&path) {
                eprintln!("{}", tr("{} runs scripts: every one of them gets this rule, whatever starts it", &[&path]));
            }
            r.apps.insert(path.clone(), rule);
            rules::parse(&rules::write(&r))?; // a note the file could not hold is refused here
            save(&r)?;
            println!("{}", tr("{}: {}", &[&apps::name_of(&path, &launchers), allow.name()]));
            Ok(())
        }
        // The answer to a question (watch.rs): the program is the exact path the watcher saw; the rule says it was asked
        [v, path, allow] if v == "answer" => {
            let allow = rules::Verdict::parse(allow)
                .filter(|a| *a != rules::Verdict::Sites)
                .ok_or_else(|| tr("allow must be all, lan or none", &[]))?;
            if !path.starts_with('/') || rules::is_interpreter(path) {
                return Err(tr("{} cannot have a rule of its own", &[path]));
            }
            let note = r.apps.get(path).map(|o| o.note.clone()).unwrap_or_default();
            r.apps.insert(
                path.clone(),
                rules::Rule { allow, sites: Vec::new(), note, origin: "asked".into(), date: watch::today() },
            );
            save(&r)
        }
        [v, path] if v == "once" => {
            drop(r);
            run_root(&["once", path], None)
        }
        [v, what] if v == "rm" => {
            let path = program(what, &launchers).or_else(|_| {
                if r.apps.contains_key(what.as_str()) { Ok(what.clone()) } else { Err(tr("{} has no rule", &[what])) }
            })?;
            if r.apps.remove(&path).is_none() {
                if r.declared.contains_key(&path) {
                    return Err(tr("{}: its application declares this rule; give it one of yours to change it", &[&path]));
                }
                return Err(tr("{} has no rule", &[&path]));
            }
            save(&r)
        }
        [v, rest @ ..] if v == "list" => {
            let json = matches!(rest, [f] if f == "--json");
            // The user's rules, then what the applications declare for the other programs (origin "package")
            let all: std::collections::BTreeMap<&String, &rules::Rule> =
                r.declared.iter().filter(|(p, _)| !r.apps.contains_key(*p)).chain(r.apps.iter()).collect();
            if json {
                let items: Vec<String> = all
                    .iter()
                    .map(|(p, x)| {
                        format!(
                            "{{\"program\":{},\"name\":{},\"allow\":{},\"sites\":[{}],\"note\":{},\"origin\":{},\"date\":{},\"found\":{}}}",
                            json_string(p),
                            json_string(&apps::name_of(p, &launchers)),
                            json_string(x.allow.name()),
                            x.sites.iter().map(|n| json_string(n)).collect::<Vec<_>>().join(","),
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
                for (p, x) in &all {
                    let mut note = if x.note.is_empty() { String::new() } else { format!("  ({})", x.note) };
                    if x.origin == "package" {
                        note = format!("  [{}]{note}", tr("declared by the application", &[]));
                    }
                    if !x.sites.is_empty() {
                        note = format!("  {{{}}}{note}", x.sites.join(", "));
                    }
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
    let since = all.iter().rev().nth(days - 1).map_or("", |d| d.as_str());
    let mut per: std::collections::BTreeMap<&str, u64> = std::collections::BTreeMap::default();
    for ((d, p), n) in &counts {
        if d.as_str() >= since {
            *per.entry(p).or_insert(0) += n;
        }
    }
    let mut list: Vec<(&str, u64)> = per.into_iter().collect();
    list.sort_by(|a, b| b.1.cmp(&a.1).then(a.0.cmp(b.0)));
    let launchers = apps::launchers();
    if json {
        // `started_by`: for an interpreter, the applications that started it, the most refused first (30 days)
        let started = watch::read_started(&watch::started_path());
        let items: Vec<String> = list
            .iter()
            .map(|(p, n)| {
                let by: Vec<String> = watch::started_by(&started, p).iter().map(|(b, _)| json_string(b)).collect();
                format!(
                    "{{\"program\":{},\"name\":{},\"count\":{n},\"started_by\":[{}]}}",
                    json_string(p),
                    json_string(&apps::name_of(p, &launchers)),
                    by.join(",")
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

// On and off, the switch of the status bar: `off` takes the engine out of the kernel and leaves a mark, so that the service
// does not load it again at the next start; `on` removes the mark and loads it. The user's call goes through pkexec: on
// needs no password (it only refuses more), off asks an administrator (it lets everything through).
fn switch_verb(verb: &str, args: &[String]) -> Result<(), String> {
    if !args.is_empty() {
        return Err(USAGE.into());
    }
    if fili_firewall::sys::euid() != 0 {
        return run_root(&[verb], None);
    }
    let mark = off_mark_path();
    if verb == "off" {
        write_atomic(Path::new(&mark), "", 0o644).map_err(|e| format!("{mark}: {e}"))?;
        engine::unload().map_err(|e| e.to_string())?;
        println!("{}", tr("Douane is turned off: nothing is filtered", &[]));
        return Ok(());
    }
    if let Err(e) = std::fs::remove_file(&mark)
        && e.kind() != io::ErrorKind::NotFound
    {
        return Err(format!("{mark}: {e}"));
    }
    if !engine::loaded() {
        root_verb("load", &[])?;
    }
    Ok(())
}

// The setting "Ask for the administrator password to allow a program": a mark root writes (`root::ask_mark_path`), read
// by the polkit rule of Douane. Asking is a tightening (`password-ask`, no password); skipping asks an administrator
// (`password-skip`). Without an argument it says the current setting.
fn password_verb(args: &[String]) -> Result<(), String> {
    let mark = ask_mark_path();
    match args {
        [] => {
            println!("{}", if Path::new(&mark).exists() { "ask" } else { "skip" });
            Ok(())
        }
        [v] if v == "ask" || v == "skip" => {
            let root = if v == "ask" { "password-ask" } else { "password-skip" };
            if fili_firewall::sys::euid() != 0 {
                return run_root(&[root], None);
            }
            password_root(root)
        }
        _ => Err(USAGE.into()),
    }
}

fn password_root(verb: &str) -> Result<(), String> {
    need_root()?;
    let mark = ask_mark_path();
    if verb == "password-ask" {
        return write_atomic(Path::new(&mark), "", 0o644).map_err(|e| format!("{mark}: {e}"));
    }
    match std::fs::remove_file(&mark) {
        Err(e) if e.kind() != io::ErrorKind::NotFound => Err(format!("{mark}: {e}")),
        _ => Ok(()),
    }
}

fn status_verb(args: &[String]) -> Result<(), String> {
    let loaded = engine::loaded();
    let off = !loaded && Path::new(&off_mark_path()).exists();
    let r = read_rules(Path::new(&root_rules_path()))?;
    let missing: Vec<&String> = r.apps.keys().filter(|p| !Path::new(p.as_str()).exists()).collect();
    if matches!(args, [f] if f == "--json") {
        let m: Vec<String> = missing.iter().map(|p| json_string(p)).collect();
        println!(
            "{{\"loaded\":{loaded},\"off\":{off},\"mode\":{},\"rules\":{},\"missing\":[{}]}}",
            json_string(r.mode.name()),
            r.apps.len(),
            m.join(",")
        );
    } else {
        println!(
            "{}",
            if loaded {
                tr("Douane is in the kernel", &[])
            } else if off {
                tr("Douane is turned off: nothing is filtered", &[])
            } else {
                tr("Douane is not in the kernel: nothing is filtered", &[])
            }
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
        "load" | "unload" | "apply" | "tighten" | "refresh" | "once" => root_verb(verb, rest),
        "rule" => rule_verb(rest),
        "mode" => mode_verb(rest),
        "refusals" => refusals_verb(rest),
        "status" => status_verb(rest),
        "on" | "off" => switch_verb(verb, rest),
        "password" => password_verb(rest),
        "password-ask" | "password-skip" if rest.is_empty() => password_root(verb),
        "declared" => match rest {
            [v, files @ ..] if v == "check" && !files.is_empty() => {
                let mut bad = Vec::new();
                for f in files {
                    match fili_firewall::declared::check(Path::new(f)) {
                        Ok(d) => println!("ok {f}: {} {}", d.allow.name(), d.program),
                        Err(e) => bad.push(e),
                    }
                }
                if bad.is_empty() { Ok(()) } else { Err(bad.join("\n")) }
            }
            _ => Err(USAGE.into()),
        },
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
