//! The rules the applications declare (docs/api.md of Filigrane, "Firewall"): an application ships
//! `shell/firewall/<program>.toml`, installed to /usr/share/filigrane/shell/firewall/, and Douane names none of them.
//!
//!   # What Facteur may send to the network
//!   allow = "all"                          # all, lan (local network only) or none
//!   why = "Fetches and sends your mail."   # one sentence, shown with the rule; why_fr translates it
//!   why_fr = "Relève et envoie votre courrier."
//!   program = "/usr/bin/fili-mail"         # optional: /usr/bin/<file name> when omitted
//!
//! A declaration counts only when its file and its program belong to root and nobody else may write them, and the program
//! lives under /usr: a file named like an application in ~/.local/bin gets nothing. It sits below the user's rules: a rule
//! the user wrote or answered for the same program always wins.
use crate::rules::{self, Rule, Verdict};
use std::{
    collections::BTreeMap,
    env, fs,
    os::unix::fs::MetadataExt,
    path::{Path, PathBuf},
};

const MAX_WHY: usize = 200;

pub fn dir() -> PathBuf {
    PathBuf::from(env::var("FILI_FIREWALL_DECLARED").unwrap_or_else(|_| "/usr/share/filigrane/shell/firewall".into()))
}

#[derive(Clone, Debug, PartialEq)]
pub struct Declaration {
    pub program: String,
    pub allow: Verdict,
    pub why: String,
    pub why_fr: String,
}

/// One declaration, `name` being its file name without `.toml`; the checks of the file system are `load`'s
pub fn parse(name: &str, text: &str) -> Result<Declaration, String> {
    let mut allow = None;
    let (mut why, mut why_fr, mut program) = (String::new(), String::new(), None);
    for (n, raw) in text.lines().enumerate() {
        let at = |e: String| format!("line {}: {e}", n + 1);
        let line = raw.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let (key, value) = line.split_once('=').ok_or_else(|| at("key = \"value\" expected".into()))?;
        let value = rules::value(value).map_err(at)?;
        match key.trim() {
            "allow" => {
                allow = Some(
                    Verdict::parse(&value)
                        .filter(|v| *v != Verdict::Sites)
                        .ok_or_else(|| at(format!("allow must be all, lan or none, not {value}")))?,
                )
            }
            "why" | "why_fr" => {
                if value.chars().count() > MAX_WHY || value.contains('\n') {
                    return Err(at(format!("{}: one line of at most {MAX_WHY} characters", key.trim())));
                }
                if key.trim() == "why" { why = value } else { why_fr = value }
            }
            "program" => program = Some(value),
            k => return Err(at(format!("unknown key {k}"))),
        }
    }
    let allow = allow.ok_or("no allow")?;
    if why.is_empty() {
        return Err("no why: say in one sentence what the network is for (or why there is none)".into());
    }
    if name.is_empty() || name.contains('/') {
        return Err(format!("not a program name: {name}"));
    }
    let program = program.unwrap_or_else(|| format!("/usr/bin/{name}"));
    rules::check_path(&program)?;
    if !program.starts_with("/usr/") {
        return Err(format!("{program}: a declared program lives under /usr"));
    }
    if rules::is_interpreter(&program) {
        return Err(format!("{program} runs scripts for other programs: it cannot have a rule of its own"));
    }
    Ok(Declaration { program, allow, why, why_fr })
}

// Root's, and nobody else may change it
fn owned_by_root(path: &Path) -> bool {
    fs::metadata(path).is_ok_and(|m| m.uid() == 0 && m.mode() & 0o022 == 0)
}

/// Every valid declaration of `dir`, one per program (the first file in name order wins), as rules of origin "package";
/// `french` picks the reason shown. A declaration that fails a check is left out, never half used
pub fn load_from(dir: &Path, french: bool) -> BTreeMap<String, Rule> {
    let mut out = BTreeMap::new();
    if !owned_by_root(dir) {
        return out;
    }
    let Ok(entries) = fs::read_dir(dir) else { return out };
    let mut files: Vec<PathBuf> =
        entries.flatten().map(|e| e.path()).filter(|p| p.extension().is_some_and(|x| x == "toml")).collect();
    files.sort();
    for file in files {
        // The file itself, not a link someone could point elsewhere
        if file.is_symlink() || !owned_by_root(&file) {
            continue;
        }
        let name = file.file_stem().map(|s| s.to_string_lossy().into_owned()).unwrap_or_default();
        let Ok(text) = fs::read_to_string(&file) else { continue };
        let Ok(d) = parse(&name, &text) else { continue };
        // The program, and the file its path leads to (a link in /usr/bin to /usr/lib), both root's
        let real = fs::canonicalize(&d.program).ok();
        if !owned_by_root(Path::new(&d.program)) || !real.as_deref().is_some_and(|r| r.starts_with("/usr/") && owned_by_root(r)) {
            continue;
        }
        let note = if french && !d.why_fr.is_empty() { d.why_fr } else { d.why };
        out.entry(d.program).or_insert(Rule {
            allow: d.allow,
            sites: Vec::new(),
            note,
            origin: "package".into(),
            date: String::new(),
        });
    }
    out
}

pub fn load() -> BTreeMap<String, Rule> {
    load_from(&dir(), crate::i18n::french())
}

/// `fili-firewall-engine declared check FILE...`: what the CI of an application runs on its declarations
pub fn check(file: &Path) -> Result<Declaration, String> {
    let name = file.file_stem().map(|s| s.to_string_lossy().into_owned()).unwrap_or_default();
    let text = fs::read_to_string(file).map_err(|e| format!("{}: {e}", file.display()))?;
    parse(&name, &text).map_err(|e| format!("{}: {e}", file.display()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_declaration_names_its_program_and_says_why() {
        let d = parse("fili-mail", "# Facteur\nallow = \"all\"\nwhy = \"Fetches mail.\"\nwhy_fr = \"Relève.\"\n").unwrap();
        assert_eq!(d.program, "/usr/bin/fili-mail");
        assert_eq!(d.allow, Verdict::All);
        assert_eq!(d.why_fr, "Relève.");
        let d = parse("x", "allow = \"lan\"\nwhy = \"y\"\nprogram = \"/usr/libexec/x-helper\"\n").unwrap();
        assert_eq!(d.program, "/usr/libexec/x-helper");
    }

    #[test]
    fn a_declaration_outside_usr_or_without_why_is_refused() {
        assert!(parse("x", "allow = \"all\"\n").is_err());
        assert!(parse("x", "allow = \"all\"\nwhy = \"y\"\nprogram = \"/home/u/.local/bin/x\"\n").is_err());
        assert!(parse("x", "allow = \"all\"\nwhy = \"y\"\nprogram = \"/usr/bin/../../home/x\"\n").is_err());
        assert!(parse("python3", "allow = \"all\"\nwhy = \"y\"\n").is_err());
        assert!(parse("x", "allow = \"maybe\"\nwhy = \"y\"\n").is_err());
        assert!(parse("x", "allow = \"all\"\nwhy = \"y\"\nmode = \"light\"\n").is_err());
    }

    #[test]
    fn a_folder_not_owned_by_root_gives_nothing() {
        let dir = std::env::temp_dir().join(format!("fili-firewall-declared-{}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();
        fs::write(dir.join("bash.toml"), "allow = \"none\"\nwhy = \"y\"\n").unwrap();
        // The tests run as a user: the folder is theirs
        if unsafe { libc::geteuid() } != 0 {
            assert!(load_from(&dir, false).is_empty());
        }
        fs::remove_dir_all(&dir).unwrap();
    }
}
