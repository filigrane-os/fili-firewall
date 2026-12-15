// Names for programs: the name of the application in its launcher (.desktop), in the user's language when it has one, so a
// notification says "Épreuve" and not "fili-preview"; the file name otherwise. Also turns what the user typed (a path, a
// command, an application name) into the path of a program.
use std::{env, fs, path::Path, path::PathBuf};

fn data_dirs() -> Vec<PathBuf> {
    let home = env::var("XDG_DATA_HOME")
        .map(PathBuf::from)
        .unwrap_or_else(|_| PathBuf::from(env::var("HOME").unwrap_or_default()).join(".local/share"));
    let system = env::var("XDG_DATA_DIRS").unwrap_or_else(|_| "/usr/local/share:/usr/share".into());
    std::iter::once(home).chain(system.split(':').filter(|s| !s.is_empty()).map(PathBuf::from)).collect()
}

fn lang() -> String {
    let l = env::var("LC_ALL")
        .ok()
        .filter(|s| !s.is_empty())
        .or_else(|| env::var("LC_MESSAGES").ok().filter(|s| !s.is_empty()))
        .or_else(|| env::var("LANG").ok())
        .unwrap_or_default();
    l.split(['_', '.', '@']).next().unwrap_or("").to_string()
}

pub struct Launcher {
    pub id: String,
    pub name: String,
    pub exec: PathBuf,
}

// The first word of Exec, found in PATH when it is a bare name, links resolved
fn exec_path(exec: &str) -> Option<PathBuf> {
    let first = exec.split_whitespace().find(|w| !w.contains('='))?.trim_matches('"');
    which(first)
}

pub fn which(cmd: &str) -> Option<PathBuf> {
    if cmd.contains('/') {
        return fs::canonicalize(cmd).ok().map(|c| stable(&c));
    }
    let found = env::var("PATH").ok()?.split(':').map(|d| Path::new(d).join(cmd)).find(|p| p.is_file())?;
    let real = fs::canonicalize(&found).ok()?;
    Some(if found.is_symlink() && updates_itself(&real) { found } else { real })
}

// A program that updates itself puts each version in a folder of its own (~/.local/share/claude/versions/2.1.348) and
// moves a link (~/.local/bin/claude): the application is the link, not the version. Only for programs in a home or
// in /opt; those of the packages keep their own path (xbps replaces the file in place)
fn updates_itself(real: &Path) -> bool {
    real.starts_with("/home") || real.starts_with("/opt") || real.starts_with("/root")
}

// The name a rule should keep for this program: the link of PATH that leads to it, when it updates itself
pub fn stable(real: &Path) -> PathBuf {
    if !updates_itself(real) {
        return real.to_path_buf();
    }
    let mut dirs: Vec<PathBuf> =
        env::var("PATH").unwrap_or_default().split(':').filter(|d| d.starts_with('/')).map(PathBuf::from).collect();
    if let Ok(home) = env::var("HOME") {
        dirs.push(Path::new(&home).join(".local/bin"));
    }
    link_in(real, &dirs).unwrap_or_else(|| real.to_path_buf())
}

fn link_in(real: &Path, dirs: &[PathBuf]) -> Option<PathBuf> {
    for dir in dirs {
        let Ok(entries) = fs::read_dir(&dir) else { continue };
        for e in entries.flatten() {
            let p = e.path();
            if p.is_symlink() && fs::canonicalize(&p).is_ok_and(|c| c == real) {
                return Some(p);
            }
        }
    }
    None
}

fn parse(id: &str, text: &str, lang: &str) -> Option<Launcher> {
    let (mut name, mut local, mut exec) = (None, None, None);
    let mut main = false;
    for line in text.lines() {
        if line.starts_with('[') {
            main = line == "[Desktop Entry]";
            continue;
        }
        if !main {
            continue;
        }
        if let Some((k, v)) = line.split_once('=') {
            match k.trim() {
                "Name" => name = Some(v.trim().to_string()),
                "Exec" => exec = Some(v.trim().to_string()),
                k if !lang.is_empty() && k == format!("Name[{lang}]") => local = Some(v.trim().to_string()),
                _ => {}
            }
        }
    }
    Some(Launcher { id: id.to_string(), name: local.or(name)?, exec: exec_path(&exec?)? })
}

pub fn launchers() -> Vec<Launcher> {
    let lang = lang();
    let mut out: Vec<Launcher> = Vec::new();
    for dir in data_dirs() {
        let Ok(entries) = fs::read_dir(dir.join("applications")) else { continue };
        for e in entries.flatten() {
            let name = e.file_name().to_string_lossy().into_owned();
            let Some(id) = name.strip_suffix(".desktop") else { continue };
            if out.iter().any(|l| l.id == id) {
                continue; // the user's own launcher hides the system one
            }
            if let Some(l) = fs::read_to_string(e.path()).ok().and_then(|t| parse(id, &t, &lang)) {
                out.push(l);
            }
        }
    }
    out
}

// The name to show for a program
pub fn name_of(path: &str, launchers: &[Launcher]) -> String {
    launchers
        .iter()
        .find(|l| l.exec == Path::new(path))
        .map(|l| l.name.clone())
        .unwrap_or_else(|| path.rsplit('/').next().unwrap_or(path).to_string())
}

// What the user typed: a path, a command in PATH, a launcher id (fili-preview) or an application name (Épreuve)
pub fn resolve(what: &str, launchers: &[Launcher]) -> Option<PathBuf> {
    if let Some(p) = which(what) {
        return Some(p);
    }
    let low = what.to_lowercase();
    launchers.iter().find(|l| l.id == what || l.name.to_lowercase() == low).map(|l| l.exec.clone())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_program_that_updates_itself_keeps_the_name_of_its_link() {
        assert!(updates_itself(Path::new("/home/u/.local/share/claude/versions/2.1.348")));
        assert!(!updates_itself(Path::new("/usr/bin/fili-mail")));
        let dir = env::temp_dir().join(format!("fili-firewall-links-{}", std::process::id()));
        let (versions, bin) = (dir.join("versions"), dir.join("bin"));
        fs::create_dir_all(&versions).unwrap();
        fs::create_dir_all(&bin).unwrap();
        fs::write(versions.join("2.1.348"), "").unwrap();
        std::os::unix::fs::symlink(versions.join("2.1.348"), bin.join("claude")).unwrap();
        let real = fs::canonicalize(versions.join("2.1.348")).unwrap();
        assert_eq!(link_in(&real, &[bin.clone()]), Some(bin.join("claude")));
        assert_eq!(link_in(&real, &[versions.clone()]), None);
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn a_launcher_gives_its_name_in_the_language() {
        let t = "[Desktop Entry]\nName=Preview\nName[fr]=Épreuve\nExec=/bin/true %f\n[Desktop Action x]\nName=Other\n";
        let l = parse("fili-preview", t, "fr").unwrap();
        assert_eq!(l.name, "Épreuve");
        assert_eq!(parse("fili-preview", t, "de").unwrap().name, "Preview");
        let exec = l.exec.to_string_lossy().into_owned();
        assert_eq!(name_of(&exec, &[l]), "Épreuve");
        assert_eq!(name_of("/usr/bin/curl", &[]), "curl");
        assert!(parse("x", "[Desktop Entry]\nName=X\n", "fr").is_none());
    }
}
