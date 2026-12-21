//! What runs as root and where its rules live: the root copy of the rules, read and written whole, and the way back
//! into this program as root (pkexec, polkit decides). Only `fili-firewall-engine` calls `run_root`: it starts itself.
use crate::{i18n::tr, rules};
use std::{
    env, fs,
    io::{self, Write},
    path::Path,
    process::{Command, Stdio},
};

pub fn root_rules_path() -> String {
    env::var("FILI_FIREWALL_ROOT_RULES").unwrap_or_else(|_| "/etc/filigrane/fili-firewall.toml".into())
}

/// The mark of `fili-firewall-engine off`: while it exists, the service does not load the engine (kept across restarts)
pub fn off_mark_path() -> String {
    env::var("FILI_FIREWALL_OFF_MARK").unwrap_or_else(|_| "/var/lib/fili-firewall/off".into())
}

/// A rules file, with what the applications declare beside it (`rules::Rules::declared`)
pub fn read_rules(path: &Path) -> Result<rules::Rules, String> {
    let mut r = match fs::read_to_string(path) {
        Ok(t) => rules::parse(&t).map_err(|e| format!("{}: {e}", path.display()))?,
        Err(e) if e.kind() == io::ErrorKind::NotFound => rules::Rules::default(),
        Err(e) => return Err(format!("{}: {e}", path.display())),
    };
    r.declared = crate::declared::load();
    Ok(r)
}

pub fn write_atomic(path: &Path, text: &str, mode: u32) -> io::Result<()> {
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
        Some(126 | 127) if how == "pkexec" => Err(tr("not authorised", &[])),
        _ => Err(tr("the change was not applied", &[])),
    }
}
