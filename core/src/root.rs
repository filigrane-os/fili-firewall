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

/// The mark of the setting "Ask for the administrator password to allow a program" (`fili-firewall-engine password ask`):
/// while it exists, data/polkit/60-fili-firewall.rules makes `apply` and `once` ask an administrator. Root writes it; the
/// path is written in that file too (the variable is for the tests only)
pub const ASK_MARK: &str = "/etc/filigrane/fili-firewall-ask-password";
pub fn ask_mark_path() -> String {
    env::var("FILI_FIREWALL_ASK_MARK").unwrap_or_else(|_| ASK_MARK.into())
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

// Runs this binary as root through pkexec (polkit decides: in the active session only `off` and `password-skip` ask for
// the password, and `apply` and `once` too once `password ask` is set).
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

#[cfg(test)]
mod tests {
    const POLICY: &str = include_str!("../../data/polkit/org.filigrane.douane.policy.in");
    const RULES: &str = include_str!("../../data/polkit/60-fili-firewall.rules");

    // (allow_any, allow_inactive, allow_active) of an action of the policy
    fn defaults(id: &str) -> (String, String, String) {
        let start =
            POLICY.find(&format!("<action id=\"org.filigrane.douane.{id}\">")).unwrap_or_else(|| panic!("no action {id}"));
        let action = &POLICY[start..start + POLICY[start..].find("</action>").unwrap()];
        let get = |tag: &str| {
            let open = format!("<{tag}>");
            let from = action.find(&open).unwrap() + open.len();
            action[from..from + action[from..].find('<').unwrap()].to_string()
        };
        assert!(action.contains(&format!("exec.argv1\">{id}</annotate>")), "{id}: argv1");
        (get("allow_any"), get("allow_inactive"), get("allow_active"))
    }

    // Adding, changing and removing rules and "Allow once" need no password in the active session; turning Douane off and
    // skipping the password again ask; nothing goes through without a password outside the active session
    #[test]
    fn policy_asks_only_to_turn_off() {
        for id in ["apply", "once", "tighten", "refresh", "on", "password-ask"] {
            assert_eq!(defaults(id).2, "yes", "{id}");
        }
        for id in ["off", "password-skip"] {
            assert_eq!(defaults(id).2, "auth_admin_keep", "{id}");
        }
        for id in ["apply", "once", "tighten", "refresh", "on", "off", "password-ask", "password-skip"] {
            let (any, inactive, _) = defaults(id);
            assert!(any == "no" || any.starts_with("auth_admin"), "{id}: {any}");
            assert!(inactive == "no" || inactive.starts_with("auth_admin"), "{id}: {inactive}");
        }
        assert_eq!(POLICY.matches("<action id=").count(), 8, "an action without a test");
    }

    // The polkit rule reads the mark the engine writes, and asks only for what allows more
    #[test]
    fn ask_rule_reads_the_mark_of_the_engine() {
        assert!(RULES.contains(&format!("\"{}\"", super::ASK_MARK)));
        assert!(RULES.contains("\"org.filigrane.douane.apply\"") && RULES.contains("\"org.filigrane.douane.once\""));
        assert!(RULES.contains("AUTH_ADMIN_KEEP") && !RULES.contains("Result.YES"));
    }
}
