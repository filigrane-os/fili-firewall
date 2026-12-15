//! What the window shows, for whoever asks (`fili-context`, Mod+Y: "this application" means something to the assistant). The
//! file `$XDG_RUNTIME_DIR/fili/context/<pid>.json` is written, atomically, on each change and removed on exit
//! (docs/api.md of the distribution).

use serde_json::{Value, json};
use std::{fs, path::PathBuf};

fn path() -> Option<PathBuf> {
    Some(PathBuf::from(std::env::var_os("XDG_RUNTIME_DIR")?).join("fili/context").join(format!("{}.json", std::process::id())))
}

/// `state`: the page, the selected program and its rule
pub fn publish(state: &str) {
    let (Some(p), Ok(Value::Object(mut s))) = (path(), serde_json::from_str::<Value>(state)) else { return };
    s.insert("app".into(), json!("Douane"));
    s.insert("pid".into(), json!(std::process::id()));
    s.insert(
        "about".into(),
        json!("Douane decides what each program may send to the network: everywhere (all), this network only (lan) or nothing (none); without a rule a program goes everywhere. `page` is what is on screen (programs, refused, ports), `selected` the program in the detail panel and its rule. Read with `fili-firewall rule list --json` and `fili-firewall refusals --json`; change with `fili-firewall rule set PROGRAM VERDICT`, `fili-firewall rule rm PROGRAM` (a widening asks for the password). Incoming ports: `fili-firewall list`, `fili-firewall open|close`."),
    );
    let text = Value::Object(s).to_string();
    if text.len() > 60_000 {
        return;
    }
    if let Some(dir) = p.parent() {
        let _ = fs::create_dir_all(dir);
    }
    let tmp = p.with_extension("json.new");
    if fs::write(&tmp, text).is_ok() {
        let _ = fs::rename(&tmp, &p);
    }
}

pub fn clear() {
    if let Some(p) = path() {
        let _ = fs::remove_file(p);
    }
}
