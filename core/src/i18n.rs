// Messages in English, translated by i18n/<language>.json (built in: the engine has no data folder of its own)
use std::{collections::HashMap, env, sync::OnceLock};

const FR: &str = include_str!("../../i18n/fr.json");

// {"English": "Translation", ...}: strings with \" \\ \n escapes, nothing else
fn parse(text: &str) -> HashMap<String, String> {
    let mut out = HashMap::new();
    let mut strings = Vec::new();
    let mut chars = text.chars();
    while let Some(c) = chars.next() {
        if c != '"' {
            continue;
        }
        let mut s = String::new();
        while let Some(c) = chars.next() {
            match c {
                '"' => break,
                '\\' => match chars.next() {
                    Some('n') => s.push('\n'),
                    Some(c) => s.push(c),
                    None => break,
                },
                c => s.push(c),
            }
        }
        strings.push(s);
        if strings.len() == 2 {
            let v = strings.pop().unwrap();
            out.insert(strings.pop().unwrap(), v);
        }
    }
    out
}

// The language chosen in Filigrane (FILI_LANG, then ~/.local/state/filigrane/locale, as the other applications), else the
// locale; the tests keep the English texts of the code
fn lang() -> String {
    if cfg!(test) {
        return "en".into();
    }
    let state = env::var("XDG_STATE_HOME").unwrap_or_else(|_| format!("{}/.local/state", env::var("HOME").unwrap_or_default()));
    let chosen = std::fs::read_to_string(format!("{state}/filigrane/locale")).map(|s| s.trim().to_string()).unwrap_or_default();
    env::var("FILI_LANG")
        .ok()
        .filter(|v| !v.is_empty())
        .or(Some(chosen).filter(|v| !v.is_empty()))
        .or_else(|| ["LC_ALL", "LC_MESSAGES", "LANG"].iter().find_map(|k| env::var(k).ok().filter(|v| !v.is_empty())))
        .unwrap_or_default()
}

/// Whether the user reads French (the texts that come with their translation, as the declarations of the applications)
pub fn french() -> bool {
    lang().starts_with("fr")
}

fn table() -> &'static HashMap<String, String> {
    static T: OnceLock<HashMap<String, String>> = OnceLock::new();
    T.get_or_init(|| if lang().starts_with("fr") { parse(FR) } else { HashMap::new() })
}

// The message in the user's language; `{}` are replaced in order by `args`
pub fn tr(msg: &str, args: &[&str]) -> String {
    let mut s = table().get(msg).cloned().unwrap_or_else(|| msg.to_string());
    for a in args {
        if let Some(i) = s.find("{}") {
            s.replace_range(i..i + 2, a);
        }
    }
    s
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_french_file_is_read() {
        let t = parse(FR);
        assert!(!t.is_empty());
        assert!(t.values().all(|v| !v.is_empty()));
        // Every placeholder of the English text is kept in the translation
        for (k, v) in &t {
            assert_eq!(k.matches("{}").count(), v.matches("{}").count(), "{k}");
        }
        assert_eq!(parse(r#"{"a \"b\"": "c\nd"}"#)["a \"b\""], "c\nd");
    }
}
