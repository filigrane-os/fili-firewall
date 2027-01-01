//! The window: one per session, drawn by `qml/Main.qml`.

use crate::{context, ctl, logs, theme, window};
use cxx_qt_lib::{QGuiApplication, QQmlApplicationEngine, QString, QUrl};

pub fn run() -> ! {
    // One window: a second launch brings the open one to the front. A picture of the window (--shot) is always a new one
    let asking = std::env::args().any(|a| a == "--ask");
    if !asking
        && !std::env::args().any(|a| a == "--shot")
        && let Some(pid) = ctl::windows().first()
        && window::focus_pid(*pid)
    {
        std::process::exit(0);
    }
    logs::init("fili-firewall", "filigrane-os/fili-firewall", env!("CARGO_PKG_VERSION"), theme::incidents_on());
    logs::capture_qt();
    let mut app = QGuiApplication::new();
    QGuiApplication::set_desktop_file_name(&QString::from("fili-firewall"));
    // A question of the watcher (`--ask JSON`) is a small window of its own; it must not take the context of the big one
    let main = if asking { "AskWindow.qml" } else { "Main.qml" };
    let mut engine = QQmlApplicationEngine::new();
    if let Some(mut engine) = engine.as_mut() {
        // Development (`make run`): the QML is read from the source folders instead of the binary
        if let Ok(dir) = std::env::var("FILI_UI_QML") {
            engine.as_mut().add_import_path(&QString::from(&dir));
        }
        match std::env::var("FILI_QML_DIR") {
            Ok(dir) => engine.load(&QUrl::from(&format!("file://{dir}/{main}"))),
            Err(_) => engine.load(&QUrl::from(&format!("qrc:/qt/qml/Fili/Firewall/qml/{main}"))),
        }
    }
    let code = app.as_mut().map_or(1, |app| app.exec());
    if !asking {
        context::clear();
    }
    std::process::exit(code);
}

#[cfg(test)]
mod tests {
    use std::fs;

    // Every QML file of the window
    fn all_qml() -> String {
        let dir = format!("{}/qml", env!("CARGO_MANIFEST_DIR"));
        fs::read_dir(dir).unwrap().map(|f| fs::read_to_string(f.unwrap().path()).unwrap()).collect()
    }

    fn read(rel: &str) -> String {
        fs::read_to_string(format!("{}/{rel}", env!("CARGO_MANIFEST_DIR"))).unwrap()
    }

    // A misspelled token does not fail at run time: the item just stays transparent
    #[test]
    fn every_theme_token_used_in_qml_is_defined() {
        let defined: Vec<String> = fs::read_to_string(env!("FILI_UI_THEME_QML"))
            .unwrap()
            .lines()
            .filter_map(|l| l.trim().strip_prefix("readonly property "))
            .filter_map(|l| Some(l.split(':').next()?.split_whitespace().last()?.to_string()))
            .chain(["alpha".to_string()])
            .collect();
        let text = all_qml();
        for (i, _) in text.match_indices("FiliTheme.") {
            let name: String = text[i + 10..].chars().take_while(|c| c.is_alphanumeric() || *c == '_').collect();
            assert!(defined.contains(&name), "FiliTheme.{name} is not defined");
        }
    }

    // An icon of the QML that the kit does not have draws nothing, silently
    #[test]
    fn every_icon_named_is_in_the_kit() {
        let kit = fs::read_to_string(std::path::Path::new(env!("FILI_UI_THEME_QML")).with_file_name("FiliIcon.qml")).unwrap();
        let mut names: Vec<String> = Vec::new();
        let qml = all_qml();
        for key in ["name: \"", "iconName: \""] {
            for (i, _) in qml.match_indices(key) {
                names.push(qml[i + key.len()..].chars().take_while(|c| *c != '"').collect());
            }
        }
        names.retain(|n| !n.is_empty() && n.chars().all(|c| c.is_ascii_lowercase() || c == '-'));
        for n in names {
            assert!(kit.contains(&format!("\"{n}\":")), "icon {n:?} is not in FiliIcon of the kit");
        }
    }

    // A function the QML calls but that is not exposed is a run-time TypeError that no other test sees
    #[test]
    fn every_function_called_by_the_qml_is_exposed() {
        let bridge = read("src/bridge.rs");
        let qml = all_qml();
        for object in ["Fili.", "douane.", "engine."] {
            for (i, _) in qml.match_indices(object) {
                let name: String = qml[i + object.len()..].chars().take_while(|c| c.is_alphanumeric()).collect();
                if !qml[i + object.len() + name.len()..].starts_with('(') {
                    continue;
                }
                let snake: String = name
                    .chars()
                    .flat_map(|c| if c.is_uppercase() { vec!['_', c.to_ascii_lowercase()] } else { vec![c] })
                    .collect();
                assert!(bridge.contains(&format!("fn {snake}(")), "{object}{name}() is called but not in the bridge");
            }
        }
    }
}
