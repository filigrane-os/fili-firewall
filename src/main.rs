//! Douane (fili-firewall): the window. `fili-firewall ctl` (the command of Filigrane) hands over to this program, which
//! talks to an open window.

// The cxx-qt bridge: its generated glue is unsafe by nature (cxx-qt-build accepts no attribute on the bridge itself, hence
// on the module); the hand-written code of the file has no unsafe block. The generated constructor returns a Box.
#[allow(unsafe_code, clippy::unnecessary_box_returns)]
mod bridge;
mod context;
mod ctl;
mod gui;
mod i18n;
mod logs;
mod theme;
mod window;
// The FFI calls without a safe wrapper (libc, a Qt symbol): the only unsafe code outside the cxx-qt bridge
#[allow(unsafe_code)]
mod sys;

use fili_ui as _;

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.first().is_none_or(|a| a != "ctl") {
        gui::run();
    }
    match ctl::client(&args[1..]) {
        Ok(answer) => println!("{answer}"),
        Err(e) => {
            eprintln!("fili-firewall ctl: {e}");
            std::process::exit(1);
        }
    }
}
