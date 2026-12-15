//! Douane (fili-firewall): the window. `fili-firewall ctl` (the command of Filigrane) hands over to this program, which
//! talks to an open window.

mod bridge;
mod context;
mod ctl;
mod gui;
mod i18n;
mod logs;
mod theme;
mod window;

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
