//! Douane (fili-firewall) without Qt: the programs in the kernel (bpf.rs, btf.rs, progs.rs, engine.rs), how a program is
//! recognised (ident.rs, apps.rs), the rules file (rules.rs) and the refusals (watch.rs). Used by `fili-firewall-engine`
//! (main.rs) and by the window (the crate above), which reads with it and changes through the engine.
pub mod apps;
pub mod bpf;
pub mod btf;
pub mod declared;
pub mod engine;
pub mod i18n;
pub mod ident;
pub mod progs;
pub mod root;
pub mod rules;
pub mod watch;
