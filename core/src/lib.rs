//! Douane (fili-firewall) without Qt: the programs in the kernel (bpf.rs, btf.rs, progs.rs, engine.rs), how a program is
//! recognised (ident.rs, apps.rs), the rules file (rules.rs), the refusals (watch.rs) and the brief
//! of "Ask Lia's opinion…" (opinion.rs). Used by `fili-firewall-engine`
//! (main.rs) and by the window (the crate above), which reads with it and changes through the engine.
pub mod apps;
// The kernel interfaces (bpf syscall, mount, statx, ioctl, ring buffer, epoll): the only modules with unsafe code, each
// block with a SAFETY comment
#[allow(unsafe_code)]
pub mod bpf;
pub mod btf;
pub mod declared;
#[allow(unsafe_code)]
pub mod engine;
pub mod i18n;
#[allow(unsafe_code)]
pub mod ident;
pub mod opinion;
#[allow(unsafe_code)]
pub mod progs;
pub mod root;
pub mod rules;
#[allow(unsafe_code)]
pub mod sys;
#[allow(unsafe_code)]
pub mod watch;
