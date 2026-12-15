// The watcher of the user (`fili-firewall-engine watch`, started at login): it waits on the ring buffer of refusals, nothing
// runs in between. For each refusal it adds one to the counts of the day (~/.local/state/filigrane/fili-firewall/refusals.tsv),
// publishes a `fili-event` and, at most once per program per hour (per day in light mode), sends a notification: a refused
// application looks broken otherwise. It also watches the folders of the programs that have a rule: a package update puts a
// new file (a new inode) in place, and the kernel would no longer recognise the program; the watcher then asks root to read
// the rules again (`refresh`, allowed without a password, it changes nothing but the map).
use crate::{apps, bpf, engine, i18n::tr, progs, rules};
use std::{
    collections::{BTreeMap, HashMap},
    env, fs, io,
    os::unix::io::{AsRawFd, RawFd},
    path::{Path, PathBuf},
    process::{Command, Stdio},
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

pub fn state_dir() -> PathBuf {
    let base = env::var("XDG_STATE_HOME")
        .map(PathBuf::from)
        .unwrap_or_else(|_| PathBuf::from(env::var("HOME").unwrap_or_default()).join(".local/state"));
    base.join("filigrane/fili-firewall")
}

pub fn today() -> String {
    let secs = SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0) as libc::time_t;
    // SAFETY: localtime_r fills the zeroed structure
    let tm = unsafe {
        let mut tm: libc::tm = std::mem::zeroed();
        libc::localtime_r(&secs, &mut tm);
        tm
    };
    format!("{:04}-{:02}-{:02}", tm.tm_year + 1900, tm.tm_mon + 1, tm.tm_mday)
}

// ---- counts: "day<TAB>program<TAB>count", the last 30 days ----

pub type Counts = BTreeMap<(String, String), u64>;

pub fn read_counts(path: &Path) -> Counts {
    let mut c = Counts::new();
    for line in fs::read_to_string(path).unwrap_or_default().lines() {
        let f: Vec<&str> = line.split('\t').collect();
        if let [day, prog, n] = f[..] {
            if let Ok(n) = n.parse() {
                c.insert((day.to_string(), prog.to_string()), n);
            }
        }
    }
    c
}

fn write_counts(path: &Path, c: &Counts) -> io::Result<()> {
    let mut days: Vec<&String> = c.keys().map(|(d, _)| d).collect();
    days.dedup();
    let keep = days.iter().rev().nth(29).map(|d| d.as_str()).unwrap_or("");
    let text: String = c.iter().filter(|((d, _), _)| d.as_str() >= keep).map(|((d, p), n)| format!("{d}\t{p}\t{n}\n")).collect();
    fs::create_dir_all(path.parent().unwrap())?;
    let tmp = path.with_extension("tmp");
    fs::write(&tmp, text)?;
    fs::rename(tmp, path)
}

// ---- the ring buffer, read as the kernel lays it out: a consumer page, then a producer page and the data twice ----

struct Ring {
    fd: std::os::unix::io::OwnedFd,
    consumer: *mut u64,
    producer: *const u64,
    data: *const u8,
    mask: u64,
}

impl Ring {
    fn open() -> io::Result<Ring> {
        let fd = bpf::get(&engine::events_pin(), 0)?;
        // SAFETY: the sizes are those of the ring buffer the engine created; the kernel checks them
        unsafe {
            let page = libc::sysconf(libc::_SC_PAGESIZE) as usize;
            let size = engine::EVENTS_SIZE as usize;
            let c =
                libc::mmap(std::ptr::null_mut(), page, libc::PROT_READ | libc::PROT_WRITE, libc::MAP_SHARED, fd.as_raw_fd(), 0);
            if c == libc::MAP_FAILED {
                return Err(io::Error::last_os_error());
            }
            let p =
                libc::mmap(std::ptr::null_mut(), page + 2 * size, libc::PROT_READ, libc::MAP_SHARED, fd.as_raw_fd(), page as i64);
            if p == libc::MAP_FAILED {
                return Err(io::Error::last_os_error());
            }
            Ok(Ring {
                fd,
                consumer: c as *mut u64,
                producer: p as *const u64,
                data: (p as *const u8).add(page),
                mask: size as u64 - 1,
            })
        }
    }

    // Every complete record since the last call
    fn drain(&mut self) -> Vec<progs::Event> {
        const BUSY: u32 = 1 << 31;
        const DISCARD: u32 = 1 << 30;
        let mut out = Vec::new();
        // SAFETY: positions and records are read from the mapped pages with the ordering the kernel documents
        unsafe {
            let mut cons = std::ptr::read_volatile(self.consumer);
            loop {
                std::sync::atomic::fence(std::sync::atomic::Ordering::Acquire);
                let prod = std::ptr::read_volatile(self.producer);
                if cons >= prod {
                    break;
                }
                let head = self.data.add((cons & self.mask) as usize);
                let len = std::ptr::read_volatile(head as *const u32);
                if len & BUSY != 0 {
                    break;
                }
                let n = (len & !(BUSY | DISCARD)) as usize;
                if len & DISCARD == 0 {
                    let rec = std::slice::from_raw_parts(head.add(8), n);
                    out.extend(progs::Event::from_bytes(rec));
                }
                cons += ((n + 8 + 7) & !7) as u64;
                std::sync::atomic::fence(std::sync::atomic::Ordering::Release);
                std::ptr::write_volatile(self.consumer, cons);
            }
        }
        out
    }
}

// ---- who was refused ----

fn program_of(e: &progs::Event) -> String {
    fs::read_link(format!("/proc/{}/exe", e.pid))
        .ok()
        .map(|p| p.to_string_lossy().trim_end_matches(" (deleted)").to_string())
        .unwrap_or_else(|| e.program())
}

pub fn user_rules_path() -> PathBuf {
    let base = env::var("XDG_CONFIG_HOME")
        .map(PathBuf::from)
        .unwrap_or_else(|_| PathBuf::from(env::var("HOME").unwrap_or_default()).join(".config"));
    base.join("filigrane/fili-firewall.toml")
}

fn mode() -> rules::Mode {
    fs::read_to_string(user_rules_path()).ok().and_then(|t| rules::parse(&t).ok()).map_or(rules::Mode::Light, |r| r.mode)
}

fn spawn(cmd: &str, args: &[&str]) {
    let _ = Command::new(cmd).args(args).stdin(Stdio::null()).stdout(Stdio::null()).stderr(Stdio::null()).spawn();
}

fn json_string(s: &str) -> String {
    let mut o = String::from("\"");
    for c in s.chars() {
        match c {
            '"' => o.push_str("\\\""),
            '\\' => o.push_str("\\\\"),
            c if (c as u32) < 0x20 => o.push_str(&format!("\\u{:04x}", c as u32)),
            c => o.push(c),
        }
    }
    o.push('"');
    o
}

struct Notifier {
    last: HashMap<String, Instant>,
    launchers: Vec<apps::Launcher>,
}

impl Notifier {
    fn refused(&mut self, e: &progs::Event, counts: &mut Counts) {
        let path = program_of(e);
        *counts.entry((today(), path.clone())).or_insert(0) += 1;
        let data =
            format!("{{\"program\":{},\"pid\":{},\"family\":{},\"port\":{}}}", json_string(&path), e.pid, e.family, e.port());
        spawn("fili-event", &["emit", "firewall.refused", &data]);
        let every = if mode() == rules::Mode::Light { Duration::from_secs(86400) } else { Duration::from_secs(3600) };
        if self.last.get(&path).is_some_and(|t| t.elapsed() < every) {
            return;
        }
        self.last.insert(path.clone(), Instant::now());
        let name = apps::name_of(&path, &self.launchers);
        spawn(
            "notify-send",
            &[
                "-a",
                "Douane",
                "-i",
                "fili-firewall",
                &tr("{} was refused the network", &[&name]),
                &tr("Douane blocked its connection, as its rule says. Change the rule: fili-firewall rule set {}", &[&path]),
            ],
        );
    }
}

// ---- package updates ----

const IN_CLOSE_WRITE: u32 = 0x8;
const IN_MOVED_TO: u32 = 0x80;
const IN_CREATE: u32 = 0x100;
const IN_ATTRIB: u32 = 0x4;

fn root_rules() -> rules::Rules {
    fs::read_to_string(crate::root::root_rules_path()).ok().and_then(|t| rules::parse(&t).ok()).unwrap_or_default()
}

// (descriptor of the watch, file name) of every program with a rule, plus the rules file of root itself
fn watch_folders(fd: RawFd, r: &rules::Rules) -> Vec<(i32, String)> {
    let mut out = Vec::new();
    let root = crate::root::root_rules_path();
    for path in r.apps.keys().map(String::as_str).chain(std::iter::once(root.as_str())) {
        let p = Path::new(path);
        let (Some(dir), Some(name)) = (p.parent(), p.file_name()) else { continue };
        let Ok(c) = std::ffi::CString::new(dir.as_os_str().as_encoded_bytes()) else { continue };
        // SAFETY: a valid descriptor and path; the same folder twice returns the same watch
        let wd = unsafe { libc::inotify_add_watch(fd, c.as_ptr(), IN_CLOSE_WRITE | IN_MOVED_TO | IN_CREATE | IN_ATTRIB) };
        if wd >= 0 {
            out.push((wd, name.to_string_lossy().into_owned()));
        }
    }
    out
}

fn refresh_by_root() {
    let _ = crate::root::run_root(&["refresh"], None);
}

pub fn run() -> io::Result<()> {
    // Children (notifications, events) are reaped by the kernel
    // SAFETY: setting a signal disposition
    unsafe { libc::signal(libc::SIGCHLD, libc::SIG_IGN) };
    let mut ring = loop {
        match Ring::open() {
            Ok(r) => break r,
            // The engine is loaded at boot; a watcher started before it, or after an `unload`, waits for it
            Err(_) => std::thread::sleep(Duration::from_secs(30)),
        }
    };
    // SAFETY: plain descriptors, owned by this function until the process ends
    let (ep, ino) =
        unsafe { (libc::epoll_create1(libc::EPOLL_CLOEXEC), libc::inotify_init1(libc::IN_CLOEXEC | libc::IN_NONBLOCK)) };
    if ep < 0 || ino < 0 {
        return Err(io::Error::last_os_error());
    }
    for (fd, tag) in [(ring.fd.as_raw_fd(), 0u64), (ino, 1u64)] {
        let mut ev = libc::epoll_event { events: libc::EPOLLIN as u32, u64: tag };
        // SAFETY: valid descriptors
        if unsafe { libc::epoll_ctl(ep, libc::EPOLL_CTL_ADD, fd, &mut ev) } != 0 {
            return Err(io::Error::last_os_error());
        }
    }
    let mut watched = watch_folders(ino, &root_rules());
    let mut notifier = Notifier { last: HashMap::new(), launchers: apps::launchers() };
    let counts_path = state_dir().join("refusals.tsv");
    let mut pending: Option<Instant> = None;
    let mut events = [libc::epoll_event { events: 0, u64: 0 }; 4];
    loop {
        let timeout = pending.map_or(-1, |t| 2000i32.saturating_sub(t.elapsed().as_millis() as i32).max(0));
        // SAFETY: the buffer holds 4 events
        let n = unsafe { libc::epoll_wait(ep, events.as_mut_ptr(), 4, timeout) };
        if n < 0 {
            let e = io::Error::last_os_error();
            if e.kind() == io::ErrorKind::Interrupted {
                continue;
            }
            return Err(e);
        }
        for ev in &events[..n as usize] {
            if ev.u64 == 0 {
                let refused = ring.drain();
                if !refused.is_empty() {
                    let mut counts = read_counts(&counts_path);
                    for e in &refused {
                        notifier.refused(e, &mut counts);
                    }
                    let _ = write_counts(&counts_path, &counts);
                }
            } else {
                let mut buf = [0u8; 4096];
                loop {
                    // SAFETY: reads into the buffer
                    let len = unsafe { libc::read(ino, buf.as_mut_ptr().cast(), buf.len()) };
                    if len <= 0 {
                        break;
                    }
                    let mut at = 0usize;
                    while at + 16 <= len as usize {
                        let wd = i32::from_ne_bytes(buf[at..at + 4].try_into().unwrap());
                        let nlen = u32::from_ne_bytes(buf[at + 12..at + 16].try_into().unwrap()) as usize;
                        let name = String::from_utf8_lossy(&buf[at + 16..at + 16 + nlen]).trim_end_matches('\0').to_string();
                        if watched.iter().any(|(w, n)| *w == wd && *n == name) {
                            pending = Some(Instant::now());
                        }
                        at += 16 + nlen;
                    }
                }
            }
        }
        if pending.is_some_and(|t| t.elapsed() >= Duration::from_secs(2)) {
            pending = None;
            refresh_by_root();
            watched = watch_folders(ino, &root_rules());
            notifier.launchers = apps::launchers();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn counts_keep_thirty_days() {
        let dir = env::temp_dir().join(format!("fili-firewall-test-{}", std::process::id()));
        let path = dir.join("refusals.tsv");
        let mut c = Counts::new();
        for d in 1..=40 {
            c.insert((format!("2026-11-{d:02}"), "/usr/bin/curl".into()), d);
        }
        write_counts(&path, &c).unwrap();
        let back = read_counts(&path);
        assert_eq!(back.len(), 30);
        assert_eq!(back.keys().next().unwrap().0, "2026-11-11");
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn strings_are_escaped_for_json() {
        assert_eq!(json_string("a\"b\\c\n"), "\"a\\\"b\\\\c\\u000a\"");
    }
}
