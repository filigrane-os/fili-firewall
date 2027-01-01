// The engine in the kernel: loading the four programs on the root cgroup, the rules map they read, the ring buffer of
// refusals, and keeping the map in step with the rules root installed. Everything is pinned under /sys/fs/bpf/fili-firewall:
// removing that folder detaches it all. Run as root, once at boot (runit service `fili-firewall`), then after each change of
// the rules; nothing of ours stays running as root.
use crate::{bpf, btf, ident, progs, rules};
use std::fmt::Write as _;
use std::{
    ffi::CString,
    fs, io, mem,
    os::unix::fs::PermissionsExt,
    os::unix::io::{AsRawFd, OwnedFd},
    path::Path,
};

/// The size of a scratch record, as the kernel takes it (272 bytes: the cast cannot truncate)
#[allow(clippy::cast_possible_truncation)]
const SCRATCH: u32 = progs::SCRATCH as u32;

/// One path per line, each ended by a newline
fn lines<S: AsRef<str>>(list: &[S]) -> String {
    list.iter().fold(String::new(), |mut out, p| {
        out.push_str(p.as_ref());
        out.push('\n');
        out
    })
}

pub const BPFFS: &str = "/sys/fs/bpf";
pub const ROOT_CGROUP: &str = "/sys/fs/cgroup";
// 512 rules: the cast cannot truncate (checked at compile time below)
#[allow(clippy::cast_possible_truncation)]
pub const RULES_ENTRIES: u32 = rules::MAX_RULES as u32 * 2;
pub const SEEN_ENTRIES: u32 = 4096;
pub const EVENTS_SIZE: u32 = 64 * 1024;
// Sites: names of the rules, addresses they resolved to (LRU: the oldest go first), name servers
pub const NAMES_ENTRIES: u32 = 4096;
pub const ADDRS_ENTRIES: u32 = 4096;
pub // Sockets of "sites" programs that asked a resolver (by cookie), the oldest forgotten first
const DNS_ENTRIES: u32 = 1024;
const RESOLVERS_ENTRIES: u32 = 16;
const PROG_CGROUP_SKB: u32 = 8;
const INET_INGRESS: u32 = 0;

const PROG_SOCK_ADDR: u32 = 18;
const INET4_CONNECT: u32 = 10;
const INET6_CONNECT: u32 = 11;
const UDP4_SENDMSG: u32 = 14;
const UDP6_SENDMSG: u32 = 15;

// Where the engine is pinned; tests use another folder and attach to a cgroup of their own
pub fn pin_dir() -> String {
    std::env::var("FILI_FIREWALL_PIN").unwrap_or_else(|_| format!("{BPFFS}/fili-firewall"))
}
pub fn rules_pin() -> String {
    format!("{}/rules", pin_dir())
}
pub fn events_pin() -> String {
    format!("{}/events", pin_dir())
}
fn pin(name: &str) -> String {
    format!("{}/{name}", pin_dir())
}
// The name servers the programs of a "sites" rule may ask: those of resolv.conf, as 16-byte addresses
pub fn resolv_path() -> String {
    std::env::var("FILI_FIREWALL_RESOLV").unwrap_or_else(|_| "/etc/resolv.conf".into())
}
pub fn resolvers(text: &str) -> Vec<[u8; 16]> {
    let mut out = Vec::new();
    for line in text.lines() {
        let mut words = line.split_whitespace();
        if words.next() != Some("nameserver") {
            continue;
        }
        let Some(addr) = words.next() else { continue };
        let addr = addr.split('%').next().unwrap_or(addr);
        let ip = match addr.parse::<std::net::IpAddr>() {
            Ok(std::net::IpAddr::V4(v4)) => v4.to_ipv6_mapped(),
            Ok(std::net::IpAddr::V6(v6)) => v6,
            Err(_) => continue,
        };
        if !out.contains(&ip.octets()) {
            out.push(ip.octets());
        }
    }
    out.truncate(RESOLVERS_ENTRIES as usize);
    out
}

fn step<T>(what: &str, r: io::Result<T>) -> io::Result<T> {
    r.map_err(|e| io::Error::new(e.kind(), format!("{what}: {e}")))
}

fn mount_bpffs() -> io::Result<()> {
    const BPF_FS_MAGIC: i64 = 0xcafe_4a11;
    let path = CString::new(BPFFS)?;
    // SAFETY: statfs fills the zeroed structure; mount reads constant strings
    unsafe {
        let mut s: libc::statfs = mem::zeroed();
        if libc::statfs(path.as_ptr(), &raw mut s) == 0 && s.f_type as i64 == BPF_FS_MAGIC {
            return Ok(());
        }
        let flags = libc::MS_NOSUID | libc::MS_NODEV | libc::MS_NOEXEC;
        if libc::mount(c"bpf".as_ptr(), path.as_ptr(), c"bpf".as_ptr(), flags, c"mode=0755".as_ptr().cast()) != 0 {
            return Err(io::Error::last_os_error());
        }
    }
    Ok(())
}

// Loads and attaches everything, then fills the map. Whatever fails, nothing stays behind
pub fn load(cgroup: &str, r: &rules::Rules) -> io::Result<Vec<String>> {
    step(BPFFS, mount_bpffs())?;
    unload()?;
    let fields = btf::fields().map_err(io::Error::other)?;
    let done = attach(cgroup, &fields).and_then(|()| sync(r));
    match &done {
        // What was loaded, and where: an engine of another version reloads instead of syncing (`sync_or_reload`)
        Ok(_) => {
            let _ = fs::write(stamp_path(), format!("{}\n{cgroup}\n", fingerprint(&fields)));
        }
        Err(_) => {
            let _ = unload();
        }
    }
    done
}

// The stamp of the loaded programs, outside bpffs (which holds pinned objects only); one per pin folder, for the bench
fn stamp_path() -> String {
    format!("/run/fili-firewall{}.programs", pin_dir().trim_start_matches(&format!("{BPFFS}/fili-firewall")).replace('/', "_"))
}

// The programs that run an agent's session: Lia's fili-ai-session (agents in a terminal) and fili-ai-daemon (the agent of
// its window); the bench names its own
fn agent_sessions() -> Vec<String> {
    match std::env::var("FILI_FIREWALL_AGENTS") {
        Ok(list) => list.split(':').filter(|p| p.starts_with('/')).map(String::from).collect(),
        Err(_) => ["fili-ai-session", "fili-ai-daemon"]
            .iter()
            .flat_map(|p| [format!("/usr/bin/{p}"), format!("/usr/local/bin/{p}")])
            .collect(),
    }
}

// Programs allowed once ("Allow once"): one path per line, kept in /run (gone at boot) and by root only. An entry lasts
// while a process runs that program; `sync` drops the others, and a rule for the program replaces it
pub fn once_path() -> String {
    stamp_path().replace(".programs", ".once")
}

// The versions the links of the rules lead to (rule path, tab, target), to keep an older one while it runs
fn targets_path() -> String {
    stamp_path().replace(".programs", ".targets")
}

pub fn once_list() -> Vec<String> {
    fs::read_to_string(once_path()).unwrap_or_default().lines().filter(|l| l.starts_with('/')).map(String::from).collect()
}

// Whether a process runs the program with this device and inode (root sees every process)
pub fn running(id: &ident::Id) -> bool {
    let Ok(dir) = fs::read_dir("/proc") else { return false };
    dir.flatten()
        .filter(|d| d.file_name().to_string_lossy().bytes().all(|b| b.is_ascii_digit()))
        .filter_map(|d| ident::of(&d.path().join("exe")).ok())
        .any(|x| x.dev == id.dev && x.ino == id.ino)
}

// Adds a program to the list allowed once, then puts it in the kernel
pub fn allow_once(path: &str, r: &rules::Rules) -> io::Result<()> {
    let mut list = once_list();
    if !list.iter().any(|p| p == path) {
        list.push(path.to_string());
    }
    fs::write(once_path(), lines(&list))?;
    sync_or_reload(r).map(|_| ())
}

// The programs this engine would load, without the map descriptors (they change at each load)
fn fingerprint(fields: &btf::Fields) -> String {
    use std::hash::{Hash, Hasher};
    let mut h = std::collections::hash_map::DefaultHasher::new();
    for family in [4, 6] {
        progs::program(family, fields, &progs::Maps::default()).hash(&mut h);
    }
    progs::dns(&progs::Maps::default()).hash(&mut h);
    format!("{:016x}", h.finish())
}

// Puts the rules in the map, after reloading the programs when the kernel still runs those of an older engine (a
// package update replaces the files, not what the kernel runs)
pub fn sync_or_reload(r: &rules::Rules) -> io::Result<Vec<String>> {
    let stamp = fs::read_to_string(stamp_path()).unwrap_or_default();
    let mut lines = stamp.lines();
    let (old, cgroup) = (lines.next().unwrap_or(""), lines.next().unwrap_or(ROOT_CGROUP).to_string());
    let fields = btf::fields().map_err(io::Error::other)?;
    if old == fingerprint(&fields) {
        return sync(r);
    }
    eprintln!("fili-firewall: the kernel runs programs of another engine: reloading them");
    load(&cgroup, r)
}

fn attach(cgroup: &str, fields: &btf::Fields) -> io::Result<()> {
    let group = step(cgroup, fs::File::open(cgroup))?;
    let dir = pin_dir();
    step(&dir, fs::create_dir(&dir))?;
    fs::set_permissions(&dir, fs::Permissions::from_mode(0o755))?;
    let rules = step("rules map", bpf::map(bpf::HASH, 16, 8, RULES_ENTRIES, "fw_rules"))?;
    let events = step("events", bpf::map(bpf::RINGBUF, 0, 0, EVENTS_SIZE, "fw_events"))?;
    // The programs announced since boot (medium mode); held by the programs, no pin
    let seen = step("seen map", bpf::map(bpf::LRU_HASH, 16, 8, SEEN_ENTRIES, "fw_seen"))?;
    let names = step("names map", bpf::map_flags(bpf::HASH, SCRATCH, 4, NAMES_ENTRIES, bpf::NO_PREALLOC, "fw_names"))?;
    let addrs = step("addrs map", bpf::map(bpf::LRU_HASH, 32, 8, ADDRS_ENTRIES, "fw_addrs"))?;
    let resolvers = step("resolvers map", bpf::map(bpf::HASH, 16, 4, RESOLVERS_ENTRIES, "fw_resolvers"))?;
    let dns = step("dns map", bpf::map(bpf::LRU_HASH, 8, 16, DNS_ENTRIES, "fw_dns"))?;
    let scratch = step("scratch map", bpf::map(bpf::PERCPU_ARRAY, 4, SCRATCH, 1, "fw_scratch"))?;
    let maps = progs::Maps {
        rules: rules.as_raw_fd(),
        events: events.as_raw_fd(),
        seen: seen.as_raw_fd(),
        names: names.as_raw_fd(),
        addrs: addrs.as_raw_fd(),
        resolvers: resolvers.as_raw_fd(),
        dns: dns.as_raw_fd(),
        scratch: scratch.as_raw_fd(),
    };
    for (name, family, at) in [
        ("connect4", 4, INET4_CONNECT),
        ("connect6", 6, INET6_CONNECT),
        ("sendmsg4", 4, UDP4_SENDMSG),
        ("sendmsg6", 6, UDP6_SENDMSG),
    ] {
        let code = progs::program(family, fields, &maps);
        let prog = bpf::load(name, PROG_SOCK_ADDR, at, &code)?;
        // The pin keeps the link, the link keeps the program; removing the pin detaches it
        let link = step(name, bpf::link(&prog, group.as_raw_fd(), at))?;
        step(name, bpf::pin(&link, &format!("{dir}/{name}")))?;
    }
    let prog = bpf::load("dns", PROG_CGROUP_SKB, INET_INGRESS, &progs::dns(&maps))?;
    let link = step("dns", bpf::link(&prog, group.as_raw_fd(), INET_INGRESS))?;
    step("dns", bpf::pin(&link, &format!("{dir}/dns")))?;
    for (map, name) in [(&names, "names"), (&addrs, "addrs"), (&resolvers, "resolvers")] {
        step(name, bpf::pin(map, &pin(name)))?;
        fs::set_permissions(pin(name), fs::Permissions::from_mode(0o600))?;
    }
    step("rules map", bpf::pin(&rules, &rules_pin()))?;
    fs::set_permissions(rules_pin(), fs::Permissions::from_mode(0o600))?;
    // The ring buffer: read by the watcher of the user (`fili-firewall-engine watch`), who moves its read position
    step("events", bpf::pin(&events, &events_pin()))?;
    fs::set_permissions(events_pin(), fs::Permissions::from_mode(0o666))
}

pub fn unload() -> io::Result<()> {
    let _ = fs::remove_file(stamp_path());
    let _ = fs::remove_file(once_path());
    let _ = fs::remove_file(targets_path());
    let dir = pin_dir();
    if !Path::new(&dir).exists() {
        return Ok(());
    }
    step(&dir, fs::remove_dir_all(&dir))
}

pub fn loaded() -> bool {
    // What any version pinned: a refresh then reloads an older engine (sync_or_reload), whose pins may lack the newer ones
    ["connect4", "connect6", "sendmsg4", "sendmsg6", "rules", "events"]
        .iter()
        .all(|n| Path::new(&format!("{}/{n}", pin_dir())).exists())
}

fn rules_map() -> io::Result<OwnedFd> {
    step("rules map", bpf::get(&rules_pin(), 0))
}

// Puts the rules in the map: every program found on disk, under its device and inode. Returns the paths not found (a
// program removed, or not installed yet: the rule stays in the file and comes back with it)
pub fn sync(r: &rules::Rules) -> io::Result<Vec<String>> {
    let map = rules_map()?;
    let mut want: Vec<([u8; 16], [u8; 8])> = Vec::new();
    // The names of the "sites" rules, under the key of the program that holds them
    let mut sites: Vec<([u8; 16], &[String])> = Vec::new();
    let mut missing = Vec::new();
    // The programs without a rule: what the mode says
    let announce = if r.mode == rules::Mode::Medium { progs::ANNOUNCE } else { 0 };
    want.push((progs::DEFAULT_KEY, progs::value(r.mode.default_verdict().kernel(), announce)));
    // A rule on a link (a program that updates itself) follows the link; the version it led to before stays allowed
    // as long as a process still runs it (an agent's session started before the update)
    let before = fs::read_to_string(targets_path()).unwrap_or_default();
    let mut targets = String::new();
    for (path, rule) in &r.apps {
        if !Path::new(path).is_symlink() {
            continue;
        }
        let now = fs::canonicalize(path).ok();
        if let Some(now) = &now {
            let _ = writeln!(targets, "{path}\t{}", now.display());
        }
        for old in before.lines().filter_map(|l| l.split_once('\t')).filter(|(p, _)| p == path).map(|(_, t)| t) {
            if now.as_deref().is_some_and(|n| n == Path::new(old)) {
                continue;
            }
            if let Ok(id) = ident::of(Path::new(old))
                && running(&id)
            {
                want.push((progs::key(id.dev, id.ino), progs::value(rule.allow.kernel(), id.generation.unwrap_or(progs::ANY))));
                sites.push((progs::key(id.dev, id.ino), &rule.sites));
                let _ = writeln!(targets, "{path}\t{old}");
            }
        }
    }
    if targets != before {
        let _ = fs::write(targets_path(), &targets);
    }
    for (path, rule) in &r.apps {
        match ident::of(Path::new(path)) {
            Ok(id) => {
                want.push((progs::key(id.dev, id.ino), progs::value(rule.allow.kernel(), id.generation.unwrap_or(progs::ANY))));
                sites.push((progs::key(id.dev, id.ino), &rule.sites));
            }
            Err(_) => missing.push(path.clone()),
        }
    }
    // What the applications declare, for the programs the user gave no rule (found only: nothing is kept for later). The
    // same file may be named twice (/usr/sbin is a link to /usr/bin, `facteur` to `fili-mail`): a key the user's rules
    // already hold is theirs, whatever path names it
    let users: Vec<[u8; 16]> = want.iter().map(|(k, _)| *k).collect();
    for (path, rule) in r.declared.iter().filter(|(p, _)| !r.apps.contains_key(*p)) {
        if let Ok(id) = ident::of(Path::new(path))
            && !users.contains(&progs::key(id.dev, id.ino))
        {
            let own = if rule.allow == rules::Verdict::All { 0 } else { progs::OWN_ONLY };
            want.push((progs::key(id.dev, id.ino), progs::value(rule.allow.kernel() + own, id.generation.unwrap_or(progs::ANY))));
        }
    }
    // The sessions of the agents: a mark, not a rule (what they run is asked in medium), unless the user wrote one
    for path in agent_sessions() {
        if r.apps.contains_key(&path) || r.declared.contains_key(&path) {
            continue;
        }
        if let Ok(id) = ident::of(Path::new(&path)) {
            want.push((progs::key(id.dev, id.ino), progs::value(progs::AGENT, progs::ANY)));
        }
    }
    // Allowed once: while the program runs, unless a rule says otherwise
    let mut kept = Vec::new();
    for path in once_list() {
        if r.apps.contains_key(&path) || r.declared.contains_key(&path) {
            continue;
        }
        let Ok(id) = ident::of(Path::new(&path)) else { continue };
        if !running(&id) {
            continue;
        }
        want.push((progs::key(id.dev, id.ino), progs::value(rules::Verdict::All.kernel(), id.generation.unwrap_or(progs::ANY))));
        kept.push(path);
    }
    if kept != once_list() {
        let _ = fs::write(once_path(), lines(&kept));
    }
    for k in bpf::keys(&map, 16)? {
        if !want.iter().any(|(w, _)| w[..] == k[..]) {
            bpf::delete(&map, &k)?;
        }
    }
    for (k, v) in &want {
        bpf::update(&map, k, v)?;
    }
    sync_sites(&sites)?;
    Ok(missing)
}

// The names of the "sites" rules and the name servers, in their maps. A name removed takes the addresses its program
// was given with it (all of that program's: `addrs` does not say which name gave which), so a narrower list holds at once
fn sync_sites(sites: &[([u8; 16], &[String])]) -> io::Result<()> {
    let names = step("names map", bpf::get(&pin("names"), 0))?;
    let addrs = step("addrs map", bpf::get(&pin("addrs"), 0))?;
    let servers_map = step("resolvers map", bpf::get(&pin("resolvers"), 0))?;
    let want: Vec<[u8; progs::SCRATCH]> =
        sites.iter().flat_map(|(k, list)| list.iter().map(move |n| progs::name_key(k, n))).take(NAMES_ENTRIES as usize).collect();
    let mut narrowed: Vec<Vec<u8>> = Vec::new();
    for k in bpf::keys(&names, progs::SCRATCH)? {
        if !want.iter().any(|w| w[..] == k[..]) {
            bpf::delete(&names, &k)?;
            narrowed.push(k[..16].to_vec());
        }
    }
    for k in &want {
        bpf::update(&names, k, &1u32.to_ne_bytes())?;
    }
    if !narrowed.is_empty() {
        for k in bpf::keys(&addrs, 32)? {
            if narrowed.iter().any(|p| p[..] == k[..16]) {
                let _ = bpf::delete(&addrs, &k);
            }
        }
    }
    let servers = resolvers(&fs::read_to_string(resolv_path()).unwrap_or_default());
    for k in bpf::keys(&servers_map, 16)? {
        if !servers.iter().any(|s| s[..] == k[..]) {
            bpf::delete(&servers_map, &k)?;
        }
    }
    for s in &servers {
        bpf::update(&servers_map, s, &1u32.to_ne_bytes())?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    #[test]
    fn name_servers_come_from_resolv_conf() {
        let r = super::resolvers("# x\nnameserver 192.168.1.1\nnameserver fe80::1%wlan0\nsearch lan\nnameserver 192.168.1.1\n");
        assert_eq!(r.len(), 2);
        assert_eq!(r[0], std::net::Ipv4Addr::new(192, 168, 1, 1).to_ipv6_mapped().octets());
        assert_eq!(r[1], "fe80::1".parse::<std::net::Ipv6Addr>().unwrap().octets());
    }

    #[test]
    fn keys_and_values_have_the_size_of_the_map() {
        assert_eq!(crate::progs::key(1, 2).len(), 16);
        assert_eq!(crate::progs::value(3, 4).len(), 8);
        assert!(super::RULES_ENTRIES.is_power_of_two());
        assert!(super::EVENTS_SIZE.is_power_of_two());
    }
}
