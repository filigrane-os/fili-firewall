// The four programs on the root cgroup: TCP and UDP connections (connect4, connect6) and UDP datagrams sent without a
// connection (sendmsg4, sendmsg6, QUIC and DNS included). Each one asks, for the process that is about to talk:
//   - is it a user's program (uid 1000 and above)? Root services are never filtered;
//   - its executable and those of its parents, up to DEPTH: does any of them have a rule? The strictest one wins, so a
//     refusal is inherited by every program started below it and never widened by a child (`curl` run by a refused
//     application stays refused, even when `curl` alone is allowed); a rule an application declares stricter than
//     "all" is its program's own (OWN_ONLY), not inherited;
//   - none of them has one: the mode decides, through the entry of key 0 (device 0, inode 0: never a file) that `sync`
//     writes, its verdict then a flag. Light and medium allow, strict refuses; in medium the first connection of each
//     program since boot is announced (one event with the verdict ALL; the map `seen` keeps who was announced);
//   - the address: loopback is always allowed (local IPC needs it); with "local network only", the local ranges too;
//     with "sites", the addresses its resolver gave for one of the names of its rule: the DNS answers to a socket that
//     program opened to a resolver of /etc/resolv.conf are read on their way in (`dns`, the fifth program), and the
//     addresses of an allowed name kept for a day in `addrs`, under the program that holds the rule.
// Refused: the system call fails with EPERM, and one event goes to the ring buffer (who, which address and port: the
// watcher shows the address in its notification, and never writes it anywhere). Nothing is kept per process: the walk is redone at each connection, a few dozen reads of kernel memory.
// Kernel ABI: eBPF instructions, BTF records and bpf attributes have fixed-width fields; descriptors, offsets and
// immediates are stored as the kernel defines them, sign and width reinterpreted on purpose
#![allow(clippy::cast_possible_truncation, clippy::cast_possible_wrap, clippy::cast_sign_loss)]
use crate::bpf::{Asm, Cond, FP, R0, R1, R2, R3, R4, R5, R6, R7, R8, R9};
use crate::btf::Fields;
use std::os::unix::io::RawFd;

pub const DEPTH: usize = 8;
pub const FIRST_USER: i32 = 1000;

// Verdicts, the strictest is the largest
pub const ALL: u32 = 1;
pub const SITES: u32 = 2;
pub const LAN: u32 = 3;
pub const NONE: u32 = 4;
// Not a verdict: the mark of an agent's session (Lia's fili-ai-session, fili-ai-daemon). What it runs without a rule is asked in medium
pub const AGENT: u32 = 5;
// Added to a verdict stricter than ALL that only its own program obeys: what an application declares (declared.rs).
// "None" declared by a viewer says it never connects, not that nothing it starts may (a browser opened by `xdg-open`,
// another application); the user's own rules are inherited
pub const OWN_ONLY: u32 = 5;
// Rule value: the verdict, then the generation of the file (or ANY when the file system has none we can read)
pub const ANY: u32 = u32::MAX;
// The entry of the mode, for the programs without a rule: its verdict, then ANNOUNCE or 0
pub const DEFAULT_KEY: [u8; 16] = [0; 16];
pub const ANNOUNCE: u32 = 1;
// Event.unruled: the verdict came from the mode, not from a rule
pub const UNRULED: u32 = 1;

// Rule key: superblock device (kernel encoding), padding, inode
pub fn key(dev: u32, ino: u64) -> [u8; 16] {
    let mut k = [0u8; 16];
    k[..4].copy_from_slice(&dev.to_ne_bytes());
    k[8..].copy_from_slice(&ino.to_ne_bytes());
    k
}
pub fn value(verdict: u32, generation: u32) -> [u8; 8] {
    let mut v = [0u8; 8];
    v[..4].copy_from_slice(&verdict.to_ne_bytes());
    v[4..].copy_from_slice(&generation.to_ne_bytes());
    v
}

// The maps the programs use (descriptors; zeros to compare programs)
#[derive(Clone, Copy, Default)]
pub struct Maps {
    pub rules: RawFd,
    pub events: RawFd,
    pub seen: RawFd,
    pub names: RawFd,     // program key + name as DNS writes it (rules::wire) → 1: the sites of a rule
    pub addrs: RawFd,     // program key + IPv6 address (IPv4 as ::ffff:a.b.c.d) → until when (ktime, ns), LRU
    pub resolvers: RawFd, // IPv6 address → 1: the name servers of /etc/resolv.conf
    pub dns: RawFd,       // socket cookie → the program key of a "sites" rule, on its sockets to a resolver
    pub scratch: RawFd,   // per-CPU array of one SCRATCH: the key of `names` being built
}
pub const SCRATCH: usize = 16 + crate::rules::WIRE;
// Key of `addrs`: program key, then the address
pub fn addr_key(program: &[u8; 16], addr: &[u8; 16]) -> [u8; 32] {
    let mut k = [0u8; 32];
    k[..16].copy_from_slice(program);
    k[16..].copy_from_slice(addr);
    k
}
pub fn name_key(program: &[u8; 16], name: &str) -> [u8; SCRATCH] {
    let mut k = [0u8; SCRATCH];
    k[..16].copy_from_slice(program);
    k[16..].copy_from_slice(&crate::rules::wire(name));
    k
}
// How long an address an allowed name resolved to stays allowed: 2^46 ns, about 19.5 hours (the TTL is not read)
pub const ADDR_LIFE_SHIFT: i32 = 46;
// Answers read in one DNS reply, labels walked in its question
const ANSWERS: usize = 16;
const LABELS: usize = 40;

// What a refusal leaves in the ring buffer
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub struct Event {
    pub pid: u32,
    pub uid: u32,
    pub verdict: u32,
    pub family: u32,  // 4 or 6
    pub port: u32,    // network order in the low 16 bits
    pub unruled: u32, // UNRULED: no rule on the chain, the mode decided
    pub ino: u64,     // the program itself
    pub dev: u32,
    pub generation: u32,
    pub comm: [u8; 16],
    pub addr: [u8; 16], // as IPv6, IPv4 as ::ffff:a.b.c.d
    pub tty_major: u32, // the controlling terminal of the process (0: none)
    pub tty_index: u32,
}
pub const EVENT: usize = std::mem::size_of::<Event>();
const OLDEST_EVENT: usize = 56;

impl Event {
    pub fn from_bytes(b: &[u8]) -> Option<Event> {
        // An engine older than the watcher (until it restarts) sends shorter events: what it does not send is zero
        if b.len() < OLDEST_EVENT {
            return None;
        }
        let mut full = [0u8; EVENT];
        let n = b.len().min(EVENT);
        full[..n].copy_from_slice(&b[..n]);
        // SAFETY: Event is plain data of EVENT bytes, read unaligned
        Some(unsafe { std::ptr::read_unaligned(full.as_ptr().cast::<Event>()) })
    }
    // The address refused, None when the engine did not say
    pub fn address(&self) -> Option<std::net::IpAddr> {
        if self.addr == [0; 16] {
            return None;
        }
        let a = std::net::Ipv6Addr::from(self.addr);
        Some(a.to_ipv4_mapped().map_or(std::net::IpAddr::V6(a), std::net::IpAddr::V4))
    }
    pub fn port(&self) -> u16 {
        u16::from_be(self.port as u16)
    }
    pub fn program(&self) -> String {
        let end = self.comm.iter().position(|&b| b == 0).unwrap_or(16);
        String::from_utf8_lossy(&self.comm[..end]).into_owned()
    }
}

// Helpers
const LOOKUP: i32 = 1;
const CURRENT_PID: i32 = 14;
const CURRENT_UID: i32 = 15;
const CURRENT_COMM: i32 = 16;
const CURRENT_TASK: i32 = 35;
const READ_KERNEL: i32 = 113;
const RINGBUF_OUTPUT: i32 = 130;
const UPDATE: i32 = 2;
const KTIME: i32 = 5;
const SKB_LOAD_BYTES: i32 = 26;
const SOCKET_COOKIE: i32 = 46;

// Stack
const KEY: i16 = -16; // device at -16, inode at -8
const TMP: i16 = -24;
const GEN: i16 = -32;
const ACC: i16 = -36;
const OWN: i16 = -40; // owner of the program file (level 0)
const AGT: i16 = -44; // 1 when the chain goes through an agent's session
const EVT: i16 = -208; // Event, 80 bytes
const LOOK: i16 = -128; // key of `addrs`: the program holding a "sites" rule (16), the address (16)

// struct bpf_sock_addr
const USER_IP4: i16 = 4;
const USER_IP6: i16 = 8;
const USER_PORT: i16 = 24;
const DNS_PORT: i32 = 0x3500; // 53, network order read as a little-endian word

// Copies `size` bytes of kernel memory at r`base` + `off` to the stack at `to` (zeroes when it cannot)
fn read(a: &mut Asm, to: i16, size: i32, base: u8, off: u32) {
    a.mov(R1, FP).add_imm(R1, i32::from(to)).mov_imm(R2, size).mov(R3, base).add_imm(R3, off as i32).call(READ_KERNEL);
}
// r`dst` = the pointer at r`base` + `off`
fn follow(a: &mut Asm, dst: u8, base: u8, off: u32) {
    read(a, TMP, 8, base, off);
    a.load64(dst, FP, TMP);
}

// Jumps to "local" (loopback, unspecified), "lan" (local ranges, link-local, multicast, broadcast) or "wan", from the IPv4
// address in r2 as the kernel stores it (network order, read as a little-endian word)
pub fn classify4(a: &mut Asm) {
    a.jump(Cond::Eq32(R2, 0), "local");
    a.mov32(R1, R2).and32_imm(R1, 0xff);
    a.jump(Cond::Eq32(R1, 127), "local").jump(Cond::Eq32(R1, 10), "lan");
    a.mov32(R1, R2).and32_imm(R1, 0xf0).jump(Cond::Eq32(R1, 0xe0), "lan"); // 224.0.0.0/4
    a.mov32(R1, R2).and32_imm(R1, 0xffff);
    a.jump(Cond::Eq32(R1, 0xa8c0), "lan").jump(Cond::Eq32(R1, 0xfea9), "lan"); // 192.168/16, 169.254/16
    a.mov32(R1, R2).and32_imm(R1, 0xf0ff).jump(Cond::Eq32(R1, 0x10ac), "lan"); // 172.16/12
    a.jump(Cond::Eq32(R2, -1), "lan"); // 255.255.255.255
    a.jump(Cond::Always, "wan");
}

// The same for IPv6, from the four words in r2 to r5; an IPv4 address written as IPv6 (::ffff:a.b.c.d) goes to classify4
pub fn classify6(a: &mut Asm) {
    a.jump(Cond::Ne32(R2, 0), "global6").jump(Cond::Ne32(R3, 0), "global6");
    a.jump(Cond::Eq32(R4, 0xffff_0000_u32 as i32), "mapped");
    a.jump(Cond::Ne32(R4, 0), "global6");
    a.jump(Cond::Eq32(R5, 0), "local").jump(Cond::Eq32(R5, 0x0100_0000), "local"); // ::, ::1
    a.jump(Cond::Always, "wan");
    a.label("global6");
    a.mov32(R1, R2).and32_imm(R1, 0xc0ff).jump(Cond::Eq32(R1, 0x80fe), "lan"); // fe80::/10
    a.mov32(R1, R2).and32_imm(R1, 0xfe).jump(Cond::Eq32(R1, 0xfc), "lan"); // fc00::/7
    a.mov32(R1, R2).and32_imm(R1, 0xff).jump(Cond::Eq32(R1, 0xff), "lan"); // ff00::/8
    a.jump(Cond::Always, "wan");
    a.label("mapped").mov32(R2, R5);
    classify4(a);
}

// One event: who (already in EVT), the family, the port, the name of the process, the address and the terminal
fn emit(a: &mut Asm, family: u32, events: RawFd, f: &Fields) {
    a.store32_imm(FP, EVT + 12, family as i32);
    a.load32(R1, R6, USER_PORT).store32(FP, EVT + 16, R1);
    if family == 4 {
        a.store32_imm(FP, EVT + 64, 0xffff_0000_u32 as i32);
        a.load32(R1, R6, USER_IP4).store32(FP, EVT + 68, R1);
    } else {
        for i in 0..4 {
            a.load32(R1, R6, USER_IP6 + 4 * i).store32(FP, EVT + 56 + 4 * i, R1);
        }
    }
    a.mov(R1, FP).add_imm(R1, i32::from(EVT + 40)).mov_imm(R2, 16).call(CURRENT_COMM);
    // The controlling terminal (none: a null pointer, whose reads fail and leave zeroes)
    a.call(CURRENT_TASK).mov(R8, R0);
    follow(a, R8, R8, f.signal);
    follow(a, R8, R8, f.tty);
    read(a, EVT + 76, 4, R8, f.tty_index);
    follow(a, R8, R8, f.tty_driver);
    read(a, EVT + 72, 4, R8, f.major);
    a.map(R1, events).mov(R2, FP).add_imm(R2, i32::from(EVT)).mov_imm(R3, EVENT as i32).mov_imm(R4, 0).call(RINGBUF_OUTPUT);
}

#[allow(clippy::too_many_lines)] // the program in the kernel, instruction by instruction, read top to bottom
pub fn program(family: u32, f: &Fields, m: &Maps) -> Vec<u64> {
    let (rules, events, seen) = (m.rules, m.events, m.seen);
    let mut a = Asm::new();
    a.mov(R6, R1);
    for i in 0..10 {
        a.zero64(FP, EVT + 8 * i);
    }
    for i in 0..4 {
        a.zero64(FP, LOOK + 8 * i);
    }
    a.call(CURRENT_UID).mov32(R0, R0).jump(Cond::Lt(R0, FIRST_USER), "allow");
    a.store32(FP, EVT + 4, R0);
    a.call(CURRENT_PID).rsh_imm(R0, 32).store32(FP, EVT, R0);
    a.store32_imm(FP, ACC, 0);
    a.store32_imm(FP, OWN, 0);
    a.store32_imm(FP, AGT, 0);
    a.call(CURRENT_TASK).mov(R7, R0);
    for level in 0..DEPTH {
        let next = format!("next{level}");
        let found = format!("found{level}");
        a.zero64(FP, KEY).zero64(FP, KEY + 8).store32_imm(FP, GEN, 0);
        follow(&mut a, R8, R7, f.mm);
        follow(&mut a, R8, R8, f.exe_file);
        follow(&mut a, R8, R8, f.f_inode);
        read(&mut a, KEY + 8, 8, R8, f.i_ino);
        read(&mut a, GEN, 4, R8, f.i_generation);
        follow(&mut a, R9, R8, f.i_sb);
        read(&mut a, KEY, 4, R9, f.s_dev);
        if level == 0 {
            read(&mut a, OWN, 4, R8, f.i_uid);
            a.load64(R1, FP, KEY + 8).store64(FP, EVT + 24, R1);
            a.load32(R1, FP, KEY).store32(FP, EVT + 32, R1);
            a.load32(R1, FP, GEN).store32(FP, EVT + 36, R1);
        }
        // A task whose program cannot be read (a kernel thread, a read that failed) leaves the key at zero: that is the
        // entry of the mode, not a rule, and must not be taken for one
        a.load64(R1, FP, KEY + 8).jump(Cond::Eq(R1, 0), &next);
        a.map(R1, rules).mov(R2, FP).add_imm(R2, i32::from(KEY)).call(LOOKUP);
        a.jump(Cond::Eq(R0, 0), &next);
        a.load32(R1, R0, 4).jump(Cond::Eq32(R1, ANY as i32), &found);
        a.load32(R2, FP, GEN).jump(Cond::Ne32R(R1, R2), &next);
        a.label(&found);
        let rule = format!("rule{level}");
        a.load32(R1, R0, 0).jump(Cond::Ne32(R1, AGENT as i32), &rule);
        a.store32_imm(FP, AGT, 1).jump(Cond::Always, &next);
        a.label(&rule);
        // A verdict for its own program only (OWN_ONLY): the verdict itself at level 0, nothing above
        let plain = format!("plain{level}");
        a.jump(Cond::Lt(R1, (ALL + OWN_ONLY) as i32), &plain);
        if level == 0 {
            a.add_imm(R1, -(OWN_ONLY as i32));
        } else {
            a.jump(Cond::Always, &next);
        }
        a.label(&plain);
        // Sites: the outermost rule's list holds for every program below it, so it is kept with the program that holds it
        let other = format!("other{level}");
        a.load32(R2, FP, ACC).jump(Cond::Ne32(R1, SITES as i32), &other);
        a.jump(Cond::Gt(R2, SITES as i32), &next);
        a.store32(FP, ACC, R1);
        a.load64(R3, FP, KEY).store64(FP, LOOK, R3).load64(R3, FP, KEY + 8).store64(FP, LOOK + 8, R3);
        a.jump(Cond::Always, &next);
        a.label(&other);
        a.jump(Cond::GeR(R2, R1), &next);
        a.store32(FP, ACC, R1);
        a.label(&next);
        if level + 1 < DEPTH {
            follow(&mut a, R7, R7, f.parent);
        }
    }
    // No rule on the chain: the entry of the mode decides (none at all: allowed, as before the first sync)
    a.load32(R1, FP, ACC).jump(Cond::Ne(R1, 0), "ruled");
    a.zero64(FP, KEY).zero64(FP, KEY + 8);
    a.map(R1, rules).mov(R2, FP).add_imm(R2, i32::from(KEY)).call(LOOKUP);
    a.jump(Cond::Eq(R0, 0), "allow");
    a.load32(R1, R0, 0).store32(FP, ACC, R1);
    a.store32_imm(FP, EVT + 20, UNRULED as i32);
    a.load32(R1, R0, 4).jump(Cond::Ne32(R1, ANNOUNCE as i32), "ruled");
    // Medium: a program not owned by root (in a folder the user can write: unverified), or run by an agent, is refused
    // and asked, as in strict
    a.load32(R1, FP, AGT).jump(Cond::Ne32(R1, 0), "unverified");
    a.load32(R1, FP, OWN).jump(Cond::Eq32(R1, 0), "verified");
    a.label("unverified");
    a.store32_imm(FP, ACC, NONE as i32);
    a.jump(Cond::Always, "ruled");
    a.label("verified");
    // Medium: the first connection of this program since boot is announced, once (key: the program itself)
    a.load32(R1, FP, EVT + 32).store32(FP, KEY, R1);
    a.load64(R1, FP, EVT + 24).store64(FP, KEY + 8, R1);
    a.map(R1, seen).mov(R2, FP).add_imm(R2, i32::from(KEY)).call(LOOKUP);
    a.jump(Cond::Ne(R0, 0), "ruled");
    a.zero64(FP, TMP);
    a.map(R1, seen).mov(R2, FP).add_imm(R2, i32::from(KEY)).mov(R3, FP).add_imm(R3, i32::from(TMP)).mov_imm(R4, 0).call(UPDATE);
    a.store32_imm(FP, EVT + 8, ALL as i32);
    emit(&mut a, family, events, f);
    a.label("ruled");
    a.load32(R1, FP, ACC).jump(Cond::Lt(R1, SITES as i32), "allow");
    a.store32(FP, EVT + 8, R1);
    a.jump(Cond::Ne32(R1, SITES as i32), "classify");
    // Sites: the address, as `addrs` keeps it
    if family == 4 {
        a.zero64(FP, LOOK + 16).store32_imm(FP, LOOK + 24, 0xffff_0000_u32 as i32);
        a.load32(R1, R6, USER_IP4).store32(FP, LOOK + 28, R1);
    } else {
        for i in 0..4 {
            a.load32(R1, R6, USER_IP6 + 4 * i).store32(FP, LOOK + 16 + 4 * i, R1);
        }
    }
    // DNS to a resolver (even on loopback): allowed, and the socket marked so that its answers are read (`dns`)
    a.load32(R1, R6, USER_PORT).jump(Cond::Ne32(R1, DNS_PORT), "classify");
    a.map(R1, m.resolvers).mov(R2, FP).add_imm(R2, i32::from(LOOK + 16)).call(LOOKUP);
    a.jump(Cond::Eq(R0, 0), "classify");
    a.mov(R1, R6).call(SOCKET_COOKIE).store64(FP, TMP, R0);
    a.map(R1, m.dns).mov(R2, FP).add_imm(R2, i32::from(TMP)).mov(R3, FP).add_imm(R3, i32::from(LOOK)).mov_imm(R4, 0).call(UPDATE);
    a.jump(Cond::Always, "allow");
    a.label("classify");
    if family == 4 {
        a.load32(R2, R6, USER_IP4);
        classify4(&mut a);
    } else {
        for (i, r) in [R2, R3, R4, R5].into_iter().enumerate() {
            a.load32(r, R6, USER_IP6 + 4 * i as i16);
        }
        classify6(&mut a);
    }
    a.label("lan").load32(R1, FP, ACC).jump(Cond::Eq(R1, LAN as i32), "allow");
    a.label("wan");
    // Sites: an address one of its names resolved to, not too long ago
    a.load32(R1, FP, ACC).jump(Cond::Ne32(R1, SITES as i32), "refuse");
    a.map(R1, m.addrs).mov(R2, FP).add_imm(R2, i32::from(LOOK)).call(LOOKUP);
    a.jump(Cond::Eq(R0, 0), "refuse");
    a.load64(R7, R0, 0).call(KTIME).jump(Cond::LtR(R0, R7), "allow");
    a.label("refuse");
    // Refused: one event, then EPERM
    emit(&mut a, family, events, f);
    a.mov_imm(R0, 0).exit();
    a.label("local");
    a.label("allow").mov_imm(R0, 1).exit();
    a.finish()
}

// Ingress stack
const D_ZERO: i16 = -8; // index 0 of `scratch`
const D_PKT: i16 = -48; // 40 bytes of headers
const D_LOOK: i16 = -80; // key of `addrs`
const D_EXP: i16 = -88; // until when
const D_RR: i16 = -104; // a resource record: name pointer, type, class, TTL, length (12)
const D_COOKIE: i16 = -112; // key of `dns`: the socket's cookie
// struct __sk_buff
const SKB_LEN: i16 = 0;
const SKB_SK: i16 = 168;

// The fifth program, on what comes in (cgroup_skb ingress, always lets it through): a DNS answer to a socket a "sites"
// rule marked (connect, sendmsg), from one of the resolvers, whose question is a name of that rule: its A and AAAA
// records go to `addrs`. Only names written whole are compared (lowercased, as DNS writes them); answers whose owner name
// is not a compression pointer end the reading.
pub fn dns(m: &Maps) -> Vec<u64> {
    let mut a = Asm::new();
    a.mov(R6, R1);
    // A marked socket, else nothing to do (every other packet ends here)
    a.load64(R1, R6, SKB_SK).jump(Cond::Eq(R1, 0), "out");
    a.mov(R1, R6).call(SOCKET_COOKIE).store64(FP, D_COOKIE, R0);
    a.map(R1, m.dns).mov(R2, FP).add_imm(R2, i32::from(D_COOKIE)).call(LOOKUP);
    a.jump(Cond::Eq(R0, 0), "out");
    a.load64(R1, R0, 0).store64(FP, D_LOOK, R1).load64(R1, R0, 8).store64(FP, D_LOOK + 8, R1);
    // IP header: UDP, from a resolver
    a.mov(R1, R6).mov_imm(R2, 0).mov(R3, FP).add_imm(R3, i32::from(D_PKT)).mov_imm(R4, 40).call(SKB_LOAD_BYTES);
    a.jump(Cond::Ne(R0, 0), "out");
    a.load8(R1, FP, D_PKT).mov(R2, R1).rsh_imm(R2, 4);
    a.jump(Cond::Eq(R2, 6), "ip6").jump(Cond::Ne(R2, 4), "out");
    a.load8(R2, FP, D_PKT + 9).jump(Cond::Ne(R2, 17), "out");
    a.and_imm(R1, 0x0f).lsh_imm(R1, 2).mov(R7, R1);
    a.zero64(FP, D_LOOK + 16).store32_imm(FP, D_LOOK + 24, 0xffff_0000_u32 as i32);
    a.load32(R1, FP, D_PKT + 12).store32(FP, D_LOOK + 28, R1);
    a.jump(Cond::Always, "from");
    a.label("ip6");
    a.load8(R2, FP, D_PKT + 6).jump(Cond::Ne(R2, 17), "out");
    a.mov_imm(R7, 40);
    a.load64(R1, FP, D_PKT + 8).store64(FP, D_LOOK + 16, R1).load64(R1, FP, D_PKT + 16).store64(FP, D_LOOK + 24, R1);
    a.label("from");
    a.map(R1, m.resolvers).mov(R2, FP).add_imm(R2, i32::from(D_LOOK + 16)).call(LOOKUP);
    a.jump(Cond::Eq(R0, 0), "out");
    // UDP header (8) and DNS header (12): from port 53, an answer without error to one question
    a.mov(R1, R6).mov(R2, R7).mov(R3, FP).add_imm(R3, i32::from(D_PKT)).mov_imm(R4, 20).call(SKB_LOAD_BYTES);
    a.jump(Cond::Ne(R0, 0), "out");
    a.load8(R1, FP, D_PKT).jump(Cond::Ne(R1, 0), "out");
    a.load8(R1, FP, D_PKT + 1).jump(Cond::Ne(R1, 53), "out");
    a.load8(R1, FP, D_PKT + 10).and_imm(R1, 0x80).jump(Cond::Eq(R1, 0), "out");
    a.load8(R1, FP, D_PKT + 11).and_imm(R1, 0x0f).jump(Cond::Ne(R1, 0), "out");
    a.load8(R1, FP, D_PKT + 12).jump(Cond::Ne(R1, 0), "out");
    a.load8(R1, FP, D_PKT + 13).jump(Cond::Ne(R1, 1), "out");
    a.load8(R8, FP, D_PKT + 14).lsh_imm(R8, 8).load8(R1, FP, D_PKT + 15).or(R8, R1);
    a.add_imm(R7, 20);
    // The question, copied to `scratch` after the program key
    a.store32_imm(FP, D_ZERO, 0).map(R1, m.scratch).mov(R2, FP).add_imm(R2, i32::from(D_ZERO)).call(LOOKUP);
    a.jump(Cond::Eq(R0, 0), "out");
    a.mov(R9, R0);
    a.load64(R1, FP, D_LOOK).store64(R9, 0, R1).load64(R1, FP, D_LOOK + 8).store64(R9, 8, R1);
    a.load32(R4, R6, SKB_LEN).sub(R4, R7).jump(Cond::Slt(R4, 1), "out");
    a.jump(Cond::Lt(R4, crate::rules::WIRE as i32 + 1), "length");
    a.mov_imm(R4, crate::rules::WIRE as i32);
    a.label("length");
    a.mov(R1, R6).mov(R2, R7).mov(R3, R9).add_imm(R3, 16).call(SKB_LOAD_BYTES);
    a.jump(Cond::Ne(R0, 0), "out");
    // Its end: labels of at most 63 bytes (no compression in a question), r2 = the index of the final zero
    a.mov_imm(R2, 0);
    for _ in 0..LABELS {
        a.jump(Cond::Gt(R2, crate::rules::WIRE as i32 - 1), "out");
        a.mov(R3, R9).add(R3, R2).load8(R4, R3, 16);
        a.jump(Cond::Eq(R4, 0), "named").jump(Cond::Gt(R4, 63), "out");
        a.add(R2, R4).add_imm(R2, 1);
    }
    a.jump(Cond::Always, "out");
    a.label("named");
    // Lowercased up to its end, zeros after: the key `sync` wrote
    for i in 0..crate::rules::WIRE {
        let at = 16 + i as i16;
        let next = format!("lower{i}");
        if i > 0 {
            a.jump(Cond::Lt(R2, i as i32), &format!("zero{i}"));
        }
        a.load8(R3, R9, at).mov(R4, R3).add_imm(R4, -i32::from(b'A')).jump(Cond::Gt(R4, 25), &next);
        a.add_imm(R3, 32).store8(R9, at, R3);
        a.label(&next);
    }
    a.jump(Cond::Always, "lowered");
    for i in 1..crate::rules::WIRE {
        a.label(&format!("zero{i}")).store8_imm(R9, 16 + i as i16, 0);
    }
    a.label("lowered");
    a.add(R7, R2).add_imm(R7, 5); // past the final zero, the type and the class: the answers
    a.map(R1, m.names).mov(R2, R9).call(LOOKUP);
    a.jump(Cond::Eq(R0, 0), "out");
    a.call(KTIME).mov_imm(R1, 1).lsh_imm(R1, ADDR_LIFE_SHIFT).add(R0, R1).store64(FP, D_EXP, R0);
    // The answers: r7 where the next one starts, r8 how many are left, r9 the length of its data
    for k in 0..ANSWERS {
        let (v4, v6, keep, skip) = (format!("a{k}"), format!("aaaa{k}"), format!("keep{k}"), format!("skip{k}"));
        a.jump(Cond::Eq(R8, 0), "out").add_imm(R8, -1);
        a.mov(R1, R6).mov(R2, R7).mov(R3, FP).add_imm(R3, i32::from(D_RR)).mov_imm(R4, 12).call(SKB_LOAD_BYTES);
        a.jump(Cond::Ne(R0, 0), "out");
        a.load8(R1, FP, D_RR).and_imm(R1, 0xc0).jump(Cond::Ne(R1, 0xc0), "out");
        a.load8(R9, FP, D_RR + 10).lsh_imm(R9, 8).load8(R1, FP, D_RR + 11).or(R9, R1);
        a.load8(R1, FP, D_RR + 2).jump(Cond::Ne(R1, 0), &skip);
        a.load8(R1, FP, D_RR + 3).jump(Cond::Eq(R1, 1), &v4).jump(Cond::Eq(R1, 28), &v6).jump(Cond::Always, &skip);
        a.label(&v4).jump(Cond::Ne(R9, 4), &skip);
        a.zero64(FP, D_LOOK + 16).store32_imm(FP, D_LOOK + 24, 0xffff_0000_u32 as i32);
        a.mov(R1, R6).mov(R2, R7).add_imm(R2, 12).mov(R3, FP).add_imm(R3, i32::from(D_LOOK + 28)).mov_imm(R4, 4);
        a.call(SKB_LOAD_BYTES).jump(Cond::Ne(R0, 0), "out").jump(Cond::Always, &keep);
        a.label(&v6).jump(Cond::Ne(R9, 16), &skip);
        a.mov(R1, R6).mov(R2, R7).add_imm(R2, 12).mov(R3, FP).add_imm(R3, i32::from(D_LOOK + 16)).mov_imm(R4, 16);
        a.call(SKB_LOAD_BYTES).jump(Cond::Ne(R0, 0), "out");
        a.label(&keep);
        a.map(R1, m.addrs).mov(R2, FP).add_imm(R2, i32::from(D_LOOK)).mov(R3, FP).add_imm(R3, i32::from(D_EXP)).mov_imm(R4, 0);
        a.call(UPDATE);
        a.label(&skip).add_imm(R7, 12).add(R7, R9);
    }
    a.label("out").mov_imm(R0, 1).exit();
    a.finish()
}

#[cfg(test)]
mod tests {
    use super::*;

    // Runs the few instructions classify4 and classify6 use, on a context of bytes; returns 1 local, 2 lan, 3 wan
    fn run(code: &[u64], ctx: &[u8]) -> u64 {
        let mut r = [0u64; 11];
        let mut pc = 0usize;
        loop {
            let c = code[pc];
            let (opc, dst, src) = (c as u8, (c >> 8 & 0xf) as usize, (c >> 12 & 0xf) as usize);
            let off = i64::from((c >> 16) as u16 as i16);
            let imm = (c >> 32) as u32 as i32;
            pc += 1;
            let jump = |taken: bool, pc: &mut usize| {
                if taken {
                    *pc = (*pc as i64 + off) as usize;
                }
            };
            match opc {
                0xb7 => r[dst] = i64::from(imm) as u64,
                0xbf => r[dst] = r[src],
                0xbc => r[dst] = u64::from(r[src] as u32),
                0x54 => r[dst] = u64::from(r[dst] as u32 & imm as u32),
                0x61 => {
                    assert_eq!(src, 6, "only the context is read");
                    let at = off as usize;
                    r[dst] = u64::from(u32::from_le_bytes(ctx[at..at + 4].try_into().unwrap()));
                }
                0x05 => jump(true, &mut pc),
                0x16 => jump(r[dst] as u32 == imm as u32, &mut pc),
                0x56 => jump(r[dst] as u32 != imm as u32, &mut pc),
                0x95 => return r[0],
                _ => panic!("instruction {opc:#x} not expected here"),
            }
        }
    }
    fn wrap(family: u32) -> Vec<u64> {
        let mut a = Asm::new();
        if family == 4 {
            a.load32(R2, R6, USER_IP4);
            classify4(&mut a);
        } else {
            for (i, r) in [R2, R3, R4, R5].into_iter().enumerate() {
                a.load32(r, R6, USER_IP6 + 4 * i as i16);
            }
            classify6(&mut a);
        }
        a.label("local").mov_imm(R0, 1).exit();
        a.label("lan").mov_imm(R0, 2).exit();
        a.label("wan").mov_imm(R0, 3).exit();
        a.finish()
    }
    fn v4(s: &str) -> u64 {
        let ip: std::net::Ipv4Addr = s.parse().unwrap();
        let mut ctx = [0u8; 32];
        ctx[4..8].copy_from_slice(&ip.octets());
        run(&wrap(4), &ctx)
    }
    fn v6(s: &str) -> u64 {
        let ip: std::net::Ipv6Addr = s.parse().unwrap();
        let mut ctx = [0u8; 32];
        ctx[8..24].copy_from_slice(&ip.octets());
        run(&wrap(6), &ctx)
    }

    #[test]
    fn ipv4_addresses_are_classified() {
        for (ip, want) in [
            ("127.0.0.1", 1),
            ("127.8.9.1", 1),
            ("0.0.0.0", 1),
            ("10.1.2.3", 2),
            ("192.168.1.1", 2),
            ("172.16.0.1", 2),
            ("172.31.255.1", 2),
            ("169.254.3.4", 2),
            ("224.0.0.251", 2),
            ("255.255.255.255", 2),
            ("172.32.0.1", 3),
            ("192.169.1.1", 3),
            ("1.1.1.1", 3),
            ("11.0.0.1", 3),
            ("8.8.8.8", 3),
        ] {
            assert_eq!(v4(ip), want, "{ip}");
        }
    }

    #[test]
    fn ipv6_addresses_are_classified() {
        for (ip, want) in [
            ("::1", 1),
            ("::", 1),
            ("::ffff:127.0.0.1", 1),
            ("::ffff:192.168.1.1", 2),
            ("::ffff:1.1.1.1", 3),
            ("fe80::1", 2),
            ("febf::1", 2),
            ("fec0::1", 3),
            ("fd12:3456::1", 2),
            ("fc00::1", 2),
            ("ff02::fb", 2),
            ("2a01:cb15::1", 3),
            ("2606:4700::1111", 3),
            ("::2", 3),
        ] {
            assert_eq!(v6(ip), want, "{ip}");
        }
    }

    #[test]
    fn the_programs_assemble() {
        let f = Fields {
            parent: 1,
            tgid: 2,
            mm: 3,
            exe_file: 4,
            f_inode: 5,
            i_ino: 6,
            i_sb: 7,
            i_generation: 8,
            i_uid: 10,
            s_dev: 9,
            signal: 11,
            tty: 12,
            tty_index: 13,
            tty_driver: 14,
            major: 15,
        };
        let m = Maps { rules: 3, events: 4, seen: 5, names: 6, addrs: 7, resolvers: 8, dns: 9, scratch: 10 };
        for family in [4, 6] {
            let code = program(family, &f, &m);
            assert!(code.len() < 4096, "{}", code.len());
            assert_eq!(*code.last().unwrap(), 0x95);
        }
        assert_eq!(*dns(&m).last().unwrap(), 0x95);
        assert_eq!(EVENT, 80);
    }

    #[test]
    fn events_carry_the_address() {
        let mut b = [0u8; EVENT];
        b[66..72].copy_from_slice(&[0xff, 0xff, 1, 1, 1, 1]);
        b[72..].copy_from_slice(&[136, 0, 0, 0, 3, 0, 0, 0]);
        let e = Event::from_bytes(&b).unwrap();
        assert_eq!(e.address(), Some("1.1.1.1".parse().unwrap()));
        assert_eq!((e.tty_major, e.tty_index), (136, 3));
        b[56..72].copy_from_slice(&"2001:db8::1".parse::<std::net::Ipv6Addr>().unwrap().octets());
        assert_eq!(Event::from_bytes(&b).unwrap().address(), Some("2001:db8::1".parse().unwrap()));
        // From an engine that does not send them yet
        let e = Event::from_bytes(&b[..56]).unwrap();
        assert_eq!((e.address(), e.tty_major), (None, 0));
        assert!(Event::from_bytes(&b[..55]).is_none());
    }

    // The DNS program on a packet: a small machine with the stack, the scratch value, the socket's mark and the maps
    // as regions of memory (a pointer is region << 32 | offset)
    const STACK: u64 = 1 << 32;
    const SCR: u64 = 2 << 32;
    const STORE: u64 = 3 << 32;
    const VALUE: u64 = 4 << 32;
    const MAPS: Maps = Maps { rules: 0, events: 0, seen: 0, names: 21, addrs: 22, resolvers: 23, dns: 24, scratch: 25 };

    struct Machine {
        stack: Vec<u8>,
        scratch: Vec<u8>,
        store: Option<[u8; 16]>,
        packet: Vec<u8>,
        names: Vec<Vec<u8>>,
        resolvers: Vec<[u8; 16]>,
        added: Vec<([u8; 32], u64)>,
    }

    impl Machine {
        fn mem(&mut self, p: u64, n: usize) -> &mut [u8] {
            let at = (p & 0xffff_ffff) as usize;
            let region = match p >> 32 {
                1 => &mut self.stack,
                2 => &mut self.scratch,
                3 => self.store.as_mut().unwrap().as_mut_slice(),
                4 => return &mut self.stack[..0],
                r => panic!("no region {r}"),
            };
            &mut region[at..at + n]
        }
        fn run(&mut self, code: &[u64]) -> u64 {
            let mut r = [0u64; 11];
            r[10] = STACK + 512;
            let mut pc = 0usize;
            loop {
                let c = code[pc];
                let (opc, dst, src) = (c as u8, (c >> 8 & 0xf) as usize, (c >> 12 & 0xf) as usize);
                let off = i64::from((c >> 16) as u16 as i16);
                let imm = i64::from((c >> 32) as u32 as i32) as u64;
                pc += 1;
                let addr = |base: u64| base.wrapping_add(off as u64);
                let mut cond = |taken: bool| {
                    if taken {
                        pc = (pc as i64 + off) as usize;
                    }
                };
                match opc {
                    0xb7 => r[dst] = imm,
                    0xbf => r[dst] = r[src],
                    0x07 => r[dst] = r[dst].wrapping_add(imm),
                    0x0f => r[dst] = r[dst].wrapping_add(r[src]),
                    0x1f => r[dst] = r[dst].wrapping_sub(r[src]),
                    0x4f => r[dst] |= r[src],
                    0x57 => r[dst] &= imm,
                    0x67 => r[dst] <<= imm,
                    0x77 => r[dst] >>= imm,
                    0x18 => {
                        r[dst] = imm;
                        pc += 1;
                    }
                    0x61 | 0x71 | 0x79 if src == 6 => {
                        r[dst] = match off {
                            0 => self.packet.len() as u64,
                            168 => 0x77,
                            _ => panic!("context field {off}"),
                        }
                    }
                    0x71 => r[dst] = u64::from(self.mem(addr(r[src]), 1)[0]),
                    0x61 => r[dst] = u64::from(u32::from_le_bytes(self.mem(addr(r[src]), 4).try_into().unwrap())),
                    0x79 => r[dst] = u64::from_le_bytes(self.mem(addr(r[src]), 8).try_into().unwrap()),
                    0x73 => self.mem(addr(r[dst]), 1)[0] = r[src] as u8,
                    0x63 => self.mem(addr(r[dst]), 4).copy_from_slice(&(r[src] as u32).to_le_bytes()),
                    0x7b => self.mem(addr(r[dst]), 8).copy_from_slice(&r[src].to_le_bytes()),
                    0x72 => self.mem(addr(r[dst]), 1)[0] = imm as u8,
                    0x62 => self.mem(addr(r[dst]), 4).copy_from_slice(&(imm as u32).to_le_bytes()),
                    0x7a => self.mem(addr(r[dst]), 8).copy_from_slice(&imm.to_le_bytes()),
                    0x05 => cond(true),
                    0x15 => cond(r[dst] == imm),
                    0x55 => cond(r[dst] != imm),
                    0xa5 => cond(r[dst] < imm),
                    0x25 => cond(r[dst] > imm),
                    0xc5 => cond((r[dst] as i64) < imm as i64),
                    0x85 => {
                        r[0] = self.call(imm as i32, &r);
                    }
                    0x95 => return r[0],
                    _ => panic!("instruction {opc:#x} at {}", pc - 1),
                }
            }
        }
        fn call(&mut self, helper: i32, r: &[u64; 11]) -> u64 {
            match helper {
                SOCKET_COOKIE => 77,
                SKB_LOAD_BYTES => {
                    let (from, n) = (r[2] as usize, r[4] as usize);
                    if from + n > self.packet.len() {
                        return (-14i64) as u64;
                    }
                    let bytes = self.packet[from..from + n].to_vec();
                    self.mem(r[3], n).copy_from_slice(&bytes);
                    0
                }
                LOOKUP => {
                    let map = r[1] as i32;
                    if map == MAPS.scratch {
                        return SCR;
                    }
                    if map == MAPS.dns {
                        assert_eq!(u64::from_le_bytes(self.mem(r[2], 8).try_into().unwrap()), 77);
                        return if self.store.is_some() { STORE } else { 0 };
                    }
                    let n = if map == MAPS.names { SCRATCH } else { 16 };
                    let key = self.mem(r[2], n).to_vec();
                    let found = if map == MAPS.names {
                        self.names.contains(&key)
                    } else {
                        assert_eq!(map, MAPS.resolvers);
                        self.resolvers.iter().any(|x| x[..] == key[..])
                    };
                    if found { VALUE } else { 0 }
                }
                KTIME => 1000,
                UPDATE => {
                    assert_eq!(r[1] as i32, MAPS.addrs);
                    let key: [u8; 32] = self.mem(r[2], 32).try_into().unwrap();
                    let until = u64::from_le_bytes(self.mem(r[3], 8).try_into().unwrap());
                    self.added.push((key, until));
                    0
                }
                h => panic!("helper {h}"),
            }
        }
    }

    fn mapped(a: [u8; 4]) -> [u8; 16] {
        std::net::Ipv4Addr::from(a).to_ipv6_mapped().octets()
    }

    // An answer of the resolver 192.168.1.1 for `name`: a CNAME, then two A records and one AAAA
    fn reply(name: &str, from: [u8; 4]) -> Vec<u8> {
        let mut dns = vec![0x12, 0x34, 0x81, 0x80, 0, 1, 0, 4, 0, 0, 0, 0];
        for l in name.split('.') {
            dns.push(l.len() as u8);
            dns.extend_from_slice(l.as_bytes());
        }
        dns.extend_from_slice(&[0, 0, 1, 0, 1]);
        dns.extend_from_slice(&[0xc0, 12, 0, 5, 0, 1, 0, 0, 0, 60, 0, 2, 0xc0, 12]);
        for ip in [[1, 1, 1, 1], [1, 0, 0, 1]] {
            dns.extend_from_slice(&[0xc0, 12, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4]);
            dns.extend_from_slice(&ip);
        }
        dns.extend_from_slice(&[0xc0, 12, 0, 28, 0, 1, 0, 0, 0, 60, 0, 16]);
        dns.extend_from_slice(&[0x26, 0x06, 0x47, 0, 0x47, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x11, 0x11]);
        let mut p = vec![0x45, 0, 0, 0, 0, 0, 0, 0, 64, 17, 0, 0];
        p.extend_from_slice(&from);
        p.extend_from_slice(&[192, 168, 1, 20]);
        p.extend_from_slice(&[0, 53, 0xc0, 0x01, 0, 0, 0, 0]);
        p.extend_from_slice(&dns);
        p
    }

    fn machine(packet: Vec<u8>) -> Machine {
        let program = key(7, 42);
        Machine {
            stack: vec![0; 512],
            scratch: vec![0xaa; SCRATCH],
            store: Some(program),
            packet,
            names: vec![name_key(&program, "one.one.one.one").to_vec()],
            resolvers: vec![mapped([192, 168, 1, 1])],
            added: Vec::new(),
        }
    }

    #[test]
    fn an_answer_for_an_allowed_name_allows_its_addresses() {
        let mut m = machine(reply("One.ONE.one.one", [192, 168, 1, 1]));
        assert_eq!(m.run(&dns(&MAPS)), 1);
        let program = key(7, 42);
        let got: Vec<[u8; 32]> = m.added.iter().map(|(k, _)| *k).collect();
        let aaaa: [u8; 16] = "2606:4700:4700::1111".parse::<std::net::Ipv6Addr>().unwrap().octets();
        assert_eq!(
            got,
            vec![addr_key(&program, &mapped([1, 1, 1, 1])), addr_key(&program, &mapped([1, 0, 0, 1])), addr_key(&program, &aaaa)]
        );
        assert!(m.added.iter().all(|(_, until)| *until == 1000 + (1 << ADDR_LIFE_SHIFT)));
    }

    #[test]
    fn other_names_sockets_and_servers_allow_nothing() {
        for (mut m, why) in [
            (machine(reply("dns.google", [192, 168, 1, 1])), "another name"),
            (machine(reply("one.one.one.one.evil.example", [192, 168, 1, 1])), "a longer name"),
            (machine(reply("one.one.one.one", [192, 168, 1, 66])), "not a resolver"),
        ] {
            assert_eq!(m.run(&dns(&MAPS)), 1);
            assert!(m.added.is_empty(), "{why}");
        }
        let mut m = machine(reply("one.one.one.one", [192, 168, 1, 1]));
        m.store = None;
        m.run(&dns(&MAPS));
        assert!(m.added.is_empty(), "a socket no rule marked");
        let mut short = reply("one.one.one.one", [192, 168, 1, 1]);
        short.truncate(60);
        let mut m = machine(short);
        m.run(&dns(&MAPS));
        assert!(m.added.is_empty(), "a cut packet");
    }
}
