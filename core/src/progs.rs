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
//   - the address: loopback is always allowed (local IPC needs it); with "local network only", the local ranges too.
// Refused: the system call fails with EPERM, and one event goes to the ring buffer (who, which family and port; never the
// address). Nothing is kept per process: the walk is redone at each connection, a few dozen reads of kernel memory.
use crate::bpf::{Asm, Cond, FP, R0, R1, R2, R3, R4, R5, R6, R7, R8, R9};
use crate::btf::Fields;
use std::os::unix::io::RawFd;

pub const DEPTH: usize = 8;
pub const FIRST_USER: i32 = 1000;

// Verdicts, the strictest is the largest
pub const ALL: u32 = 1;
pub const LAN: u32 = 2;
pub const NONE: u32 = 3;
// Not a verdict: the mark of an agent's session (Lia's fili-ai-session, fili-ai-daemon). What it runs without a rule is asked in medium
pub const AGENT: u32 = 4;
// Added to a verdict stricter than ALL that only its own program obeys: what an application declares (declared.rs).
// "None" declared by a viewer says it never connects, not that nothing it starts may (a browser opened by `xdg-open`,
// another application); the user's own rules are inherited
pub const OWN_ONLY: u32 = 4;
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
}
pub const EVENT: usize = std::mem::size_of::<Event>();

impl Event {
    pub fn from_bytes(b: &[u8]) -> Option<Event> {
        if b.len() < EVENT {
            return None;
        }
        // SAFETY: Event is plain data of EVENT bytes, read unaligned
        Some(unsafe { std::ptr::read_unaligned(b.as_ptr() as *const Event) })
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

// Stack
const KEY: i16 = -16; // device at -16, inode at -8
const TMP: i16 = -24;
const GEN: i16 = -32;
const ACC: i16 = -36;
const OWN: i16 = -40; // owner of the program file (level 0)
const AGT: i16 = -44; // 1 when the chain goes through an agent's session
const EVT: i16 = -96; // Event, 56 bytes

// struct bpf_sock_addr
const USER_IP4: i16 = 4;
const USER_IP6: i16 = 8;
const USER_PORT: i16 = 24;

// Copies `size` bytes of kernel memory at r`base` + `off` to the stack at `to` (zeroes when it cannot)
fn read(a: &mut Asm, to: i16, size: i32, base: u8, off: u32) {
    a.mov(R1, FP).add_imm(R1, to as i32).mov_imm(R2, size).mov(R3, base).add_imm(R3, off as i32).call(READ_KERNEL);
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
    a.jump(Cond::Eq32(R4, 0xffff0000u32 as i32), "mapped");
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

// One event: who (already in EVT), the family, the port and the name of the process
fn emit(a: &mut Asm, family: u32, events: RawFd) {
    a.store32_imm(FP, EVT + 12, family as i32);
    a.load32(R1, R6, USER_PORT).store32(FP, EVT + 16, R1);
    a.mov(R1, FP).add_imm(R1, (EVT + 40) as i32).mov_imm(R2, 16).call(CURRENT_COMM);
    a.map(R1, events).mov(R2, FP).add_imm(R2, EVT as i32).mov_imm(R3, EVENT as i32).mov_imm(R4, 0).call(RINGBUF_OUTPUT);
}

pub fn program(family: u32, f: &Fields, rules: RawFd, events: RawFd, seen: RawFd) -> Vec<u64> {
    let mut a = Asm::new();
    a.mov(R6, R1);
    for i in 0..7 {
        a.zero64(FP, EVT + 8 * i);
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
        a.map(R1, rules).mov(R2, FP).add_imm(R2, KEY as i32).call(LOOKUP);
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
        a.load32(R2, FP, ACC).jump(Cond::GeR(R2, R1), &next);
        a.store32(FP, ACC, R1);
        a.label(&next);
        if level + 1 < DEPTH {
            follow(&mut a, R7, R7, f.parent);
        }
    }
    // No rule on the chain: the entry of the mode decides (none at all: allowed, as before the first sync)
    a.load32(R1, FP, ACC).jump(Cond::Ne(R1, 0), "ruled");
    a.zero64(FP, KEY).zero64(FP, KEY + 8);
    a.map(R1, rules).mov(R2, FP).add_imm(R2, KEY as i32).call(LOOKUP);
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
    a.map(R1, seen).mov(R2, FP).add_imm(R2, KEY as i32).call(LOOKUP);
    a.jump(Cond::Ne(R0, 0), "ruled");
    a.zero64(FP, TMP);
    a.map(R1, seen).mov(R2, FP).add_imm(R2, KEY as i32).mov(R3, FP).add_imm(R3, TMP as i32).mov_imm(R4, 0).call(UPDATE);
    a.store32_imm(FP, EVT + 8, ALL as i32);
    emit(&mut a, family, events);
    a.label("ruled");
    a.load32(R1, FP, ACC).jump(Cond::Lt(R1, LAN as i32), "allow");
    a.store32(FP, EVT + 8, R1);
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
    // Refused: one event, then EPERM
    emit(&mut a, family, events);
    a.mov_imm(R0, 0).exit();
    a.label("local");
    a.label("allow").mov_imm(R0, 1).exit();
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
            let off = (c >> 16) as u16 as i16 as i64;
            let imm = (c >> 32) as u32 as i32;
            pc += 1;
            let jump = |taken: bool, pc: &mut usize| {
                if taken {
                    *pc = (*pc as i64 + off) as usize
                }
            };
            match opc {
                0xb7 => r[dst] = imm as i64 as u64,
                0xbf => r[dst] = r[src],
                0xbc => r[dst] = r[src] as u32 as u64,
                0x54 => r[dst] = (r[dst] as u32 & imm as u32) as u64,
                0x61 => {
                    assert_eq!(src, 6, "only the context is read");
                    let at = off as usize;
                    r[dst] = u32::from_le_bytes(ctx[at..at + 4].try_into().unwrap()) as u64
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
        };
        for family in [4, 6] {
            let code = program(family, &f, 3, 4, 5);
            assert!(code.len() < 4096, "{}", code.len());
            assert_eq!(*code.last().unwrap(), 0x95);
        }
        assert_eq!(EVENT, 56);
    }
}
