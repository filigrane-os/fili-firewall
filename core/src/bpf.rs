// The bpf(2) system call and a small assembler for eBPF instructions, with named jump targets. The programs are written as
// instructions (progs.rs): no compiler, no library, nothing to parse at run time, as the traffic counter of Sismographe.
// Kernel ABI: eBPF instructions, BTF records and bpf attributes have fixed-width fields; descriptors, offsets and
// immediates are stored as the kernel defines them, sign and width reinterpreted on purpose
#![allow(clippy::cast_possible_truncation, clippy::cast_possible_wrap, clippy::cast_sign_loss)]
use std::{
    ffi::CString,
    io,
    os::unix::io::{AsRawFd, FromRawFd, OwnedFd, RawFd},
};

pub const MAP_CREATE: libc::c_int = 0;
pub const MAP_UPDATE: libc::c_int = 2;
pub const MAP_DELETE: libc::c_int = 3;
pub const MAP_NEXT_KEY: libc::c_int = 4;
pub const PROG_LOAD: libc::c_int = 5;
pub const OBJ_PIN: libc::c_int = 6;
pub const OBJ_GET: libc::c_int = 7;
pub const LINK_CREATE: libc::c_int = 28;

pub const HASH: u32 = 1;
pub const LRU_HASH: u32 = 9;
pub const RINGBUF: u32 = 27;
pub const PERCPU_ARRAY: u32 = 6;
// Map flags: entries allocated when written
pub const NO_PREALLOC: u32 = 1;

// union bpf_attr, filled by offset
#[repr(C, align(8))]
pub struct Attr(pub [u8; 144]);

impl Attr {
    pub fn new() -> Attr {
        Attr([0; 144])
    }
    #[must_use]
    pub fn u32(mut self, at: usize, v: u32) -> Attr {
        self.0[at..at + 4].copy_from_slice(&v.to_ne_bytes());
        self
    }
    #[must_use]
    pub fn u64(mut self, at: usize, v: u64) -> Attr {
        self.0[at..at + 8].copy_from_slice(&v.to_ne_bytes());
        self
    }
    #[must_use]
    pub fn ptr<T>(self, at: usize, p: *const T) -> Attr {
        self.u64(at, p as usize as u64)
    }
    #[must_use]
    pub fn name(mut self, at: usize, s: &str) -> Attr {
        let n = s.len().min(15);
        self.0[at..at + n].copy_from_slice(&s.as_bytes()[..n]);
        self
    }
    pub fn fd(&mut self, cmd: libc::c_int) -> io::Result<OwnedFd> {
        // SAFETY: the kernel returned a new descriptor that nothing else owns
        self.call(cmd).map(|fd| unsafe { OwnedFd::from_raw_fd(fd as RawFd) })
    }
    pub fn call(&mut self, cmd: libc::c_int) -> io::Result<libc::c_long> {
        // SAFETY: a zeroed attribute of the given size; the pointers in it outlive the call (held by the callers)
        let r = unsafe { libc::syscall(libc::SYS_bpf, cmd, self.0.as_mut_ptr(), self.0.len()) };
        if r < 0 { Err(io::Error::last_os_error()) } else { Ok(r) }
    }
}

impl Default for Attr {
    fn default() -> Self {
        Self::new()
    }
}

pub fn pin(fd: &OwnedFd, path: &str) -> io::Result<()> {
    let path = CString::new(path)?;
    Attr::new().ptr(0, path.as_ptr()).u32(8, fd.as_raw_fd() as u32).call(OBJ_PIN).map(|_| ())
}

pub fn get(path: &str, flags: u32) -> io::Result<OwnedFd> {
    let path = CString::new(path)?;
    Attr::new().ptr(0, path.as_ptr()).u32(12, flags).fd(OBJ_GET)
}

pub fn map(kind: u32, key: u32, value: u32, entries: u32, name: &str) -> io::Result<OwnedFd> {
    map_flags(kind, key, value, entries, 0, name)
}
pub fn map_flags(kind: u32, key: u32, value: u32, entries: u32, flags: u32, name: &str) -> io::Result<OwnedFd> {
    Attr::new().u32(0, kind).u32(4, key).u32(8, value).u32(12, entries).u32(16, flags).name(28, name).fd(MAP_CREATE)
}

// Map elements: key and value as bytes of the right size
pub fn update(map: &OwnedFd, key: &[u8], value: &[u8]) -> io::Result<()> {
    Attr::new().u32(0, map.as_raw_fd() as u32).ptr(8, key.as_ptr()).ptr(16, value.as_ptr()).call(MAP_UPDATE).map(|_| ())
}
pub fn delete(map: &OwnedFd, key: &[u8]) -> io::Result<()> {
    Attr::new().u32(0, map.as_raw_fd() as u32).ptr(8, key.as_ptr()).call(MAP_DELETE).map(|_| ())
}
// Every key of a map
pub fn keys(map: &OwnedFd, size: usize) -> io::Result<Vec<Vec<u8>>> {
    let mut out: Vec<Vec<u8>> = Vec::new();
    loop {
        let mut next = vec![0u8; size];
        let mut a = Attr::new().u32(0, map.as_raw_fd() as u32).ptr(16, next.as_mut_ptr());
        if let Some(last) = out.last() {
            a = a.ptr(8, last.as_ptr());
        }
        match a.call(MAP_NEXT_KEY) {
            Ok(_) => out.push(next),
            Err(e) if e.raw_os_error() == Some(libc::ENOENT) => return Ok(out),
            Err(e) => return Err(e),
        }
    }
}

pub fn load(name: &str, kind: u32, attach: u32, code: &[u64]) -> io::Result<OwnedFd> {
    let license = c"GPL";
    let attr = || {
        Attr::new()
            .u32(0, kind)
            .u32(4, code.len() as u32)
            .ptr(8, code.as_ptr())
            .ptr(16, license.as_ptr())
            .name(48, name)
            .u32(68, attach)
    };
    attr().fd(PROG_LOAD).map_err(|e| {
        // Once more for the reason
        let mut log = vec![0u8; 1 << 20];
        let _ = attr().u32(24, 1).u32(28, log.len() as u32).ptr(32, log.as_mut_ptr()).fd(PROG_LOAD);
        let log = String::from_utf8_lossy(&log);
        let why = log.trim_end_matches('\0').lines().rev().take(6).collect::<Vec<_>>().join(" | ");
        io::Error::new(e.kind(), format!("{name}: {e} {why}"))
    })
}

pub fn link(prog: &OwnedFd, target: RawFd, attach: u32) -> io::Result<OwnedFd> {
    Attr::new().u32(0, prog.as_raw_fd() as u32).u32(4, target as u32).u32(8, attach).fd(LINK_CREATE)
}

// ---- instructions ----

pub type Reg = u8;
pub const R0: Reg = 0;
pub const R1: Reg = 1;
pub const R2: Reg = 2;
pub const R3: Reg = 3;
pub const R4: Reg = 4;
pub const R5: Reg = 5;
pub const R6: Reg = 6;
pub const R7: Reg = 7;
pub const R8: Reg = 8;
pub const R9: Reg = 9;
pub const FP: Reg = 10;

// struct bpf_insn: code, destination and source registers, offset, immediate
pub fn op(code: u8, dst: Reg, src: Reg, off: i16, imm: i32) -> u64 {
    u64::from(code) | u64::from(dst | src << 4) << 8 | u64::from(off as u16) << 16 | u64::from(imm as u32) << 32
}

// Jump conditions (BPF_JMP or BPF_JMP32 class, immediate operand)
#[derive(Clone, Copy, Debug, PartialEq)]
pub enum Cond {
    Always,
    Eq(Reg, i32),
    Ne(Reg, i32),
    Lt(Reg, i32), // unsigned
    Eq32(Reg, i32),
    Ne32(Reg, i32),
    Ne32R(Reg, Reg), // registers, 32 bits
    GeR(Reg, Reg),   // registers, unsigned
    Gt(Reg, i32),    // unsigned
    Ge(Reg, i32),    // unsigned
    LtR(Reg, Reg),   // registers, unsigned
    Slt(Reg, i32),   // signed
}

enum Item {
    Code(u64),
    Jump(Cond, String),
    Label(String),
}

// A program under construction: instructions and jumps to labels, resolved by `finish`
#[derive(Default)]
pub struct Asm(Vec<Item>);

impl Asm {
    pub fn new() -> Asm {
        Asm(Vec::new())
    }
    pub fn raw(&mut self, code: u64) -> &mut Asm {
        self.0.push(Item::Code(code));
        self
    }
    pub fn mov(&mut self, dst: Reg, src: Reg) -> &mut Asm {
        self.raw(op(0xbf, dst, src, 0, 0))
    }
    pub fn mov_imm(&mut self, dst: Reg, imm: i32) -> &mut Asm {
        self.raw(op(0xb7, dst, 0, 0, imm))
    }
    pub fn mov32(&mut self, dst: Reg, src: Reg) -> &mut Asm {
        self.raw(op(0xbc, dst, src, 0, 0)) // keeps the low 32 bits, zeroes the others
    }
    pub fn add_imm(&mut self, dst: Reg, imm: i32) -> &mut Asm {
        self.raw(op(0x07, dst, 0, 0, imm))
    }
    pub fn and32_imm(&mut self, dst: Reg, imm: i32) -> &mut Asm {
        self.raw(op(0x54, dst, 0, 0, imm))
    }
    pub fn rsh_imm(&mut self, dst: Reg, imm: i32) -> &mut Asm {
        self.raw(op(0x77, dst, 0, 0, imm))
    }
    pub fn lsh_imm(&mut self, dst: Reg, imm: i32) -> &mut Asm {
        self.raw(op(0x67, dst, 0, 0, imm))
    }
    pub fn and_imm(&mut self, dst: Reg, imm: i32) -> &mut Asm {
        self.raw(op(0x57, dst, 0, 0, imm))
    }
    pub fn add(&mut self, dst: Reg, src: Reg) -> &mut Asm {
        self.raw(op(0x0f, dst, src, 0, 0))
    }
    pub fn sub(&mut self, dst: Reg, src: Reg) -> &mut Asm {
        self.raw(op(0x1f, dst, src, 0, 0))
    }
    pub fn or(&mut self, dst: Reg, src: Reg) -> &mut Asm {
        self.raw(op(0x4f, dst, src, 0, 0))
    }
    pub fn load8(&mut self, dst: Reg, src: Reg, off: i16) -> &mut Asm {
        self.raw(op(0x71, dst, src, off, 0))
    }
    pub fn store8(&mut self, dst: Reg, off: i16, src: Reg) -> &mut Asm {
        self.raw(op(0x73, dst, src, off, 0))
    }
    pub fn store8_imm(&mut self, dst: Reg, off: i16, imm: i32) -> &mut Asm {
        self.raw(op(0x72, dst, 0, off, imm))
    }
    pub fn load32(&mut self, dst: Reg, src: Reg, off: i16) -> &mut Asm {
        self.raw(op(0x61, dst, src, off, 0))
    }
    pub fn load64(&mut self, dst: Reg, src: Reg, off: i16) -> &mut Asm {
        self.raw(op(0x79, dst, src, off, 0))
    }
    pub fn store32(&mut self, dst: Reg, off: i16, src: Reg) -> &mut Asm {
        self.raw(op(0x63, dst, src, off, 0))
    }
    pub fn store64(&mut self, dst: Reg, off: i16, src: Reg) -> &mut Asm {
        self.raw(op(0x7b, dst, src, off, 0))
    }
    pub fn store32_imm(&mut self, dst: Reg, off: i16, imm: i32) -> &mut Asm {
        self.raw(op(0x62, dst, 0, off, imm))
    }
    pub fn zero64(&mut self, dst: Reg, off: i16) -> &mut Asm {
        self.raw(op(0x7a, dst, 0, off, 0))
    }
    pub fn call(&mut self, helper: i32) -> &mut Asm {
        self.raw(op(0x85, 0, 0, 0, helper))
    }
    pub fn exit(&mut self) -> &mut Asm {
        self.raw(0x95)
    }
    // r`dst` = the map (two instruction slots)
    pub fn map(&mut self, dst: Reg, fd: RawFd) -> &mut Asm {
        self.raw(op(0x18, dst, 1, 0, fd)).raw(0)
    }
    pub fn jump(&mut self, cond: Cond, label: &str) -> &mut Asm {
        self.0.push(Item::Jump(cond, label.to_string()));
        self
    }
    pub fn label(&mut self, label: &str) -> &mut Asm {
        self.0.push(Item::Label(label.to_string()));
        self
    }

    // The instructions, every jump pointing at its label; panics on a missing label or a jump too far (a bug of progs.rs)
    pub fn finish(&self) -> Vec<u64> {
        let mut at = std::collections::HashMap::new();
        let mut n = 0usize;
        for item in &self.0 {
            match item {
                Item::Label(l) => {
                    assert!(at.insert(l.as_str(), n).is_none(), "label {l} twice");
                }
                _ => n += 1,
            }
        }
        let mut out = Vec::with_capacity(n);
        for item in &self.0 {
            match item {
                Item::Code(c) => out.push(*c),
                Item::Label(_) => {}
                Item::Jump(cond, l) => {
                    let to = *at.get(l.as_str()).unwrap_or_else(|| panic!("no label {l}"));
                    let off = i16::try_from(to as i64 - out.len() as i64 - 1).expect("jump too far");
                    out.push(match *cond {
                        Cond::Always => op(0x05, 0, 0, off, 0),
                        Cond::Eq(r, v) => op(0x15, r, 0, off, v),
                        Cond::Ne(r, v) => op(0x55, r, 0, off, v),
                        Cond::Lt(r, v) => op(0xa5, r, 0, off, v),
                        Cond::Eq32(r, v) => op(0x16, r, 0, off, v),
                        Cond::Ne32(r, v) => op(0x56, r, 0, off, v),
                        Cond::Ne32R(a, b) => op(0x5e, a, b, off, 0),
                        Cond::GeR(a, b) => op(0x3d, a, b, off, 0),
                        Cond::Gt(r, v) => op(0x25, r, 0, off, v),
                        Cond::Ge(r, v) => op(0x35, r, 0, off, v),
                        Cond::LtR(a, b) => op(0xad, a, b, off, 0),
                        Cond::Slt(r, v) => op(0xc5, r, 0, off, v),
                    });
                }
            }
        }
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn instructions_are_encoded_as_the_kernel_reads_them() {
        assert_eq!(op(0xbf, 6, 1, 0, 0).to_le_bytes(), [0xbf, 0x16, 0, 0, 0, 0, 0, 0]);
        assert_eq!(op(0x7b, 10, 0, -8, 0).to_le_bytes(), [0x7b, 0x0a, 0xf8, 0xff, 0, 0, 0, 0]);
        assert_eq!(op(0xb7, 0, 0, 0, -1).to_le_bytes(), [0xb7, 0, 0, 0, 0xff, 0xff, 0xff, 0xff]);
    }

    #[test]
    fn jumps_land_on_their_labels() {
        let mut a = Asm::new();
        a.jump(Cond::Eq(R1, 0), "end").mov_imm(R0, 1).map(R1, 3).jump(Cond::Always, "end").label("back").exit();
        a.label("end").mov_imm(R0, 0).jump(Cond::Always, "back");
        let c = a.finish();
        assert_eq!(c.len(), 8);
        assert_eq!(c[0] >> 16 & 0xffff, 5); // over mov, the two slots of the map, the jump and exit
        assert_eq!(c[4] >> 16 & 0xffff, 1);
        assert_eq!((c[7] >> 16 & 0xffff) as u16 as i16, -3);
    }
}
