// Where the running kernel keeps the fields the programs read (the parent of a process, its executable file, the inode of that
// file): read once, at load time, from the description of its own types (/sys/kernel/btf/vmlinux). It changes from one kernel
// to the next, so it cannot be written down. Members of anonymous structures and unions are followed (mm_struct keeps most of
// its fields in one).
// Kernel ABI: eBPF instructions, BTF records and bpf attributes have fixed-width fields; descriptors, offsets and
// immediates are stored as the kernel defines them, sign and width reinterpreted on purpose
#![allow(clippy::cast_possible_truncation, clippy::cast_possible_wrap, clippy::cast_sign_loss)]
use std::fs;

#[derive(Clone, Copy, Debug, PartialEq)]
pub struct Fields {
    pub parent: u32,       // task_struct.real_parent
    pub tgid: u32,         // task_struct.tgid
    pub mm: u32,           // task_struct.mm
    pub exe_file: u32,     // mm_struct.exe_file
    pub f_inode: u32,      // file.f_inode
    pub i_ino: u32,        // inode.i_ino
    pub i_sb: u32,         // inode.i_sb
    pub i_generation: u32, // inode.i_generation
    pub i_uid: u32,        // inode.i_uid (kuid_t: its value first)
    pub s_dev: u32,        // super_block.s_dev
    pub signal: u32,       // task_struct.signal
    pub tty: u32,          // signal_struct.tty: the controlling terminal
    pub tty_index: u32,    // tty_struct.index
    pub tty_driver: u32,   // tty_struct.driver
    pub major: u32,        // tty_driver.major
}

pub fn fields() -> Result<Fields, String> {
    let b = fs::read("/sys/kernel/btf/vmlinux").map_err(|e| format!("/sys/kernel/btf/vmlinux: {e}"))?;
    fields_in(&b)
}

const STRUCT: u32 = 4;
const UNION: u32 = 5;

struct Btf<'a> {
    b: &'a [u8],
    strings: usize,
    types: Vec<usize>, // offset of each type, by id (0: void)
}

impl<'a> Btf<'a> {
    // Header: magic u16, version u8, flags u8, then u32: header length, types offset and length, strings offset and length
    fn parse(b: &'a [u8]) -> Option<Btf<'a>> {
        if b.get(..2)? != [0x9f, 0xeb] {
            return None;
        }
        let u = |at: usize| Some(u32::from_le_bytes(b.get(at..at + 4)?.try_into().ok()?));
        let head = u(4)? as usize;
        let (start, len) = (head + u(8)? as usize, u(12)? as usize);
        let strings = head + u(16)? as usize;
        let mut types = vec![0];
        let mut at = start;
        while at < start + len {
            let info = u(at + 4)?;
            let (n, kind) = ((info & 0xffff) as usize, info >> 24 & 0x1f);
            types.push(at);
            at += 12
                + match kind {
                    1 | 14 | 17 => 4,          // integer, variable, declaration tag
                    3 => 12,                   // array
                    4 | 5 | 15 | 19 => 12 * n, // structure, union, section, 64 bit enumeration
                    6 | 13 => 8 * n,           // enumeration, function prototype
                    _ => 0,
                };
        }
        Some(Btf { b, strings, types })
    }
    fn u32_at(&self, at: usize) -> Option<u32> {
        Some(u32::from_le_bytes(self.b.get(at..at + 4)?.try_into().ok()?))
    }
    fn is(&self, name: u32, s: &str) -> bool {
        let at = self.strings + name as usize;
        self.b.get(at..at + s.len()) == Some(s.as_bytes()) && self.b.get(at + s.len()) == Some(&0)
    }
    fn kind(&self, id: u32) -> Option<(usize, u32, usize, bool)> {
        let at = *self.types.get(id as usize)?;
        let info = self.u32_at(at + 4)?;
        Some((at, info >> 24 & 0x1f, (info & 0xffff) as usize, info >> 31 == 1))
    }
    // The structure of that name (the first one with members: a forward declaration has none)
    fn find(&self, name: &str) -> Option<u32> {
        (1..self.types.len() as u32).find(|&id| {
            self.kind(id)
                .is_some_and(|(at, kind, n, _)| kind == STRUCT && n > 0 && self.u32_at(at).is_some_and(|s| self.is(s, name)))
        })
    }
    // Byte offset of a member, looking into anonymous structures and unions
    fn member(&self, id: u32, name: &str) -> Option<u32> {
        let (at, kind, n, bits) = self.kind(id)?;
        if kind != STRUCT && kind != UNION {
            return None;
        }
        for i in 0..n {
            let m = at + 12 + 12 * i;
            let (mname, mtype, moff) = (self.u32_at(m)?, self.u32_at(m + 4)?, self.u32_at(m + 8)?);
            let off = if bits { moff & 0xff_ffff } else { moff } / 8;
            if mname == 0 {
                if let Some(inner) = self.member(mtype, name) {
                    return Some(off + inner);
                }
            } else if self.is(mname, name) {
                return Some(off);
            }
        }
        None
    }
    fn field(&self, s: &str, m: &str) -> Result<u32, String> {
        let id = self.find(s).ok_or_else(|| format!("kernel types: no struct {s}"))?;
        self.member(id, m).ok_or_else(|| format!("kernel types: no {s}.{m}"))
    }
}

fn fields_in(b: &[u8]) -> Result<Fields, String> {
    let t = Btf::parse(b).ok_or("kernel types: unreadable")?;
    Ok(Fields {
        parent: t.field("task_struct", "real_parent")?,
        tgid: t.field("task_struct", "tgid")?,
        mm: t.field("task_struct", "mm")?,
        exe_file: t.field("mm_struct", "exe_file")?,
        f_inode: t.field("file", "f_inode")?,
        i_ino: t.field("inode", "i_ino")?,
        i_sb: t.field("inode", "i_sb")?,
        i_generation: t.field("inode", "i_generation")?,
        i_uid: t.field("inode", "i_uid")?,
        s_dev: t.field("super_block", "s_dev")?,
        signal: t.field("task_struct", "signal")?,
        tty: t.field("signal_struct", "tty")?,
        tty_index: t.field("tty_struct", "index")?,
        tty_driver: t.field("tty_struct", "driver")?,
        major: t.field("tty_driver", "major")?,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    // A made-up description: an integer, then mm_struct whose exe_file sits in an anonymous structure at byte 16
    #[test]
    fn members_of_anonymous_structures_are_found() {
        let strings = b"\0mm_struct\0exe_file\0other\0";
        let types: Vec<u32> = [
            vec![0, 1 << 24, 4, 32],                       // 1: an integer and its encoding
            vec![0, 4 << 24 | 2, 16, 20, 1, 0, 11, 1, 64], // 2: anonymous struct { other at 0; exe_file at 8 }
            vec![1, 4 << 24 | 1, 64, 0, 2, 8 * 16],        // 3: mm_struct { anonymous at 16 }
        ]
        .concat();
        let mut b = vec![0x9f, 0xeb, 1, 0];
        for v in [24, 0, types.len() as u32 * 4, types.len() as u32 * 4, strings.len() as u32].into_iter().chain(types) {
            b.extend(v.to_le_bytes());
        }
        b.extend(strings);
        let t = Btf::parse(&b).unwrap();
        assert_eq!(t.field("mm_struct", "exe_file"), Ok(24));
        assert!(t.field("mm_struct", "nothing").is_err());
        assert!(Btf::parse(b"").is_none());
    }

    // On the machine that builds, the real description when there is one
    #[test]
    fn the_running_kernel_has_every_field() {
        if let Ok(b) = fs::read("/sys/kernel/btf/vmlinux") {
            let f = fields_in(&b).unwrap();
            assert!(f.exe_file > 0 && f.i_sb > 0 && f.parent > 0 && f.signal > 0 && f.tty > 0 && f.tty_index > 0);
        }
    }
}
