// How the kernel will recognise a program: the device of the file system as the kernel numbers it (superblock, the one
// /proc/self/mountinfo shows, not the st_dev of stat, which differs on btrfs subvolumes), the inode, and the generation of the
// inode when the file system lets us read it (btrfs, ext4: two subvolumes of one btrfs share a device and may reuse an inode
// number; the generation tells them apart). tmpfs has none we can read: the rule then matches any generation.
use std::{fs, io, mem, os::unix::ffi::OsStrExt, os::unix::io::AsRawFd, path::Path};

#[derive(Clone, Copy, Debug, PartialEq)]
pub struct Id {
    pub dev: u32, // kernel encoding: major << 20 | minor
    pub ino: u64,
    pub generation: Option<u32>,
}

const STATX_INO: u32 = 0x100;
const STATX_MNT_ID: u32 = 0x1000;
const FS_IOC_GETVERSION: libc::c_ulong = 0x8008_7601;

pub fn of(path: &Path) -> io::Result<Id> {
    let c = std::ffi::CString::new(path.as_os_str().as_bytes())?;
    // SAFETY: statx fills the zeroed structure
    let st = unsafe {
        let mut st: libc::statx = mem::zeroed();
        if libc::statx(libc::AT_FDCWD, c.as_ptr(), 0, STATX_INO | STATX_MNT_ID, &raw mut st) != 0 {
            return Err(io::Error::last_os_error());
        }
        st
    };
    if u32::from(st.stx_mode) & libc::S_IFMT != libc::S_IFREG {
        return Err(io::Error::other("not a file"));
    }
    let mountinfo = fs::read_to_string("/proc/self/mountinfo")?;
    let dev = device(&mountinfo, st.stx_mnt_id).ok_or_else(|| io::Error::other("its file system is not in mountinfo"))?;
    let generation = fs::File::open(path).ok().and_then(|f| {
        let mut g: libc::c_long = 0;
        // SAFETY: the ioctl writes one long
        // The generation is a 32-bit number the kernel hands over in a long
        #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
        (unsafe { libc::ioctl(f.as_raw_fd(), FS_IOC_GETVERSION as _, &mut g) } == 0).then_some(g as u32)
    });
    Ok(Id { dev, ino: st.stx_ino, generation })
}

// "36 35 0:28 / /home rw ..." : mount id, parent, major:minor
fn device(mountinfo: &str, mnt_id: u64) -> Option<u32> {
    mountinfo.lines().find_map(|l| {
        let mut f = l.split(' ');
        if f.next()?.parse::<u64>().ok()? != mnt_id {
            return None;
        }
        let (major, minor) = f.nth(1)?.split_once(':')?;
        Some(major.parse::<u32>().ok()? << 20 | minor.parse::<u32>().ok()?)
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_device_comes_from_mountinfo() {
        let m = "30 1 0:28 /@void / rw - btrfs /dev/x rw\n34 30 259:3 / /boot rw - vfat /dev/y rw\n";
        assert_eq!(device(m, 30), Some(28));
        assert_eq!(device(m, 34), Some(259 << 20 | 3));
        assert_eq!(device(m, 1), None);
    }

    #[test]
    fn a_program_of_this_machine_is_identified() {
        let me = std::env::current_exe().unwrap();
        let id = of(&me).unwrap();
        assert!(id.ino > 0);
        assert!(of(Path::new("/")).is_err());
    }
}
