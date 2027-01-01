// The small libc calls that have no safe Rust API, behind safe functions (lib.rs opts this module in to unsafe code),
// each block with the reason it is sound. The kernel interfaces (bpf.rs, engine.rs, ident.rs, progs.rs, watch.rs) keep
// their own blocks, next to the structures they describe.

/// The real user id of the process.
pub fn uid() -> u32 {
    // SAFETY: getuid takes no argument, cannot fail and touches no memory of ours
    unsafe { libc::getuid() }
}

/// The effective user id of the process (0: root).
pub fn euid() -> u32 {
    // SAFETY: geteuid takes no argument, cannot fail and touches no memory of ours
    unsafe { libc::geteuid() }
}

/// A zeroed `tm`.
fn zero_tm() -> libc::tm {
    // SAFETY: libc::tm is plain old data (integers and a pointer), for which all zeroes is a valid value
    unsafe { std::mem::zeroed() }
}

/// Year, month (1-12) and day of `secs` (seconds since the epoch) in the local time zone.
pub fn local_ymd(secs: i64) -> (i32, i32, i32) {
    let mut tm = zero_tm();
    // SAFETY: both pointers come from references to live locals; localtime_r only writes into `tm`
    unsafe { libc::localtime_r(&raw const secs, &raw mut tm) };
    (tm.tm_year + 1900, tm.tm_mon + 1, tm.tm_mday)
}

/// Year, month (1-12) and day of `secs` (seconds since the epoch) in UTC.
pub fn utc_ymd(secs: i64) -> (i32, i32, i32) {
    let mut tm = zero_tm();
    // SAFETY: both pointers come from references to live locals; gmtime_r only writes into `tm`
    unsafe { libc::gmtime_r(&raw const secs, &raw mut tm) };
    (tm.tm_year + 1900, tm.tm_mon + 1, tm.tm_mday)
}

/// Seconds since the epoch of noon UTC on the given day (out of range fields are carried over, as timegm does).
pub fn utc_noon(year: i32, month: i32, day: i32) -> i64 {
    let mut tm = zero_tm();
    tm.tm_year = year - 1900;
    tm.tm_mon = month - 1;
    tm.tm_mday = day;
    tm.tm_hour = 12;
    // SAFETY: the pointer comes from a reference to a live, initialised local; timegm reads and normalises it
    unsafe { libc::timegm(&raw mut tm) }
}
