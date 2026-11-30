//! Container addresses as the CNI `host-local` IPAM plugin (cni-plugins
//! 1.10.0) gives and releases them (ADR 0058), for the one IPv4 range the
//! container network has: the same files in the same directory, so an
//! address the plugin gave is released here, and the other way round.
//!
//! `<data dir>/<network>/` (created 0755) holds one file per address,
//! named by the address and holding `<container ID>\r\n<interface>`
//! (0600), `last_reserved_ip.0` with the last address given (0600), and
//! `lock` (0750), held with flock(2) while addresses are given or
//! released. A new address is the next free one after the last given,
//! wrapping around the range and skipping the gateway; the range runs from
//! the subnet's first address to the one before its broadcast address.

use std::fs;
use std::io::Write;
use std::net::Ipv4Addr;
use std::os::fd::AsRawFd;
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
use std::path::{Path, PathBuf};

/// host-local's line break between the container ID and the interface.
const LINE_BREAK: &str = "\r\n";
const LAST_IP_PREFIX: &str = "last_reserved_ip.";
const LOCK_FILE: &str = "lock";
/// The range's index in the configuration: the container network has one.
const RANGE_ID: &str = "0";

/// One IPv4 range: the subnet, its gateway, and the first and last
/// address given out.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Range {
    pub network: Ipv4Addr,
    pub bits: u8,
    pub gateway: Ipv4Addr,
    pub start: Ipv4Addr,
    pub end: Ipv4Addr,
}

impl Range {
    /// The range of subnet `network/bits` with gateway, as host-local
    /// canonicalizes a range with no rangeStart or rangeEnd.
    pub fn new(network: Ipv4Addr, bits: u8, gateway: Ipv4Addr) -> Result<Range, String> {
        if bits > 30 {
            return Err(format!(
                "Network {network}/{bits} too small to allocate from"
            ));
        }
        let mask = if bits == 0 {
            0
        } else {
            u32::MAX << (32 - bits)
        };
        let n = u32::from(network);
        if n & mask != n {
            return Err(format!(
                "Network has host bits set. For a subnet mask of length {bits} the network address is {}",
                Ipv4Addr::from(n & mask)
            ));
        }
        let r = Range {
            network,
            bits,
            gateway,
            start: Ipv4Addr::from(n + 1),
            end: Ipv4Addr::from((n | !mask) - 1),
        };
        if !r.in_subnet(gateway) {
            return Err(format!("gateway {gateway} not in network {network}/{bits}"));
        }
        Ok(r)
    }

    fn in_subnet(&self, a: Ipv4Addr) -> bool {
        let mask = if self.bits == 0 {
            0
        } else {
            u32::MAX << (32 - self.bits)
        };
        u32::from(a) & mask == u32::from(self.network)
    }

    /// Whether a is in the subnet and between start and end.
    pub fn contains(&self, a: Ipv4Addr) -> bool {
        self.in_subnet(a) && a >= self.start && a <= self.end
    }
}

impl std::fmt::Display for Range {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}-{}", self.start, self.end)
    }
}

/// The addresses of one network under a data directory.
pub struct Store {
    dir: PathBuf,
    range: Range,
}

/// The store's lock, held until dropped.
struct Locked(fs::File);

impl Drop for Locked {
    fn drop(&mut self) {
        // SAFETY: flock on a descriptor this value owns.
        unsafe { libc::flock(self.0.as_raw_fd(), libc::LOCK_UN) };
    }
}

impl Store {
    /// The store of network under data_dir, its directory and lock file
    /// made when missing (host-local's disk.New).
    pub fn open(data_dir: &Path, network: &str, range: Range) -> Result<Store, String> {
        let dir = data_dir.join(network);
        fs::DirBuilder::new()
            .recursive(true)
            .mode(0o755)
            .create(&dir)
            .map_err(|e| format!("mkdir {}: {}", dir.display(), errno_text(&e)))?;
        let s = Store { dir, range };
        s.lock_file()?;
        Ok(s)
    }

    fn lock_file(&self) -> Result<fs::File, String> {
        let p = self.dir.join(LOCK_FILE);
        fs::OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .mode(0o750)
            .open(&p)
            .map_err(|e| format!("open {}: {}", p.display(), errno_text(&e)))
    }

    fn lock(&self) -> Result<Locked, String> {
        let f = self.lock_file()?;
        loop {
            // SAFETY: flock on a descriptor f owns.
            if unsafe { libc::flock(f.as_raw_fd(), libc::LOCK_EX) } == 0 {
                return Ok(Locked(f));
            }
            let e = std::io::Error::last_os_error();
            if e.raw_os_error() != Some(libc::EINTR) {
                return Err(format!("lock: {}", errno_text(&e)));
            }
        }
    }

    /// A new address for the container's interface (host-local's ADD
    /// for one range), with the error texts of its command.
    pub fn allocate(&self, id: &str, ifname: &str) -> Result<Ipv4Addr, String> {
        self.allocate_inner(id, ifname)
            .map_err(|e| format!("failed to allocate for range {RANGE_ID}: {e}"))
    }

    fn allocate_inner(&self, id: &str, ifname: &str) -> Result<Ipv4Addr, String> {
        let _l = self.lock()?;
        for a in self.by_id(id, ifname) {
            if self.range.contains(a) {
                return Err(format!(
                    "{a} has been allocated to {id}, duplicate allocation is not allowed"
                ));
            }
        }
        let mut it = self.iter();
        while let Some(a) = it.next_addr() {
            if self.reserve(id, ifname, a)? {
                return Ok(a);
            }
        }
        Err(format!(
            "no IP addresses available in range set: {}",
            self.range
        ))
    }

    /// Gives the container's addresses back (host-local's DEL); none is
    /// no error.
    pub fn release(&self, id: &str, ifname: &str) -> Result<(), String> {
        let _l = self.lock()?;
        let key = format!("{}{LINE_BREAK}{ifname}", id.trim());
        if !self.release_key(&key)? {
            // Files of releases before the interface was written.
            self.release_key(id.trim())?;
        }
        Ok(())
    }

    /// The addresses held by the container's interface (or by the
    /// container alone, as older releases wrote them).
    pub fn by_id(&self, id: &str, ifname: &str) -> Vec<Ipv4Addr> {
        let key = format!("{}{LINE_BREAK}{ifname}", id.trim());
        let old = id.trim();
        let mut out = Vec::new();
        for (p, text) in self.files() {
            let t = text.trim();
            if (t == key || t == old)
                && let Some(a) = p
                    .file_name()
                    .and_then(|n| n.to_str())
                    .and_then(|n| n.parse::<Ipv4Addr>().ok())
            {
                out.push(a);
            }
        }
        out
    }

    /// Every regular file under the store's directory with its text, in
    /// lexical order (filepath.Walk's); unreadable ones left out.
    fn files(&self) -> Vec<(PathBuf, String)> {
        let mut out = Vec::new();
        walk(&self.dir, &mut out);
        out
    }

    fn release_key(&self, key: &str) -> Result<bool, String> {
        let mut found = false;
        for (p, text) in self.files() {
            if text.trim() == key && fs::remove_file(&p).is_ok() {
                found = true;
            }
        }
        Ok(found)
    }

    /// Creates a's file for the container unless it exists; whether it
    /// did. The last address given is written after.
    fn reserve(&self, id: &str, ifname: &str, a: Ipv4Addr) -> Result<bool, String> {
        let p = self.dir.join(a.to_string());
        let mut f = match fs::OpenOptions::new()
            .read(true)
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&p)
        {
            Ok(f) => f,
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => return Ok(false),
            Err(e) => return Err(format!("open {}: {}", p.display(), errno_text(&e))),
        };
        let body = format!("{}{LINE_BREAK}{ifname}", id.trim());
        if let Err(e) = f.write_all(body.as_bytes()) {
            drop(f);
            let _ = fs::remove_file(&p);
            return Err(format!("write {}: {}", p.display(), errno_text(&e)));
        }
        drop(f);
        let last = self.dir.join(format!("{LAST_IP_PREFIX}{RANGE_ID}"));
        fs::OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .mode(0o600)
            .open(&last)
            .and_then(|mut f| f.write_all(a.to_string().as_bytes()))
            .map_err(|e| format!("open {}: {}", last.display(), errno_text(&e)))?;
        Ok(true)
    }

    fn last_reserved(&self) -> Option<Ipv4Addr> {
        let p = self.dir.join(format!("{LAST_IP_PREFIX}{RANGE_ID}"));
        fs::read_to_string(p).ok()?.parse().ok()
    }

    fn iter(&self) -> RangeIter {
        match self.last_reserved().filter(|a| self.range.contains(*a)) {
            Some(last) => RangeIter {
                range: self.range,
                cur: Some(last),
                start: None,
            },
            None => RangeIter {
                range: self.range,
                cur: None,
                start: Some(self.range.start),
            },
        }
    }
}

/// host-local's RangeIter over one range: from the address after the last
/// given (or the range's start), wrapping once, the gateway skipped.
struct RangeIter {
    range: Range,
    cur: Option<Ipv4Addr>,
    start: Option<Ipv4Addr>,
}

impl RangeIter {
    fn next_addr(&mut self) -> Option<Ipv4Addr> {
        let r = self.range;
        let Some(cur) = self.cur else {
            self.cur = Some(r.start);
            self.start = Some(r.start);
            if r.start == r.gateway {
                return self.next_addr();
            }
            return Some(r.start);
        };
        let next = if cur == r.end {
            r.start
        } else {
            Ipv4Addr::from(u32::from(cur).wrapping_add(1))
        };
        self.cur = Some(next);
        match self.start {
            None => self.start = Some(next),
            Some(s) if s == next => return None,
            Some(_) => {}
        }
        if next == r.gateway {
            return self.next_addr();
        }
        Some(next)
    }
}

fn walk(dir: &Path, out: &mut Vec<(PathBuf, String)>) {
    let Ok(rd) = fs::read_dir(dir) else {
        return;
    };
    let mut entries: Vec<PathBuf> = rd.flatten().map(|e| e.path()).collect();
    entries.sort();
    for p in entries {
        let Ok(md) = fs::symlink_metadata(&p) else {
            continue;
        };
        if md.is_dir() {
            walk(&p, out);
        } else if let Ok(b) = fs::read(&p) {
            out.push((p, String::from_utf8_lossy(&b).into_owned()));
        }
    }
}

/// An error's text as Go prints a syscall error: the C library's
/// message in lower case, no "(os error N)".
fn errno_text(e: &std::io::Error) -> String {
    let s = e.to_string();
    let s = match s.rfind(" (os error ") {
        Some(i) => s[..i].to_string(),
        None => s,
    };
    let mut c = s.chars();
    match c.next() {
        Some(f) => f.to_lowercase().chain(c).collect(),
        None => s,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn dir(name: &str) -> PathBuf {
        let d =
            std::env::temp_dir().join(format!("armada-hostlocal-{name}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&d);
        d
    }

    fn range28() -> Range {
        Range::new(
            Ipv4Addr::new(10, 121, 0, 0),
            28,
            Ipv4Addr::new(10, 121, 0, 1),
        )
        .unwrap()
    }

    #[test]
    fn ranges_as_host_local_makes_them() {
        let r = range28();
        assert_eq!(r.to_string(), "10.121.0.1-10.121.0.14");
        assert!(Range::new(Ipv4Addr::new(10, 0, 0, 1), 24, Ipv4Addr::new(10, 0, 0, 1)).is_err());
        assert!(Range::new(Ipv4Addr::new(10, 0, 0, 0), 31, Ipv4Addr::new(10, 0, 0, 1)).is_err());
        assert!(Range::new(Ipv4Addr::new(10, 0, 0, 0), 24, Ipv4Addr::new(10, 0, 1, 1)).is_err());
    }

    #[test]
    fn wraps_after_the_last_given_and_skips_the_gateway() {
        let d = dir("wrap");
        let s = Store::open(&d, "armada", range28()).unwrap();
        let mut got = Vec::new();
        for i in 0..13 {
            got.push(s.allocate(&format!("c{i}"), "eth0").unwrap().to_string());
        }
        assert_eq!(got.first().map(String::as_str), Some("10.121.0.2"));
        assert_eq!(got.last().map(String::as_str), Some("10.121.0.14"));
        assert_eq!(
            s.allocate("x", "eth0").unwrap_err(),
            "failed to allocate for range 0: no IP addresses available in range set: 10.121.0.1-10.121.0.14"
        );
        s.release("c4", "eth0").unwrap();
        assert_eq!(
            s.allocate("y", "eth0").unwrap(),
            Ipv4Addr::new(10, 121, 0, 6)
        );
        assert_eq!(
            s.allocate("y", "eth0").unwrap_err(),
            "failed to allocate for range 0: 10.121.0.6 has been allocated to y, duplicate allocation is not allowed"
        );
        // Released twice, or never given: no error.
        s.release("y", "eth0").unwrap();
        s.release("y", "eth0").unwrap();
        s.release("never", "eth0").unwrap();
        let _ = fs::remove_dir_all(&d);
    }

    #[test]
    fn releases_files_of_older_releases() {
        let d = dir("old");
        let s = Store::open(&d, "armada", range28()).unwrap();
        fs::write(d.join("armada/10.121.0.9"), "old\n").unwrap();
        assert_eq!(s.by_id("old", "eth0"), [Ipv4Addr::new(10, 121, 0, 9)]);
        s.release("old", "eth0").unwrap();
        assert!(!d.join("armada/10.121.0.9").exists());
        let _ = fs::remove_dir_all(&d);
    }

    #[test]
    fn a_last_address_outside_the_range_starts_over() {
        let d = dir("outside");
        let s = Store::open(&d, "armada", range28()).unwrap();
        fs::write(d.join("armada/last_reserved_ip.0"), "10.9.9.9").unwrap();
        assert_eq!(
            s.allocate("a", "eth0").unwrap(),
            Ipv4Addr::new(10, 121, 0, 2)
        );
        let _ = fs::remove_dir_all(&d);
    }
}
