//! The CNI `loopback` plugin (cni-plugins 1.10.0) in process (ADR 0058):
//! ADD brings `lo` up in the container's network namespace, DEL takes it
//! down; DEL of no namespace, or of one that is gone, does nothing. As
//! the last plugin of the chain it hands the previous result on, so it has
//! no result of its own here.

use std::fs;
use std::os::fd::AsRawFd;

use crate::net::rtnl::{self, Handle};

/// nsfs's magic number (statfs f_type).
const NSFS_MAGIC: i64 = 0x6e73_6673;

/// Whether the error is the namespace path being gone.
#[derive(Debug, PartialEq, Eq)]
pub enum NsError {
    /// The path does not exist.
    Gone(String),
    Other(String),
}

impl std::fmt::Display for NsError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            NsError::Gone(s) | NsError::Other(s) => f.write_str(s),
        }
    }
}

/// Runs f on a thread inside the network namespace pinned at path (the
/// ns package's WithNetNSPath); the thread ends with the namespace.
pub fn with_netns<T: Send + 'static>(
    path: &str,
    f: impl FnOnce() -> Result<T, String> + Send + 'static,
) -> Result<T, NsError> {
    let file = match fs::File::open(path) {
        Ok(f) => f,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            return Err(NsError::Gone(format!(
                "failed to Statfs {path:?}: no such file or directory"
            )));
        }
        Err(e) => return Err(NsError::Other(format!("failed to open {path:?}: {e}"))),
    };
    // SAFETY: fstatfs into a zeroed statfs on a descriptor file owns.
    let mut st: libc::statfs = unsafe { std::mem::zeroed() };
    if unsafe { libc::fstatfs(file.as_raw_fd(), &mut st) } < 0 {
        let e = std::io::Error::last_os_error();
        return Err(NsError::Other(format!("failed to Statfs {path:?}: {e}")));
    }
    #[allow(clippy::unnecessary_cast)]
    if st.f_type as i64 != NSFS_MAGIC {
        return Err(NsError::Other(format!(
            "unknown FS magic on {path:?}: {:x}",
            st.f_type
        )));
    }
    std::thread::spawn(move || {
        // SAFETY: setns on this thread alone, which ends in the namespace.
        if unsafe { libc::setns(file.as_raw_fd(), libc::CLONE_NEWNET) } < 0 {
            return Err(format!(
                "error switching to ns {}: {}",
                file.as_raw_fd(),
                std::io::Error::last_os_error()
            ));
        }
        f()
    })
    .join()
    .map_err(|_| NsError::Other("the namespace's thread panicked".into()))?
    .map_err(NsError::Other)
}

fn set_lo(up: bool) -> Result<(), String> {
    let mut h = Handle::open().map_err(|e| e.to_string())?;
    let lo = h
        .link_named("lo")
        .map_err(|e| e.to_string())?
        .ok_or_else(|| "Link not found".to_string())?;
    let m = if up {
        rtnl::set_up(lo.index)
    } else {
        rtnl::set_down(lo.index)
    };
    h.exec(&m).map_err(|e| e.to_string())
}

/// ADD: `lo` up in the namespace at netns.
pub fn add(netns: &str) -> Result<(), String> {
    with_netns(netns, || set_lo(true)).map_err(|e| e.to_string())
}

/// DEL: `lo` down; no namespace, or a namespace that is gone, is no error.
pub fn del(netns: &str) -> Result<(), String> {
    if netns.is_empty() {
        return Ok(());
    }
    match with_netns(netns, || set_lo(false)) {
        Ok(()) | Err(NsError::Gone(_)) => Ok(()),
        Err(e) => Err(e.to_string()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_gone_namespace_is_no_error_on_del() {
        assert_eq!(del(""), Ok(()));
        assert_eq!(del("/nonexistent/armada-netns"), Ok(()));
        assert_eq!(
            add("/nonexistent/armada-netns"),
            Err("failed to Statfs \"/nonexistent/armada-netns\": no such file or directory".into())
        );
    }

    #[test]
    fn a_file_that_is_no_namespace_is_refused() {
        let p = std::env::temp_dir().join(format!("armada-loopback-{}", std::process::id()));
        fs::write(&p, "").unwrap();
        let e = add(&p.display().to_string()).unwrap_err();
        assert!(e.starts_with("unknown FS magic on"), "{e}");
        let _ = fs::remove_file(&p);
    }
}
