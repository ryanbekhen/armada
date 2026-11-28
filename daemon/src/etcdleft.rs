//! What a server whose state moved from etcd to armada-kv (ADR 0057) keeps
//! of etcd until this release: `<data dir>/etcd.moved`, the copy the move
//! left for a manual return, and `armada-etcd.service`, stopped and
//! disabled by the move. This release runs no etcd, so both go: `armadad
//! kv` removes them as it starts on a moved server, and `armadad upgrade`
//! once it installed a release. Each removal is told to `say`.

use std::path::{Path, PathBuf};

/// The directory the move renamed etcd's member to.
pub const DIR_ETCD_MOVED: &str = "etcd.moved";
/// etcd's unit, which this release no longer ships.
pub const ETCD_UNIT: &str = "armada-etcd";

/// The units' directory (the replays' hook names another).
pub fn unit_dir() -> PathBuf {
    PathBuf::from(crate::hooks::get("UNIT_DIR").unwrap_or_else(|| "/etc/systemd/system".into()))
}

/// Removes data_dir's `etcd.moved` on a server whose state is in
/// armada-kv, and, run as root, `armada-etcd.service` from unit_dir
/// (stopped and disabled first). Failures are told and never fail the
/// caller: the server runs without them gone.
pub fn remove(data_dir: &str, unit_dir: &Path, say: &mut dyn FnMut(&str)) {
    let dd = Path::new(data_dir);
    if !crate::kvmember::is_kv(data_dir) {
        return;
    }
    let moved = dd.join(DIR_ETCD_MOVED);
    if std::fs::symlink_metadata(&moved).is_ok() {
        match std::fs::remove_dir_all(&moved) {
            Ok(()) => say(&format!(
                "removed {} (etcd's copy of the state from before the move to armada-kv)",
                moved.display()
            )),
            Err(e) => say(&format!(
                "could not remove {}: {}",
                moved.display(),
                armada_fsutil::errno_text(&e)
            )),
        }
    }
    if crate::machine::euid() != 0 {
        return;
    }
    let unit = unit_dir.join(format!("{ETCD_UNIT}.service"));
    if std::fs::symlink_metadata(&unit).is_err() {
        return;
    }
    if let Err(e) = crate::systemd::systemctl(&["disable", "--now", ETCD_UNIT]) {
        say(&format!("could not disable {ETCD_UNIT}: {e}"));
    }
    match std::fs::remove_file(&unit) {
        Ok(()) => {
            let _ = crate::systemd::systemctl(&["daemon-reload"]);
            say(&format!(
                "removed {} (this release runs no etcd)",
                unit.display()
            ));
        }
        Err(e) => say(&format!(
            "could not remove {}: {}",
            unit.display(),
            armada_fsutil::errno_text(&e)
        )),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn base(name: &str) -> PathBuf {
        let d = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../target/tmp")
            .join(name);
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        d
    }

    #[test]
    fn a_moved_server_loses_etcds_copy() {
        let dd = base("etcdleft-moved");
        armada_fsutil::mkdir_private(&dd.join("kv")).unwrap();
        armada_fsutil::mkdir_private(&dd.join(DIR_ETCD_MOVED).join("data")).unwrap();
        let mut said = Vec::new();
        remove(&dd.to_string_lossy(), &dd.join("units"), &mut |s| {
            said.push(s.to_string())
        });
        assert!(!dd.join(DIR_ETCD_MOVED).exists());
        assert_eq!(said.len(), 1, "{said:?}");
        assert!(said[0].starts_with("removed "), "{said:?}");
        let _ = std::fs::remove_dir_all(&dd);
    }

    #[test]
    fn a_server_still_on_etcd_keeps_it() {
        let dd = base("etcdleft-etcd");
        armada_fsutil::mkdir_private(&dd.join(DIR_ETCD_MOVED)).unwrap();
        let mut said = Vec::new();
        remove(&dd.to_string_lossy(), &dd.join("units"), &mut |s| {
            said.push(s.to_string())
        });
        assert!(dd.join(DIR_ETCD_MOVED).exists());
        assert!(said.is_empty());
        let _ = std::fs::remove_dir_all(&dd);
    }
}
