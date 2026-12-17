//! A server whose armada-kv member stopped for good (ADR 0057): a member
//! restored from a backup of its cluster answered it, so the cluster this
//! machine's control plane belonged to is superseded by the restored one,
//! and the member recorded it in `<data dir>/kv/superseded`. No cluster
//! wants this machine's replicas any more: the agent stops every app
//! replica and job attempt it runs, starts nothing, and says why once.
//! System containers are left to `armadad runtime reset` when the machine
//! is wiped. A node-only machine has no member, so nothing changes there.

use std::path::Path;

use crate::agent::{Inner, VOLUME_STOP_GRACE, lock, managed};
use crate::runtime::{self, LABEL_REPLICA, Runtime, stopped};

/// What the agent logs once on a superseded server.
pub const SUPERSEDED_LOG: &str = "this server's armada-kv member stopped for good: the control plane was restored from a backup on another server, so this server's cluster is superseded; its replicas and job attempts are stopped and nothing starts here until the server is wiped and joins the restored cluster again";

impl<R: Runtime> Inner<R> {
    /// Whether this machine's armada-kv member recorded that its cluster
    /// was superseded.
    pub(crate) fn is_superseded(&self) -> bool {
        let m = &self.cfg.superseded_marker;
        !m.is_empty() && std::fs::symlink_metadata(Path::new(m)).is_ok()
    }

    /// On a superseded server, stops every running app replica and job
    /// attempt and their probes, and answers true: the pass then starts
    /// and reports nothing. False anywhere else.
    pub(crate) async fn stop_superseded(&self) -> runtime::Result<bool> {
        if !self.is_superseded() {
            return Ok(false);
        }
        let probes: Vec<_> = {
            let mut st = lock(&self.st);
            if !st.superseded_logged {
                st.superseded_logged = true;
                self.log.error(
                    SUPERSEDED_LOG,
                    &[("record", self.cfg.superseded_marker.clone())],
                );
            }
            st.probes.drain().map(|(_, w)| w).collect()
        };
        for w in probes {
            w.cancel();
        }
        for c in self.rt.list(&managed()).await? {
            if stopped(&c.state) {
                continue;
            }
            self.log.warn(
                "stopping a replica of a superseded cluster",
                &[("replica", c.label(LABEL_REPLICA).to_string())],
            );
            let _ = self.rt.stop(&c.id, VOLUME_STOP_GRACE).await;
        }
        Ok(true)
    }
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use crate::runcleft::tests::{lab_with, spec};
    use crate::runtime::OCI_CRUN;

    /// Replicas and job attempts run until the member records that the
    /// cluster is superseded; then every one is stopped, nothing starts
    /// again, and no report is made, whatever the assignment says.
    #[tokio::test]
    async fn a_superseded_server_runs_nothing() {
        let dir = std::env::temp_dir().join(format!("armada-superseded-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let marker = dir.join("superseded");
        let lab = lab_with(false, &marker.to_string_lossy());
        *lab.rt().next.lock().unwrap() = OCI_CRUN.into();
        let mut job = spec("cron-j1-abc", "cron");
        job.job = Some(Default::default());
        lab.assign(&[spec("web-r1-a", "web"), job.clone()]);
        lab.pass().await;
        let mut ran = lab.rt().calls();
        ran.sort();
        assert_eq!(ran, ["run cron-j1-abc", "run web-r1-a"]);

        std::fs::write(
            &marker,
            "the member at https://10.0.0.4:7446 is of cluster c2\n",
        )
        .unwrap();
        let r = lab.agent.reconcile().await.unwrap();
        assert!(r.is_none(), "nothing reported");
        let mut calls = lab.rt().calls();
        calls.sort();
        assert_eq!(calls.len(), 2, "{calls:?}");
        assert!(
            calls
                .iter()
                .all(|c| c.starts_with("stop ") && c.ends_with(" 30")),
            "{calls:?}"
        );
        // Stopped containers stay stopped: nothing is started again, even
        // for a new assignment.
        lab.assign(&[spec("web-r1-a", "web"), spec("api-r1-b", "api"), job]);
        tokio::time::sleep(Duration::from_millis(10)).await;
        assert!(lab.agent.reconcile().await.unwrap().is_none());
        assert_eq!(lab.rt().calls(), Vec::<String>::new());
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// No record (a node-only machine, or a server in its cluster): the
    /// pass goes on.
    #[tokio::test]
    async fn no_record_changes_nothing() {
        let lab = lab_with(false, "");
        *lab.rt().next.lock().unwrap() = OCI_CRUN.into();
        lab.assign(&[spec("web-r1-a", "web")]);
        lab.pass().await;
        assert_eq!(lab.rt().calls(), ["run web-r1-a"]);
    }
}
