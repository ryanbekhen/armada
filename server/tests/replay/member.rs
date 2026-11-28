//! The member of the state the replay's scenarios share: an armada-kv
//! member in the test's process (ADR 0057), on a Unix socket in a
//! directory of the build's, without TLS, as `armadad backup` runs a
//! scratch member.

use std::path::PathBuf;
use std::time::{Duration, Instant};

use armada_store::Client;

pub struct Member {
    stop: Option<tokio::sync::oneshot::Sender<()>>,
    thread: Option<std::thread::JoinHandle<()>>,
    pub dir: PathBuf,
}

impl Drop for Member {
    fn drop(&mut self) {
        if let Some(s) = self.stop.take() {
            let _ = s.send(());
        }
        if let Some(t) = self.thread.take() {
            let _ = t.join();
        }
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

impl Member {
    /// Starts an armada-kv member in dir/data (made afresh), served on
    /// dir/client.sock from a thread of its own until it is dropped.
    pub fn start(dir: PathBuf) -> Result<Member, String> {
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).map_err(|e| format!("{}: {e}", dir.display()))?;
        let (stop, stopped) = tokio::sync::oneshot::channel::<()>();
        let d = dir.clone();
        let thread = std::thread::spawn(move || {
            let rt = tokio::runtime::Builder::new_multi_thread()
                .worker_threads(2)
                .enable_all()
                .build()
                .expect("a runtime");
            rt.block_on(async move {
                let opts = armada_kv::Options {
                    name: "replay".to_string(),
                    ..Default::default()
                };
                let node = armada_kv::Node::open(&d.join("data"), opts)
                    .await
                    .expect("open armada-kv");
                armada_kv::serve_unix(node.clone(), &d.join("client.sock"), async {
                    let _ = stopped.await;
                })
                .await
                .expect("serve armada-kv");
                node.close().await;
            });
        });
        Ok(Member {
            stop: Some(stop),
            thread: Some(thread),
            dir,
        })
    }

    pub fn socket(&self) -> PathBuf {
        self.dir.join("client.sock")
    }

    /// Waits until the member answers.
    pub async fn ready(&mut self) -> Result<Client, String> {
        let deadline = Instant::now() + Duration::from_secs(60);
        loop {
            if self.thread.as_ref().is_some_and(|t| t.is_finished()) {
                return Err("armada-kv stopped".into());
            }
            if self.socket().exists() {
                let c = Client::connect_unix(&self.socket()).map_err(|e| e.to_string())?;
                if let Ok(Ok(_)) = tokio::time::timeout(Duration::from_secs(3), c.status()).await {
                    return Ok(c);
                }
            }
            if Instant::now() > deadline {
                return Err("the member did not become ready within a minute".into());
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
    }
}
