//! The cluster's state for the machine commands that need it but not the
//! running server: a server keeps it in armada-kv (ADR 0057), its member's
//! directory `<data dir>/kv`.
//!
//! - A server's member that runs is reached at its client URL, TLS 1.3
//!   with the member certificate, a status within 3 seconds.
//! - One that does not run is opened in this process for the command's
//!   length (crate::kvmember).
//! - A snapshot is turned into a member's data, and checked in a scratch
//!   member opened in this process on a Unix socket of a private
//!   directory (no TLS: nothing outside the directory reaches it).
//!
//! A server still on etcd (`<data dir>/etcd` and no `kv`) is refused: this
//! release runs no etcd ([`ETCD_SERVER`]).

use std::fs;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use armada_store::client::Client;

use crate::agentconfig::{DIR_ETCD, DIR_KV, FILE_KV_INITIAL};
use crate::{kvmember, pack};

/// What a server still on etcd is told: by every command that needs its
/// state, by `armadad upgrade`, and by doctor (ADR 0057).
pub const ETCD_SERVER: &str = "this server keeps its state in etcd, which this release does not run: upgrade it to v0.1.0-beta.4 and let the state move to armada-kv first";

/// What a server whose armada-kv member stopped for good is told: a member
/// restored from a backup of its cluster answered it, so its cluster is
/// superseded (ADR 0057). By `armadad kv` (which exits [`EXIT_SUPERSEDED`]
/// so its unit stays stopped), `armadad server`, `armadad backup`, and
/// doctor.
pub const SUPERSEDED: &str = "this server's armada-kv member stopped for good: the control plane was restored from a backup on another server, so this server's cluster is superseded; wipe this server and join it to the restored cluster again (armada server join-token there, then sudo armadad server join here)";

/// What `armadad kv` exits with on a superseded server (EX_CONFIG, as on
/// a server still on etcd): the unit stays stopped.
pub const EXIT_SUPERSEDED: i32 = crate::kvmember::EXIT_ON_ETCD;

/// What data_dir's member recorded when its cluster was superseded, or
/// None (a node-only machine, or a server in its cluster).
pub fn superseded(data_dir: &str) -> Option<String> {
    armada_kv::node::superseded(&Path::new(data_dir).join(DIR_KV))
}

/// An error when data_dir's server is superseded.
pub fn check_not_superseded(data_dir: &str) -> Result<(), String> {
    match superseded(data_dir) {
        Some(why) => Err(format!("{SUPERSEDED}: {why}")),
        None => Ok(()),
    }
}

/// Whether data_dir is a server's that still keeps the state in etcd: it
/// has etcd's member directory and no armada-kv member. A node-only
/// machine has neither.
pub fn on_etcd(data_dir: &str) -> bool {
    let is_dir =
        |n: &str| fs::symlink_metadata(Path::new(data_dir).join(n)).is_ok_and(|m| m.is_dir());
    is_dir(DIR_ETCD) && !is_dir(DIR_KV)
}

/// An error unless data_dir's server keeps its state in armada-kv.
pub fn check_not_etcd(data_dir: &str) -> Result<(), String> {
    if on_etcd(data_dir) {
        return Err(ETCD_SERVER.to_string());
    }
    Ok(())
}

/// The client URL of data_dir's member, its peer URL, and its directory
/// (whose certificate the client presents).
pub fn endpoint(data_dir: &str) -> Result<(String, String, PathBuf), String> {
    check_not_etcd(data_dir)?;
    check_not_superseded(data_dir)?;
    let cfg = kvmember::kv_config(data_dir)?;
    match (cfg.client_url(), cfg.peer_url()) {
        (Some(c), Some(p)) => Ok((c, p, cfg.dir)),
        _ => Err("armada-kv: no listen address".to_string()),
    }
}

/// How long a member may take to answer.
const READY_LIMIT: Duration = Duration::from_secs(60);

/// A connection to this server's member, and the member when this command
/// started it.
pub struct State {
    pub client: Client,
    /// The member's ID in the cluster.
    pub member_id: u64,
    /// The armada-kv member this command opened.
    kv: Option<kvmember::Member>,
}

impl State {
    /// Closes a member this command opened: it shuts down in order.
    pub async fn close(mut self) {
        if let Some(m) = self.kv.take() {
            m.shutdown().await;
        }
    }
}

/// The running member at url (with the certificates in dir), or an error.
async fn dial(url: &str, dir: &Path) -> Result<(Client, u64), String> {
    let c = Client::connect(url, dir).map_err(|e| e.to_string())?;
    match tokio::time::timeout(Duration::from_secs(3), c.status()).await {
        Ok(Ok(st)) => Ok((c, st.header.as_ref().map_or(0, |h| h.member_id))),
        Ok(Err(e)) => Err(format!("member at {url}: {e}")),
        Err(_) => Err(format!("member at {url}: context deadline exceeded")),
    }
}

/// data_dir's armada-kv member opened in this process for the command's
/// length: its peer URL brought up to date,
/// and, on a server that joined, a voting member. fresh says whether a
/// member with no state starts a new cluster.
async fn start_kv(data_dir: &str, fresh: kvmember::Fresh) -> Result<State, String> {
    let mut cfg = kvmember::kv_config(data_dir)?;
    let m = kvmember::start(&mut cfg, fresh).await?;
    let client = Client::connect(&m.client_url, &m.dir).map_err(|e| e.to_string())?;
    let deadline = Instant::now() + READY_LIMIT;
    let (id, mut learner) = loop {
        if let Ok(Ok(st)) = tokio::time::timeout(Duration::from_secs(3), client.status()).await
            && st.leader != 0
        {
            break (st.header.as_ref().map_or(0, |h| h.member_id), st.is_learner);
        }
        if Instant::now() > deadline {
            m.shutdown().await;
            return Err("armada-kv did not become ready within a minute".to_string());
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    };
    if !learner {
        update_peer_url(&client, id, &m.peer_url).await?;
    }
    while learner {
        tokio::time::sleep(Duration::from_millis(500)).await;
        learner = match client.status().await {
            Ok(s) => s.is_learner,
            Err(_) => true,
        };
    }
    remove_initial(data_dir)?;
    Ok(State {
        client,
        member_id: id,
        kv: Some(m),
    })
}

/// The initial cluster of a server that joined, once its member votes:
/// later starts use the member's own data.
fn remove_initial(data_dir: &str) -> Result<(), String> {
    let initial = Path::new(data_dir).join(FILE_KV_INITIAL);
    if let Err(e) = fs::remove_file(&initial)
        && e.kind() != std::io::ErrorKind::NotFound
    {
        return Err(format!(
            "remove {}: {}",
            initial.display(),
            armada_fsutil::errno_text(&e)
        ));
    }
    Ok(())
}

/// The member of a data directory started for the command's length
/// (`armadad init`): a new armada-kv cluster with this member alone,
/// opened in this process.
pub async fn start(data_dir: &str) -> Result<State, String> {
    start_kv(data_dir, kvmember::Fresh::New).await
}

async fn update_peer_url(c: &Client, id: u64, peer: &str) -> Result<(), String> {
    let members = tokio::time::timeout(Duration::from_secs(10), c.member_list())
        .await
        .map_err(|_| "armada-kv member list: context deadline exceeded".to_string())?
        .map_err(|e| format!("armada-kv member list: {e}"))?;
    for m in members {
        if m.id != id {
            continue;
        }
        if m.peer_ur_ls.len() == 1 && m.peer_ur_ls[0] == peer {
            return Ok(());
        }
        c.member_update(m.id, vec![peer.to_string()])
            .await
            .map_err(|e| format!("armada-kv: update peer URL to {peer}: {e}"))?;
    }
    Ok(())
}

/// The member of a running server in data_dir, or the member
/// started for the command when no server runs.
pub async fn state_client(data_dir: &str) -> Result<State, String> {
    let (url, _, dir) = endpoint(data_dir)?;
    if let Ok((c, id)) = dial(&url, &dir).await {
        return Ok(State {
            client: c,
            member_id: id,
            kv: None,
        });
    }
    start_kv(data_dir, kvmember::Fresh::Refuse)
        .await
        .map_err(|e| format!("the server's state is not reachable (is it starting?): {e}"))
}

/// What a snapshot holds that a backup records.
pub struct StateInfo {
    pub schema: i64,
    pub master_key_id: String,
    /// The API address recorded for the backed-up server.
    pub listen: String,
}

/// The status of the member at url within 3 seconds:
/// its ID and whether it is a learner.
async fn member_status(c: &Client, host: &str) -> Result<(u64, bool), String> {
    match tokio::time::timeout(Duration::from_secs(3), c.status()).await {
        Ok(Ok(st)) => match st.header {
            Some(h) => Ok((h.member_id, st.is_learner)),
            None => Err(format!("armada-kv at {host}: status without a header")),
        },
        Ok(Err(e)) => Err(format!("armada-kv at {host}: {e}")),
        Err(_) => Err(format!("armada-kv at {host}: context deadline exceeded")),
    }
}

/// What the member of data_dir's server says of itself (armadad doctor's
/// armada-kv check, ADR 0057): its client address and its status, asked
/// once within 3 seconds.
pub async fn member_health(
    data_dir: &str,
) -> Result<(String, armada_proto::etcd::etcdserverpb::StatusResponse), String> {
    let (url, _, dir) = endpoint(data_dir)?;
    let what = "armada-kv";
    let host = url.trim_start_matches("https://").to_string();
    let c = Client::connect(&url, &dir).map_err(|e| e.to_string())?;
    match tokio::time::timeout(Duration::from_secs(3), c.status()).await {
        Ok(Ok(st)) => Ok((host, st)),
        Ok(Err(e)) => Err(format!("{what} at {host}: {e}")),
        Err(_) => Err(format!("{what} at {host}: context deadline exceeded")),
    }
}

/// The member armada-kv.service runs (`armadad kv`, ADR 0057), waited for
/// up to a minute, its peer URL
/// brought up to date, and, on a server that joined, a voting member
/// before the state is used. wait is told once that the member does not
/// answer yet, and learner once that it waits for its promotion.
pub async fn connect(
    data_dir: &str,
    wait: &(dyn Fn(&str, &str) + Send + Sync),
    learner: &(dyn Fn() + Send + Sync),
) -> Result<State, String> {
    let (url, peer, dir) = endpoint(data_dir)?;
    let host = url.trim_start_matches("https://").to_string();
    let deadline = Instant::now() + READY_LIMIT;
    let mut logged = false;
    let (client, id, is_learner) = loop {
        let res = match Client::connect(&url, &dir) {
            Ok(c) => member_status(&c, &host).await.map(|(id, l)| (c, id, l)),
            Err(e) => Err(e.to_string()),
        };
        match res {
            Ok(v) => break v,
            Err(e) => {
                if Instant::now() > deadline {
                    return Err(format!(
                        "the armada-kv member at {host} did not answer within a minute (is armada-kv running?): {e}"
                    ));
                }
                if !logged {
                    wait(&host, &e);
                    logged = true;
                }
                tokio::time::sleep(Duration::from_secs(1)).await;
            }
        }
    };
    if !is_learner {
        update_peer_url(&client, id, &peer).await?;
    }
    let mut is_learner = is_learner;
    if is_learner {
        learner();
    }
    while is_learner {
        tokio::time::sleep(Duration::from_millis(500)).await;
        is_learner = member_status(&client, &host).await.map_or(true, |(_, l)| l);
    }
    remove_initial(data_dir)?;
    Ok(State {
        client,
        member_id: id,
        kv: None,
    })
}

/// What [`inspect_kv`] reads of armada-kv's snapshots: at most this much.
pub const MAX_KV_SNAPSHOT: u64 = 2 << 30;

/// An armada-kv snapshot read from a file and checked (its format, its
/// SHA-256, its revision, and its keys' order and revisions).
pub fn read_kv_snapshot(snapshot: &Path) -> Result<Vec<u8>, String> {
    use std::io::Read;
    let f = fs::File::open(snapshot).map_err(|e| {
        format!(
            "open {}: {}",
            snapshot.display(),
            armada_fsutil::errno_text(&e)
        )
    })?;
    let mut b = Vec::new();
    f.take(MAX_KV_SNAPSHOT + 1)
        .read_to_end(&mut b)
        .map_err(|e| format!("read {}: {e}", snapshot.display()))?;
    if b.len() as u64 > MAX_KV_SNAPSHOT {
        return Err("the armada-kv snapshot is too large".to_string());
    }
    armada_kv::snapshot::read(&b).map_err(|e| e.to_string())?;
    Ok(b)
}

/// The snapshot turned into a new single-member armada-kv store in dir
/// (the member's directory of a kv server, created 0700): its database,
/// whose member starts a cluster of its own on its first start.
pub fn restore_kv(snapshot: &Path, dir: &Path) -> Result<(), String> {
    let b = read_kv_snapshot(snapshot)?;
    armada_fsutil::mkdir_private(dir).map_err(|e| e.to_string())?;
    let db = dir.join(armada_kv::node::DB_FILE);
    armada_kv::mvcc::Store::restore(&b, &db, armada_kv::mvcc::Limits::default())
        .map(drop)
        .map_err(|e| format!("restore armada-kv snapshot: {e}"))
}

/// inspect for an armada-kv snapshot: restored into a scratch member
/// below scratch, opened in this process on a Unix socket of its
/// directory, its state opened (which checks the schema), and the
/// cluster's records read. The scratch member is removed again.
pub async fn inspect_kv(
    snapshot: &Path,
    scratch: &Path,
    server: &str,
) -> Result<StateInfo, String> {
    let dir = pack::temp_dir(scratch, ".inspect-")?;
    struct Remove(PathBuf);
    impl Drop for Remove {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }
    let _remove = Remove(dir.clone());
    let kv = dir.join("kv");
    restore_kv(snapshot, &kv)?;
    let node = armada_kv::Node::open(
        &kv,
        armada_kv::Options {
            name: "inspect".to_string(),
            ..Default::default()
        },
    )
    .await
    .map_err(|e| e.to_string())?;
    let sock = dir.join("client.sock");
    let (tx, mut rx) = tokio::sync::watch::channel(false);
    let served = {
        let (node, sock) = (node.clone(), sock.clone());
        tokio::spawn(async move {
            let _ = armada_kv::serve_unix(node, &sock, async move {
                let _ = rx.wait_for(|v| *v).await;
            })
            .await;
        })
    };
    let read = async {
        let client = Client::connect_unix(&sock).map_err(|e| e.to_string())?;
        let deadline = Instant::now() + READY_LIMIT;
        loop {
            if let Ok(Ok(st)) = tokio::time::timeout(Duration::from_secs(3), client.status()).await
                && st.leader != 0
            {
                break;
            }
            if Instant::now() > deadline {
                return Err("armada-kv did not become ready within a minute".to_string());
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        let st = armada_store::Etcd::new(client, crate::backup::ETCD_PREFIX)
            .await
            .map_err(|e| e.to_string())?;
        let master_key_id = match st.get_meta(crate::backup::META_MASTER_KEY).await {
            Ok(v) => v,
            Err(e) if e.is(armada_store::error::Kind::NotFound) => String::new(),
            Err(e) => return Err(e.to_string()),
        };
        let mut listen = String::new();
        for srv in st.list_servers().await.map_err(|e| e.to_string())? {
            if srv.name == server {
                listen = srv.api_addr;
            }
        }
        Ok(StateInfo {
            schema: armada_store::SCHEMA,
            master_key_id,
            listen,
        })
    }
    .await;
    let _ = tx.send(true);
    let _ = served.await;
    node.close().await;
    read
}
