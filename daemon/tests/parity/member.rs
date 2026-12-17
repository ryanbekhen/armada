//! A server's armada-kv member for a case: started in this process for the
//! case's data directory on loopback ports, as `armadad kv` starts it
//! (armada_daemon::kvmember), its state seeded as the recording says, and
//! what it holds of users written into the case directory afterwards. A
//! case whose member does not run gets the same member seeded and stopped
//! before armadad runs, which then opens it itself.

use std::net::{IpAddr, Ipv4Addr};
use std::path::Path;
use std::time::{Duration, Instant};

use armada_daemon::agentconfig::{FILE_CA_CERT, FILE_CA_KEY};
use armada_daemon::kvmember::{self, Config, Fresh};
use armada_store::{Client, Etcd};

const PREFIX: &str = "/armada/";

pub struct Member {
    member: kvmember::Member,
    client: Client,
}

impl Member {
    /// Starts the member of data (the case's data directory) and seeds it.
    pub async fn start(
        data: &Path,
        ports: (u16, u16),
        master_key_id: &str,
    ) -> Result<Member, String> {
        let ca = armada_pki::Ca::load(
            &std::fs::read(data.join(FILE_CA_CERT)).map_err(|e| e.to_string())?,
            &std::fs::read(data.join(FILE_CA_KEY)).map_err(|e| e.to_string())?,
        )
        .map_err(|e| e.to_string())?;
        let mut cfg = Config {
            dir: data.join("kv"),
            name: "s1".into(),
            addr: Some(IpAddr::V4(Ipv4Addr::LOCALHOST)),
            client_port: ports.0,
            peer_port: ports.1,
            ca: Some(ca),
            join: Vec::new(),
            notice: None,
        };
        let member = kvmember::start(&mut cfg, Fresh::New).await?;
        let client = Client::connect(&member.client_url, &member.dir).map_err(|e| e.to_string())?;
        let m = Member { member, client };
        let deadline = Instant::now() + Duration::from_secs(60);
        loop {
            if let Ok(Ok(st)) =
                tokio::time::timeout(Duration::from_secs(3), m.client.status()).await
                && st.leader != 0
            {
                break;
            }
            if Instant::now() > deadline {
                return Err("armada-kv did not become ready within a minute".into());
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        // Server s1 and the master key's ID, as init records them.
        let st = Etcd::new(m.client.clone(), PREFIX)
            .await
            .map_err(|e| e.to_string())?;
        st.upsert_server(&armada_store::Server {
            name: "s1".into(),
            private_ip: "10.0.0.5".into(),
            api_addr: "10.0.0.5:7443".into(),
            join_addr: String::new(),
            member_id: 0,
            schema: 0,
            version: String::new(),
            created_at: armada_spec::gotime::Time::zero(),
        })
        .await
        .map_err(|e| e.to_string())?;
        st.set_meta("master_key_id", master_key_id)
            .await
            .map_err(|e| e.to_string())?;
        Ok(m)
    }

    /// Stops the member in order; its database stays.
    pub async fn close(self) {
        drop(self.client);
        self.member.shutdown().await;
    }

    /// The users the member holds, written in the recording's form.
    pub async fn record(&self, dir: &Path) -> Result<(), String> {
        let st = Etcd::new(self.client.clone(), PREFIX)
            .await
            .map_err(|e| e.to_string())?;
        let users = st
            .list_principals("user")
            .await
            .map_err(|e| e.to_string())?;
        let lines: Vec<String> = users
            .iter()
            .map(|u| {
                let roles: Vec<String> = u.roles.iter().map(|g| g.to_string()).collect();
                format!("user {} roles [{}]", u.name, roles.join(" "))
            })
            .collect();
        let p = dir.join("state-users.txt");
        std::fs::write(&p, format!("{}\n", lines.join("\n"))).map_err(|e| e.to_string())?;
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o600))
            .map_err(|e| e.to_string())
    }
}
