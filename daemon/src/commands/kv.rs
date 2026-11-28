//! armadad kv: this server's armada-kv member (armada-kv.service, ADR
//! 0057), on every server (`armadad init`, `armadad server join`, or the
//! state's move from etcd in v0.1.0-beta.3 and beta.4). It works the
//! member out (name, directory, addresses, certificate), refuses while
//! another process holds the member's database, serves until SIGTERM or
//! SIGINT, then stops in order. On a server that moved, it first removes
//! what etcd left (crate::etcdleft). A server still on etcd is refused:
//! this release runs no etcd.

use std::path::Path;

use armada_client::cli::{Ctx, Error, Result};
use armada_server::log::Logger;

use crate::agentconfig::FILE_SERVER_CERT;
use crate::kvmember::{self, EXIT_ON_ETCD, Fresh};
use crate::{etcdleft, signals, state};

pub fn run(ctx: &mut Ctx<'_>, _: &[String]) -> Result {
    let data_dir = ctx.str("data-dir");
    if let Err(e) = std::fs::metadata(Path::new(&data_dir).join(FILE_SERVER_CERT))
        && e.kind() == std::io::ErrorKind::NotFound
    {
        return Err(Error::Msg(format!(
            "{data_dir} is not a server's data directory; run `armadad init` or `armadad server join`"
        )));
    }
    if state::on_etcd(&data_dir) {
        // Not restarted (RestartPreventExitStatus in armada-kv.service):
        // armada-server says the same, and nothing here can run.
        let _ = writeln!(ctx.err, "{}", state::ETCD_SERVER);
        return Err(Error::Exit(EXIT_ON_ETCD));
    }
    let log = Logger::stderr(false);
    etcdleft::remove(&data_dir, &etcdleft::unit_dir(), &mut |s| log.info(s, &[]));
    let rt = crate::commands::server::runtime()?;
    let mut stop = signals::stop_on_signals();
    rt.block_on(async {
        let mut cfg = kvmember::kv_config(&data_dir)?;
        let mut m = kvmember::start(&mut cfg, Fresh::Refuse).await?;
        log.info(
            "armada-kv member serving",
            &[
                ("name", cfg.name.clone()),
                ("client", m.client_url.clone()),
                ("peer", m.peer_url.clone()),
            ],
        );
        let r = m.wait(&mut stop).await;
        m.shutdown().await;
        match &r {
            Ok(()) => log.info("armada-kv member stopped", &[]),
            Err(e) => log.warn("armada-kv member failed", &[("err", e.clone())]),
        }
        r
    })
    .map_err(Error::Msg)
}
