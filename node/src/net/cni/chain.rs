//! The plugin chain in process (ADR 0058, step 4): what libcni does with
//! the agent's configuration list (`bridge` with `host-local`, `portmap`,
//! `firewall`, `loopback`), each plugin's work done by this module's
//! siblings, in libcni's order and with its error texts. The cache file
//! stays the agent's: it writes the result [`Chain::add`] gives as libcni
//! does, and passes the address it holds to [`Chain::del`].

use std::net::Ipv4Addr;
use std::path::{Path, PathBuf};

use super::bridge::{self, Attached, Conf};
use super::hostlocal::{Range, Store};
use super::portmap::Mapping;
use super::{firewall, loopback, portmap};

/// The chain of one node: the bridge's configuration and host-local's
/// directory and range.
#[derive(Clone, Debug)]
pub struct Chain {
    pub conf: Conf,
    /// host-local's `dataDir` (`<cni>/ipam`).
    pub ipam_dir: PathBuf,
    pub range: Range,
}

/// libcni's text for a plugin's failure.
fn failed(plugin: &str, op: &str, e: String) -> String {
    format!("plugin type=\"{plugin}\" failed ({op}): {e}")
}

/// libcni's container ID check: ^[a-zA-Z0-9][a-zA-Z0-9_.\-]*$.
fn valid_id(s: &str) -> bool {
    let b = s.as_bytes();
    !b.is_empty()
        && b[0].is_ascii_alphanumeric()
        && b.iter()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'_' | b'.' | b'-'))
}

impl Chain {
    fn store(&self) -> Result<Store, String> {
        Store::open(Path::new(&self.ipam_dir), &self.conf.network, self.range)
    }

    /// AddNetworkList: every plugin's ADD in turn; the first failure ends
    /// it (the caller then runs [`Chain::del`], as the agent does).
    pub fn add(
        &self,
        id: &str,
        ifname: &str,
        netns: &str,
        maps: &[Mapping],
    ) -> Result<Attached, String> {
        if !valid_id(id) {
            return Err(failed(
                "bridge",
                "add",
                "invalid characters in containerID".into(),
            ));
        }
        let store = self.store().map_err(|e| failed("bridge", "add", e))?;
        let a = bridge::add(&self.conf, &store, id, ifname, netns)
            .map_err(|e| failed("bridge", "add", e))?;
        drop(store);
        portmap::add(&self.conf.network, id, a.address, a.prefix, maps)
            .map_err(|e| failed("portmap", "add", e))?;
        firewall::add(&[a.address]).map_err(|e| failed("firewall", "add", e))?;
        loopback::add(netns).map_err(|e| failed("loopback", "add", e))?;
        Ok(a)
    }

    /// DelNetworkList: every plugin's DEL in reverse order. netns is ""
    /// when the namespace is gone; cached is the address the cached
    /// result holds (None without one, as after a first DEL).
    pub fn del(
        &self,
        id: &str,
        ifname: &str,
        netns: &str,
        maps: &[Mapping],
        cached: Option<(Ipv4Addr, u8)>,
    ) -> Result<(), String> {
        loopback::del(netns).map_err(|e| failed("loopback", "delete", e))?;
        let addrs: Vec<Ipv4Addr> = cached.map(|c| c.0).into_iter().collect();
        firewall::del(&addrs).map_err(|e| failed("firewall", "delete", e))?;
        portmap::del(&self.conf.network, id, maps).map_err(|e| failed("portmap", "delete", e))?;
        let store = self.store().map_err(|e| failed("bridge", "delete", e))?;
        bridge::del(&self.conf, &store, id, ifname, netns, cached)
            .map_err(|e| failed("bridge", "delete", e))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn container_ids_as_libcni_checks_them() {
        for ok in ["a", "web-r1-0a1b", "x.y_z", "9"] {
            assert!(valid_id(ok), "{ok}");
        }
        for bad in ["", "-a", ".a", "a/b", "a b", "ä"] {
            assert!(!valid_id(bad), "{bad}");
        }
    }

    #[test]
    fn failures_as_libcni_words_them() {
        assert_eq!(
            failed("bridge", "add", "no IP addresses available".into()),
            "plugin type=\"bridge\" failed (add): no IP addresses available"
        );
        assert_eq!(
            failed("portmap", "delete", "x".into()),
            "plugin type=\"portmap\" failed (delete): x"
        );
    }
}
