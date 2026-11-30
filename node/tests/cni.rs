//! The container network's code against what the CNI plugins did
//! (ADR 0058): every recording of node/tests/testdata/cni (written by
//! scripts/cni-record.sh) replayed step by step.
//!
//! host-local: each recorded setup and teardown given to
//! `hostlocal::Store` on an empty directory, the address (or the error)
//! and every file of the IPAM directory (path, mode, content) compared with
//! the recording after each step. No root needed.
//!
//! loopback: as root in a network namespace of its own only
//! (`sudo unshare -n env ARMADA_NODE_NETNS_TEST=1 <test binary>`).

use std::collections::BTreeMap;
use std::net::Ipv4Addr;
use std::path::{Path, PathBuf};

use armada_node::net::cni::hostlocal::{Range, Store};
use armada_node::net::cni::{loopback, snapshot};
use serde_json::Value;

fn recordings() -> Vec<(String, Value)> {
    let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/testdata/cni");
    let mut out = Vec::new();
    let mut names: Vec<PathBuf> = std::fs::read_dir(&dir)
        .unwrap()
        .flatten()
        .map(|e| e.path())
        .filter(|p| p.extension().is_some_and(|x| x == "json") && !p.ends_with("meta.json"))
        .collect();
    names.sort();
    for p in names {
        let v: Value = serde_json::from_str(&std::fs::read_to_string(&p).unwrap()).unwrap();
        out.push((p.file_stem().unwrap().to_string_lossy().into_owned(), v));
    }
    assert!(out.len() >= 8, "the recordings are missing");
    out
}

fn range_of(subnet: &str) -> Range {
    let (a, b) = subnet.split_once('/').unwrap();
    let net: Ipv4Addr = a.parse().unwrap();
    let bits: u8 = b.parse().unwrap();
    // The bridge's gateway is the subnet's first address (cni::bridge_of).
    Range::new(net, bits, Ipv4Addr::from(u32::from(net) + 1)).unwrap()
}

#[test]
fn host_local_as_recorded() {
    // The recordings were made with umask 022, as sudo runs the plugins.
    // SAFETY: umask has no failure; this test program holds only these tests.
    unsafe { libc::umask(0o022) };
    for (name, rec) in recordings() {
        let data =
            std::env::temp_dir().join(format!("armada-cni-replay-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&data);
        let range = range_of(rec["subnet"].as_str().unwrap());
        for (i, step) in rec["steps"].as_array().unwrap().iter().enumerate() {
            let action = step["action"].as_str().unwrap();
            let want = step["result"].as_str().unwrap();
            let words: Vec<&str> = action.split(' ').collect();
            let (verb, id) = (words[0], words[1]);
            let at = format!("{name} step {i} ({action})");
            match verb {
                "setup" | "setup-at" => {
                    // Like the plugin, the store is opened for each call.
                    let got =
                        Store::open(&data, "armada", range).and_then(|s| s.allocate(id, "eth0"));
                    match (want.strip_prefix("error: "), got) {
                        (Some(e), Err(g)) => assert!(e.ends_with(&g), "{at}: {g} vs {e}"),
                        (None, Ok(a)) => assert_eq!(a.to_string(), want, "{at}"),
                        (w, g) => panic!("{at}: got {g:?}, recorded {w:?} / {want}"),
                    }
                }
                "teardown" => {
                    let got =
                        Store::open(&data, "armada", range).and_then(|s| s.release(id, "eth0"));
                    assert_eq!(got.map(|()| "ok".to_string()), Ok(want.to_string()), "{at}");
                }
                "drop-netns" => {}
                other => panic!("{at}: unknown action {other}"),
            }
            let have = snapshot::read_files(&data);
            let recorded: BTreeMap<String, snapshot::FileState> =
                serde_json::from_value(step["ipam"].clone()).unwrap();
            assert_eq!(have, recorded, "{at}: the IPAM files");
        }
        let _ = std::fs::remove_dir_all(&data);
    }
}

/// A thread parked in a new network namespace, its path.
fn new_netns() -> (String, std::sync::mpsc::Sender<()>) {
    let (tx_path, rx_path) = std::sync::mpsc::channel();
    let (tx_end, rx_end) = std::sync::mpsc::channel::<()>();
    std::thread::spawn(move || {
        // SAFETY: unshare on this thread alone.
        assert_eq!(unsafe { libc::unshare(libc::CLONE_NEWNET) }, 0);
        // SAFETY: plain system calls.
        let (pid, tid) = unsafe { (libc::getpid(), libc::gettid()) };
        tx_path
            .send(format!("/proc/{pid}/task/{tid}/ns/net"))
            .unwrap();
        let _ = rx_end.recv();
    });
    (rx_path.recv().unwrap(), tx_end)
}

#[test]
fn loopback_as_recorded() {
    // SAFETY: geteuid has no failure.
    if std::env::var_os("ARMADA_NODE_NETNS_TEST").is_none() || unsafe { libc::geteuid() } != 0 {
        eprintln!("skipped: needs root in a network namespace (ARMADA_NODE_NETNS_TEST=1)");
        return;
    }
    // Every recorded container namespace has lo up, with its addresses.
    let mut want_lo = None;
    for (_, rec) in recordings() {
        for step in rec["steps"].as_array().unwrap() {
            for (_, ns) in step["containers"].as_object().unwrap() {
                let lo = ns["links"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .find(|l| l["name"] == "lo")
                    .cloned()
                    .unwrap();
                let addrs: Vec<Value> = ns["addrs"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .filter(|a| a.as_str().unwrap().starts_with("lo "))
                    .cloned()
                    .collect();
                let got = (lo, addrs);
                if let Some(w) = &want_lo {
                    assert_eq!(&got, w);
                }
                want_lo = Some(got);
            }
        }
    }
    let (want_link, want_addrs) = want_lo.unwrap();

    let (path, end) = new_netns();
    let before = snapshot::read_ns(&path).unwrap();
    assert!(!before.links.iter().any(|l| l.name == "lo" && l.up));
    loopback::add(&path).unwrap();
    let after = snapshot::read_ns(&path).unwrap();
    let lo = after.links.iter().find(|l| l.name == "lo").unwrap();
    assert_eq!(serde_json::to_value(lo).unwrap(), want_link);
    let addrs: Vec<Value> = after
        .addrs
        .iter()
        .filter(|a| a.starts_with("lo "))
        .map(|a| Value::from(a.as_str()))
        .collect();
    assert_eq!(addrs, want_addrs);
    loopback::del(&path).unwrap();
    let down = snapshot::read_ns(&path).unwrap();
    assert!(down.links.iter().any(|l| l.name == "lo" && !l.up));
    drop(end);
}
