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

/// The `*nat` table of saved rules, the portmap plugin's lines left out
/// (its own replay compares them).
fn nat_of(lines: &[String]) -> Vec<String> {
    let mut out = Vec::new();
    let mut on = false;
    for l in lines {
        if l.starts_with('*') {
            on = l == "*nat";
        }
        if on && !l.contains("HOSTPORT") && !l.contains("CNI-DN-") {
            out.push(l.clone());
        }
    }
    out
}

/// What the bridge plugin leaves in a namespace: everything the snapshot
/// holds but the filter table (the firewall plugin's), the portmap
/// plugin's NAT rules and route_localnet, and nftables' filter table.
fn bridge_part(mut ns: snapshot::NsState) -> snapshot::NsState {
    ns.iptables = nat_of(&ns.iptables);
    ns.sysctls.retain(|k, _| !k.ends_with("/route_localnet"));
    ns.nft_tables.retain(|t| t != "table ip filter");
    ns
}

fn run(args: &[&str]) {
    let st = std::process::Command::new("ip")
        .args(args)
        .status()
        .unwrap();
    assert!(st.success(), "ip {args:?}");
}

/// One recording replayed through bridge, loopback, and host-local in
/// the calling thread's own network namespace, as the agent drives the
/// plugins (an ADD that fails is followed by a DEL).
fn replay_bridge(name: &str, rec: &Value) {
    use armada_node::net::cni::bridge::{self, Conf};
    let subnet = rec["subnet"].as_str().unwrap();
    let range = range_of(subnet);
    let conf = Conf {
        network: "armada".into(),
        bridge: "armada0".into(),
        mtu: rec["mtu"].as_u64().unwrap() as u32,
        gateway: range.gateway,
        prefix: range.bits,
    };
    run(&["link", "set", "lo", "up"]);
    run(&["link", "add", "uplink0", "type", "dummy"]);
    run(&["addr", "add", "10.99.0.1/24", "dev", "uplink0"]);
    run(&["link", "set", "uplink0", "up"]);
    let g = range.gateway.octets();
    bridge::ensure_node_bridge(&conf, &[0x02, 0x41, g[0], g[1], g[2], g[3]]).unwrap();
    let data =
        std::env::temp_dir().join(format!("armada-cni-bridge-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&data);

    let mut norm = snapshot::Normalizer::default();
    let up = snapshot::read_ns("").unwrap();
    for l in &up.links {
        if l.name == "uplink0" {
            norm.alias(&l.mac, "mac-uplink0");
        }
    }
    let mut live: BTreeMap<String, (String, std::sync::mpsc::Sender<()>)> = BTreeMap::new();
    let mut cached: BTreeMap<String, (Ipv4Addr, u8)> = BTreeMap::new();
    for (i, step) in rec["steps"].as_array().unwrap().iter().enumerate() {
        let action = step["action"].as_str().unwrap();
        let want = step["result"].as_str().unwrap();
        let words: Vec<&str> = action.split(' ').collect();
        let (verb, id) = (words[0], words[1]);
        let at = format!("{name} step {i} ({action})");
        let store = Store::open(&data, "armada", range).unwrap();
        match verb {
            "setup" | "setup-at" => {
                let (path, end) = new_netns();
                match bridge::add(&conf, &store, id, "eth0", &path)
                    .and_then(|a| loopback::add(&path).map(|()| a))
                {
                    Ok(a) => {
                        assert_eq!(a.address.to_string(), want, "{at}");
                        let mut r = a.result_json();
                        let cache = serde_json::json!({ "result": r.take() });
                        norm.learn_cached(id, &cache.to_string());
                        // The recorder named a namespace it pinned itself by its path.
                        let pinned = if verb == "setup-at" {
                            format!("/run/armada/netns/sandbox-{id}")
                        } else {
                            format!("/run/armada/netns/<{id}>")
                        };
                        norm.alias(&path, &pinned);
                        // The result as libcni cached it.
                        let rec_cache: Value = serde_json::from_str(
                            step["cache"][format!("results/armada-{id}-eth0")]["content"]
                                .as_str()
                                .unwrap(),
                        )
                        .unwrap();
                        let ours: Value =
                            serde_json::from_str(&norm.apply(&a.result_json().to_string()))
                                .unwrap();
                        assert_eq!(ours, rec_cache["result"], "{at}: the result");
                        cached.insert(id.to_string(), (a.address, a.prefix));
                        live.insert(id.to_string(), (path, end));
                    }
                    Err(e) => {
                        let w = want.strip_prefix("error: ").unwrap_or(want);
                        assert!(w.ends_with(&e), "{at}: {e} vs {w}");
                        let _ = loopback::del(&path);
                        bridge::del(&conf, &store, id, "eth0", &path, None).unwrap();
                        drop(end);
                    }
                }
            }
            "teardown" => {
                // The agent passes no namespace once it is gone.
                let path = live
                    .get(id)
                    .map(|(p, _)| p.clone())
                    .filter(|p| std::fs::metadata(p).is_ok())
                    .unwrap_or_default();
                loopback::del(&path).unwrap();
                bridge::del(&conf, &store, id, "eth0", &path, cached.get(id).copied()).unwrap();
                assert_eq!(want, "ok", "{at}");
                live.remove(id);
            }
            "drop-netns" => {
                let (_, end) = live.get(id).unwrap();
                end.send(()).unwrap();
                // The parked thread ends, and its namespace with it.
                for _ in 0..100 {
                    if std::fs::metadata(&live[id].0).is_err() {
                        break;
                    }
                    std::thread::sleep(std::time::Duration::from_millis(10));
                }
            }
            other => panic!("{at}: unknown action {other}"),
        }

        let host = bridge_part(norm.ns(&snapshot::read_ns("").unwrap()));
        let mut want_host: snapshot::NsState =
            bridge_part(serde_json::from_value(step["host"].clone()).unwrap());
        if verb == "teardown" {
            // The one change on purpose: a released container's masquerade
            // chain is gone even when its namespace was.
            let chain = bridge::chain_name("armada", id);
            want_host.iptables.retain(|l| !l.contains(&chain));
        }
        let (mut host, mut want_host) = (host, want_host);
        if verb == "drop-netns" {
            // The kernel tears a namespace down in the background: whether
            // the container's veth is still listed is timing, not the
            // plugins'.
            let v = format!("veth-{id}");
            for ns in [&mut host, &mut want_host] {
                ns.links.retain(|l| l.name != v);
                ns.addrs.retain(|a| !a.starts_with(&format!("{v} ")));
                ns.sysctls.retain(|k, _| !k.contains(&format!("/{v}/")));
            }
        }
        assert_eq!(host, want_host, "{at}: the host");
        let mut containers = BTreeMap::new();
        for (cid, (p, _)) in &live {
            if std::fs::metadata(p).is_ok() {
                containers.insert(cid.clone(), norm.ns(&snapshot::read_ns(p).unwrap()));
            }
        }
        let want_c: BTreeMap<String, snapshot::NsState> =
            serde_json::from_value(step["containers"].clone()).unwrap();
        assert_eq!(containers, want_c, "{at}: the containers");
    }
    let _ = std::fs::remove_dir_all(&data);
}

#[test]
fn bridge_as_recorded() {
    // SAFETY: geteuid has no failure.
    if std::env::var_os("ARMADA_NODE_NETNS_TEST").is_none() || unsafe { libc::geteuid() } != 0 {
        eprintln!("skipped: needs root in a network namespace (ARMADA_NODE_NETNS_TEST=1)");
        return;
    }
    // SAFETY: umask has no failure.
    unsafe { libc::umask(0o022) };
    for (name, rec) in recordings() {
        // Each case in a network namespace of its own: this thread's.
        std::thread::spawn(move || {
            // SAFETY: unshare on this thread alone.
            assert_eq!(unsafe { libc::unshare(libc::CLONE_NEWNET) }, 0);
            replay_bridge(&name, &rec);
        })
        .join()
        .unwrap_or_else(|_| panic!("bridge replay failed"));
    }
}
