//! Records what the pinned CNI plugin chain does (ADR 0058, step 1): each
//! case attaches and releases containers through [`cni::Network`] exactly as
//! the agent does, with the real plugins and the real kernel, and after every
//! step writes what the node holds (the host's and each container's network
//! namespace, the IPAM and cache files). The recordings are goldens under
//! node/tests/testdata/cni; the code that replaces the plugins is compared
//! with them.
//!
//! Never run by `cargo test`: it needs root and runs only in a network
//! namespace and mount namespace of its own, one per case, with a tmpfs on
//! /run/armada (scripts/cni-record.sh). ARMADA_CNI_RECORD_CASE names the
//! case, ARMADA_CNI_RECORD_OUT the file to write, ARMADA_CNI_PLUGINS the
//! directory holding the pinned plugins.
//!
//! ARMADA_CNI_RECORD_BACKEND runs the same case through armada-node's chain
//! instead (ADR 0058, step 4; `CNI_CHECK=... sh scripts/cni-record.sh`
//! compares what it writes with the recordings): `armada` for every step,
//! `plugins-then-armada` for containers the plugins attach and armada-node
//! releases, `armada-then-plugins` for the reverse.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use armada_node::net::cni::snapshot::{self, FileState, Normalizer, NsState};
use serde::{Deserialize, Serialize};

use super::cni::{Backend, Network, PortMapping, Prefix4};
use super::host::{Host, LinuxHost};
use crate::log::Logger;

const RUN: &str = "/run/armada";
/// The node's private address in the cases: host ports bind to it.
const PRIVATE_IP: &str = "10.99.0.1";

#[derive(Serialize, Deserialize, Debug, PartialEq)]
struct Step {
    action: String,
    /// The address given, "ok", or the error's text.
    result: String,
    host: NsState,
    /// Every attached container's namespace that still exists, by ID.
    containers: BTreeMap<String, NsState>,
    ipam: BTreeMap<String, FileState>,
    cache: BTreeMap<String, FileState>,
}

#[derive(Serialize, Deserialize, Debug, PartialEq)]
struct Recording {
    case: String,
    subnet: String,
    mtu: u32,
    steps: Vec<Step>,
}

/// One action of a case.
enum Act {
    /// Setup: a new namespace, attached, with an optional host port.
    Setup(&'static str, Option<PortMapping>),
    /// SetupAt: a namespace the caller pins, attached.
    SetupAt(&'static str),
    /// Teardown of an attached (or never attached) container.
    Teardown(&'static str),
    /// The container's namespace removed under the plugins.
    DropNetns(&'static str),
}

fn port() -> Option<PortMapping> {
    Some(PortMapping {
        host_ip: PRIVATE_IP.into(),
        host_port: 8080,
        container_port: 80,
    })
}

/// The cases: (subnet, MTU, actions).
fn case(name: &str) -> (&'static str, u32, Vec<Act>) {
    use Act::*;
    match name {
        // One container in, then out.
        "first" => ("10.121.0.0/24", 1450, vec![Setup("a", None), Teardown("a")]),
        // No MTU set: the plugins' default.
        "no-mtu" => ("10.121.0.0/24", 0, vec![Setup("a", None), Teardown("a")]),
        // Several, removed out of order, one added in between.
        "many" => (
            "10.121.0.0/24",
            1450,
            vec![
                Setup("a", None),
                Setup("b", None),
                Setup("c", None),
                Teardown("b"),
                Setup("d", None),
                Teardown("a"),
                Teardown("d"),
                Teardown("c"),
            ],
        ),
        // A /28 filled: the next is refused; a freed address is given
        // again only once the allocator wraps around.
        "full" => {
            let ids: [&'static str; 14] = [
                "f01", "f02", "f03", "f04", "f05", "f06", "f07", "f08", "f09", "f10", "f11", "f12",
                "f13", "f14",
            ];
            let mut v: Vec<Act> = ids.iter().map(|i| Setup(i, None)).collect();
            v.push(Teardown("f05"));
            v.push(Setup("f15", None));
            v.push(Setup("f16", None));
            for i in ids.iter().chain(["f15", "f16"].iter()) {
                v.push(Teardown(i));
            }
            ("10.121.0.0/28", 1450, v)
        }
        // A published port.
        "host-port" => (
            "10.121.0.0/24",
            1450,
            vec![
                Setup("p", port()),
                Setup("q", None),
                Teardown("p"),
                Teardown("q"),
            ],
        ),
        // The namespace gone before the release.
        "netns-gone" => (
            "10.121.0.0/24",
            1450,
            vec![Setup("g", None), DropNetns("g"), Teardown("g")],
        ),
        // Released twice, and one never attached.
        "teardown-twice" => (
            "10.121.0.0/24",
            1450,
            vec![
                Setup("t", None),
                Teardown("t"),
                Teardown("t"),
                Teardown("n"),
            ],
        ),
        // A namespace the caller pinned (queue sandboxes).
        "setup-at" => ("10.121.0.0/24", 1450, vec![SetupAt("s"), Teardown("s")]),
        other => panic!("unknown case {other}"),
    }
}

const CASES: &[&str] = &[
    "first",
    "no-mtu",
    "many",
    "full",
    "host-port",
    "netns-gone",
    "teardown-twice",
    "setup-at",
];

fn same_netns_as_init() -> bool {
    let a = std::fs::read_link("/proc/self/ns/net").ok();
    let b = std::fs::read_link("/proc/1/ns/net").ok();
    a.is_none() || a == b
}

/// Who attaches and who releases.
#[derive(Clone, Copy)]
struct Backends {
    setup: Backend,
    teardown: Backend,
}

fn backends(name: &str) -> Backends {
    let (setup, teardown) = match name {
        "" | "plugins" => (Backend::Plugins, Backend::Plugins),
        "armada" => (Backend::Armada, Backend::Armada),
        "plugins-then-armada" => (Backend::Plugins, Backend::Armada),
        "armada-then-plugins" => (Backend::Armada, Backend::Plugins),
        other => panic!("ARMADA_CNI_RECORD_BACKEND {other:?}"),
    };
    Backends { setup, teardown }
}

/// Runs name and returns its recording, normalized.
async fn record(name: &str, plugins: PathBuf, by: Backends) -> String {
    let (subnet, mtu, acts) = case(name);
    let host = Arc::new(LinuxHost);
    let cni_dir = Path::new(RUN).join("cni");
    let netns_dir = Path::new(RUN).join("netns");
    let net = Network::new(
        Prefix4::parse(subnet).unwrap(),
        mtu,
        &cni_dir,
        plugins,
        netns_dir.clone(),
        host.clone(),
        Logger::discard(),
    )
    .unwrap();
    net.ensure().await.unwrap();
    let mut norm = Normalizer::default();
    let uplink = snapshot::read_ns("").unwrap();
    for l in &uplink.links {
        if l.name == "uplink0" {
            norm.alias(&l.mac, "mac-uplink0");
        }
    }
    let mut paths: BTreeMap<String, String> = BTreeMap::new();
    let mut steps = Vec::new();
    for act in acts {
        let (action, result) = match act {
            Act::Setup(id, pm) => {
                net.set_backend(by.setup);
                let action = match &pm {
                    Some(p) => format!(
                        "setup {id} port {}:{}->{}",
                        p.host_ip, p.host_port, p.container_port
                    ),
                    None => format!("setup {id}"),
                };
                let r = match net.setup(id, pm.as_ref()).await {
                    Ok((ns, ip)) => {
                        norm.alias(&ns, &format!("{RUN}/netns/<{id}>"));
                        paths.insert(id.to_string(), ns);
                        ip
                    }
                    Err(e) => format!("error: {e}"),
                };
                (action, r)
            }
            Act::SetupAt(id) => {
                net.set_backend(by.setup);
                let p = netns_dir.join(format!("sandbox-{id}"));
                std::fs::create_dir_all(&netns_dir).unwrap();
                host.new_pinned_netns(&p).unwrap();
                let ns = p.display().to_string();
                let r = match net.setup_at(id, &ns).await {
                    Ok(ip) => ip,
                    Err(e) => format!("error: {e}"),
                };
                paths.insert(id.to_string(), ns);
                (format!("setup-at {id}"), r)
            }
            Act::Teardown(id) => {
                net.set_backend(by.teardown);
                let ns = paths.get(id).cloned().unwrap_or_default();
                let pm = (id == "p").then(port).flatten();
                let r = match net.teardown(id, &ns, pm.as_ref()).await {
                    Ok(()) => "ok".to_string(),
                    Err(e) => format!("error: {e}"),
                };
                if r == "ok" {
                    paths.remove(id);
                }
                (format!("teardown {id}"), r)
            }
            Act::DropNetns(id) => {
                let ns = paths.get(id).cloned().unwrap_or_default();
                let r = match host.remove_netns(&ns) {
                    Ok(()) => "ok".to_string(),
                    Err(e) => format!("error: {e}"),
                };
                (format!("drop-netns {id}"), r)
            }
        };
        let cache = snapshot::read_files(&cni_dir.join("cache"));
        for (f, c) in &cache {
            if let Some(id) = f
                .strip_prefix("results/armada-")
                .and_then(|r| r.strip_suffix("-eth0"))
            {
                norm.learn_cached(id, &c.content);
            }
        }
        let host_state = norm.ns(&snapshot::read_ns("").unwrap());
        let mut containers = BTreeMap::new();
        for (id, p) in &paths {
            if std::fs::metadata(p).is_err() {
                continue;
            }
            containers.insert(id.clone(), norm.ns(&snapshot::read_ns(p).unwrap()));
        }
        steps.push(Step {
            action,
            result,
            host: host_state,
            containers,
            ipam: snapshot::read_files(&cni_dir.join("ipam")),
            cache,
        });
    }
    let rec = Recording {
        case: name.to_string(),
        subnet: subnet.to_string(),
        mtu,
        steps,
    };
    let text = serde_json::to_string_pretty(&rec).unwrap();
    norm.apply(&text) + "\n"
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "root in a namespace of its own: scripts/cni-record.sh"]
async fn record_cni_plugins() {
    assert!(
        !same_netns_as_init(),
        "refusing to run in the machine's own network namespace: use scripts/cni-record.sh"
    );
    let name = std::env::var("ARMADA_CNI_RECORD_CASE").expect("ARMADA_CNI_RECORD_CASE");
    let out = std::env::var("ARMADA_CNI_RECORD_OUT").expect("ARMADA_CNI_RECORD_OUT");
    let plugins = PathBuf::from(std::env::var("ARMADA_CNI_PLUGINS").expect("ARMADA_CNI_PLUGINS"));
    // Host ports bind to the node's private address.
    let st = std::process::Command::new("ip")
        .args(["link", "add", "uplink0", "type", "dummy"])
        .status()
        .unwrap();
    assert!(st.success());
    for args in [
        vec!["addr", "add", &format!("{PRIVATE_IP}/24"), "dev", "uplink0"],
        vec!["link", "set", "uplink0", "up"],
        vec!["link", "set", "lo", "up"],
    ] {
        assert!(
            std::process::Command::new("ip")
                .args(&args)
                .status()
                .unwrap()
                .success()
        );
    }
    let by = backends(&std::env::var("ARMADA_CNI_RECORD_BACKEND").unwrap_or_default());
    let text = record(&name, plugins, by).await;
    std::fs::write(&out, &text).unwrap();
    // A run through armada-node: compared with the plugins' recording.
    if let Some(want) = std::env::var("ARMADA_CNI_RECORD_WANT")
        .ok()
        .filter(|w| !w.is_empty())
    {
        let want = std::fs::read_to_string(&want).unwrap();
        if let Err(e) = compare(&text, &want, by) {
            panic!("{name}: {e}");
        }
    }
}

/// got, a run with by, against want, the plugins' recording of the same
/// case, step by step, allowing for what differs on purpose or by timing.
fn compare(got: &str, want: &str, by: Backends) -> Result<(), String> {
    let got: Recording = serde_json::from_str(got).map_err(|e| e.to_string())?;
    let mut want: Recording = serde_json::from_str(want).map_err(|e| e.to_string())?;
    if (&got.case, &got.subnet, got.mtu) != (&want.case, &want.subnet, want.mtu)
        || got.steps.len() != want.steps.len()
    {
        return Err("not the same case".into());
    }
    // Containers armada-node released after their namespace was gone: the
    // plugin left their masquerade chain behind, armada-node does not.
    let mut released: Vec<String> = Vec::new();
    for (i, (g, w)) in got.steps.iter().zip(want.steps.iter_mut()).enumerate() {
        let words: Vec<&str> = w.action.split(' ').collect();
        let (verb, id) = (words[0], words.get(1).copied().unwrap_or(""));
        match verb {
            "setup" | "setup-at" => released.retain(|r| r != id),
            "teardown" if by.teardown == Backend::Armada => released.push(id.to_string()),
            _ => {}
        }
        for r in &released {
            let chain = armada_node::net::cni::bridge::chain_name("armada", r);
            w.host.iptables.retain(|l| !l.contains(&chain));
        }
        let mut g = Step {
            action: g.action.clone(),
            result: g.result.clone(),
            host: g.host.clone(),
            containers: g.containers.clone(),
            ipam: g.ipam.clone(),
            cache: g.cache.clone(),
        };
        if verb == "drop-netns" {
            // The kernel tears a namespace down in the background: whether
            // the container's veth is still listed is timing.
            let v = format!("veth-{id}");
            for ns in [&mut g.host, &mut w.host] {
                ns.links.retain(|l| l.name != v);
                ns.addrs.retain(|a| !a.starts_with(&format!("{v} ")));
                ns.sysctls.retain(|k, _| !k.contains(&format!("/{v}/")));
            }
        }
        if g != *w {
            let field = if g.result != w.result {
                format!("result {:?}, recorded {:?}", g.result, w.result)
            } else if g.host != w.host {
                format!("host\n{:#?}\nrecorded\n{:#?}", g.host, w.host)
            } else if g.containers != w.containers {
                "containers".into()
            } else if g.ipam != w.ipam {
                "ipam files".into()
            } else {
                "cache files".into()
            };
            return Err(format!("step {i} ({}): {field}", w.action));
        }
    }
    Ok(())
}

#[test]
fn every_case_is_recorded() {
    let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("../node/tests/testdata/cni");
    for c in CASES {
        let _ = case(c);
        let f = dir.join(format!("{c}.json"));
        let text = std::fs::read_to_string(&f).unwrap_or_else(|e| panic!("{}: {e}", f.display()));
        let v: serde_json::Value = serde_json::from_str(&text).unwrap();
        assert_eq!(v["case"], *c);
        assert_eq!(
            v["steps"].as_array().map(Vec::len),
            Some(case(c).2.len()),
            "{c}: a step per action"
        );
    }
}
