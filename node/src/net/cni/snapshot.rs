//! A snapshot of what the container network leaves in a network namespace
//! and on disk: interfaces, addresses, routes, the sysctls that differ from
//! the namespace's defaults, iptables rules, nftables tables, and the files
//! under the CNI directories. Read with Armada's own netlink code, so a
//! snapshot does not change with the host's iproute2.
//!
//! Every value is text in a fixed order. Names and addresses the kernel or
//! the plugins pick at random (veth names, hardware addresses, IPv6
//! link-local addresses) are recorded as they are; [`Normalizer`] replaces
//! them with stable placeholders before two snapshots are compared.

use std::collections::BTreeMap;
use std::fs;
use std::os::fd::AsRawFd;
use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::process::Command;

use serde::{Deserialize, Serialize};

use crate::net::netlink::{attrs, cstring, ne_u32};
use crate::net::rtnl::{self, AF_INET, AF_INET6, Handle};

const IFF_UP: u32 = 0x1;
const IFF_PROMISC: u32 = 0x100;
const IFF_NOARP: u32 = 0x80;
const IFLA_ADDRESS: u16 = 1;
const IFLA_IFNAME: u16 = 3;
const IFLA_MTU: u16 = 4;
const IFLA_LINK: u16 = 5;
const IFLA_MASTER: u16 = 10;
const IFLA_LINKINFO: u16 = 18;
const IFLA_INFO_KIND: u16 = 1;
const IFLA_INFO_SLAVE_KIND: u16 = 4;
const IFLA_INFO_SLAVE_DATA: u16 = 5;
const IFLA_BRPORT_MODE: u16 = 4;
const IFLA_BRPORT_LEARNING: u16 = 8;
const IFLA_BRPORT_UNICAST_FLOOD: u16 = 9;
const IFA_F_PERMANENT: u32 = 0x80;
const IFA_F_NODAD: u32 = 0x02;

/// One interface.
#[derive(Serialize, Deserialize, Clone, Debug, Default, PartialEq, Eq)]
pub struct LinkState {
    pub name: String,
    /// IFLA_INFO_KIND ("" for none, such as lo).
    pub kind: String,
    pub mtu: u32,
    pub up: bool,
    pub promisc: bool,
    pub noarp: bool,
    pub mac: String,
    /// The bridge it is a port of ("" for none).
    pub master: String,
    /// Whether it has a peer link (a veth's other end) at all.
    pub peer: bool,
    /// A bridge port's hairpin mode, learning, and unicast flooding.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub port: Option<PortState>,
}

/// A bridge port's settings.
#[derive(Serialize, Deserialize, Clone, Debug, Default, PartialEq, Eq)]
pub struct PortState {
    pub hairpin: bool,
    pub learning: bool,
    pub unicast_flood: bool,
}

/// What one network namespace holds.
#[derive(Serialize, Deserialize, Clone, Debug, Default, PartialEq, Eq)]
pub struct NsState {
    pub links: Vec<LinkState>,
    /// `<link> <address>/<prefix> scope <scope>[ permanent][ nodad]`.
    pub addrs: Vec<String>,
    /// The main table, IPv4 and IPv6, as `ip route` words.
    pub routes: Vec<String>,
    /// net.ipv4.ip_forward (the host's namespace only), and every value of
    /// a bridge's or veth's that differs from the namespace's `default`:
    /// what the network sets, not what the machine's kernel starts with.
    pub sysctls: BTreeMap<String, String>,
    /// iptables-save of every table, counters and comments left out.
    pub iptables: Vec<String>,
    pub ip6tables: Vec<String>,
    /// `nft list tables`, empty when nft is not installed.
    pub nft_tables: Vec<String>,
}

/// One file under a directory.
#[derive(Serialize, Deserialize, Clone, Debug, Default, PartialEq, Eq)]
pub struct FileState {
    /// Octal permission bits, `d` before a directory's.
    pub mode: String,
    /// The file's text (or `hex:` and its bytes); empty for a directory.
    pub content: String,
}

/// Reads the namespace pinned at path ("" for the caller's own, the
/// host's).
pub fn read_ns(path: &str) -> Result<NsState, String> {
    if path.is_empty() {
        return read_here(true);
    }
    let f = fs::File::open(path).map_err(|e| format!("open {path}: {e}"))?;
    let fd = f.as_raw_fd();
    std::thread::spawn(move || {
        // The thread enters the namespace and ends in it; files and the
        // programs it runs see that namespace's network.
        // SAFETY: setns on this thread with a descriptor the caller keeps open.
        if unsafe { libc::setns(fd, libc::CLONE_NEWNET) } < 0 {
            return Err(format!("setns: {}", std::io::Error::last_os_error()));
        }
        read_here(false)
    })
    .join()
    .map_err(|_| "the snapshot thread panicked".to_string())?
}

fn read_here(host: bool) -> Result<NsState, String> {
    let mut h = Handle::open().map_err(|e| format!("netlink: {e}"))?;
    let msgs = h.link_messages().map_err(|e| format!("links: {e}"))?;
    let mut by_index: BTreeMap<i32, String> = BTreeMap::new();
    let mut raw = Vec::new();
    for b in &msgs {
        if b.len() < 16 {
            continue;
        }
        let index = i32::from_ne_bytes([b[4], b[5], b[6], b[7]]);
        let flags = ne_u32(&b[8..]);
        let mut l = LinkState {
            up: flags & IFF_UP != 0,
            promisc: flags & IFF_PROMISC != 0,
            noarp: flags & IFF_NOARP != 0,
            ..LinkState::default()
        };
        let mut master = 0;
        for (ty, v) in attrs(&b[16..]) {
            match ty {
                IFLA_IFNAME => l.name = cstring(v),
                IFLA_MTU => l.mtu = ne_u32(v),
                IFLA_ADDRESS => l.mac = rtnl::mac_text(v),
                IFLA_LINK => l.peer = true,
                IFLA_MASTER => master = ne_u32(v) as i32,
                IFLA_LINKINFO => {
                    for (t, d) in attrs(v) {
                        match t {
                            IFLA_INFO_KIND => l.kind = cstring(d),
                            IFLA_INFO_SLAVE_KIND if cstring(d) == "bridge" => {
                                l.port.get_or_insert_with(PortState::default);
                            }
                            IFLA_INFO_SLAVE_DATA => {
                                let p = l.port.get_or_insert_with(PortState::default);
                                for (k, x) in attrs(d) {
                                    let on = x.first().is_some_and(|c| *c != 0);
                                    match k {
                                        IFLA_BRPORT_MODE => p.hairpin = on,
                                        IFLA_BRPORT_LEARNING => p.learning = on,
                                        IFLA_BRPORT_UNICAST_FLOOD => p.unicast_flood = on,
                                        _ => {}
                                    }
                                }
                            }
                            _ => {}
                        }
                    }
                }
                _ => {}
            }
        }
        by_index.insert(index, l.name.clone());
        raw.push((l, master));
    }
    let mut links: Vec<LinkState> = raw
        .into_iter()
        .map(|(mut l, m)| {
            if m != 0 {
                l.master = by_index.get(&m).cloned().unwrap_or_else(|| m.to_string());
            }
            l
        })
        .collect();
    links.sort_by(|a, b| a.name.cmp(&b.name));
    let name = |i: i32| by_index.get(&i).cloned().unwrap_or_else(|| i.to_string());

    let mut addrs = Vec::new();
    for fam in [AF_INET, AF_INET6] {
        for a in h.addrs(0, fam).map_err(|e| format!("addresses: {e}"))? {
            let ip = ip_text(&a.ip);
            let ip = if ip.starts_with("fe80:") {
                "fe80::link-local".to_string()
            } else {
                ip
            };
            let mut s = format!(
                "{} {ip}/{} scope {}",
                name(a.index),
                a.prefixlen,
                scope(a.scope)
            );
            if a.flags & IFA_F_PERMANENT != 0 {
                s.push_str(" permanent");
            }
            if a.flags & IFA_F_NODAD != 0 {
                s.push_str(" nodad");
            }
            addrs.push(s);
        }
    }
    addrs.sort();

    let mut routes = Vec::new();
    for fam in [AF_INET, AF_INET6] {
        for r in h.routes(0, fam).map_err(|e| format!("routes: {e}"))? {
            let dst = match &r.dst {
                Some((d, 0)) if d.iter().all(|c| *c == 0) => "default".to_string(),
                Some((d, n)) => format!("{}/{n}", ip_text(d)),
                None => "default".to_string(),
            };
            if dst.starts_with("fe80:") {
                // Every IPv6 interface's own; the kernel adds it.
                continue;
            }
            let mut s = dst;
            if let Some(g) = &r.gw {
                s.push_str(&format!(" via {}", ip_text(g)));
            }
            s.push_str(&format!(" dev {}", name(r.oif)));
            s.push_str(&format!(" proto {}", r.protocol));
            s.push_str(&format!(" scope {}", scope(r.scope)));
            if let Some(src) = &r.src {
                s.push_str(&format!(" src {}", ip_text(src)));
            }
            if r.kind != 1 {
                s.push_str(&format!(" type {}", r.kind));
            }
            if r.priority != 0 {
                s.push_str(&format!(" metric {}", r.priority));
            }
            routes.push(s);
        }
    }
    routes.sort();

    let mut sysctls = BTreeMap::new();
    let sys = Path::new("/proc/sys/net");
    if host && let Ok(v) = fs::read_to_string(sys.join("ipv4/ip_forward")) {
        sysctls.insert("ipv4/ip_forward".into(), v.trim().to_string());
    }
    for fam in ["ipv4", "ipv6"] {
        let conf = sys.join(fam).join("conf");
        let default = read_dir_values(&conf.join("default"));
        let ifaces = links
            .iter()
            .filter(|l| l.kind == "bridge" || l.kind == "veth")
            .map(|l| l.name.clone());
        for i in ifaces {
            for (k, v) in read_dir_values(&conf.join(&i)) {
                if default.get(&k) != Some(&v) {
                    sysctls.insert(format!("{fam}/conf/{i}/{k}"), v);
                }
            }
        }
    }

    Ok(NsState {
        links,
        addrs,
        routes,
        sysctls,
        iptables: save("iptables-save"),
        ip6tables: save("ip6tables-save"),
        nft_tables: run_lines("nft", &["list", "tables"]),
    })
}

/// Every readable value file in dir, by name. Values that change on their
/// own (stable_secret is unreadable, the rest are settings) only.
fn read_dir_values(dir: &Path) -> BTreeMap<String, String> {
    let mut out = BTreeMap::new();
    let Ok(rd) = fs::read_dir(dir) else {
        return out;
    };
    for e in rd.flatten() {
        let k = e.file_name().to_string_lossy().into_owned();
        if let Ok(v) = fs::read_to_string(e.path()) {
            out.insert(k, v.trim().to_string());
        }
    }
    out
}

fn save(program: &str) -> Vec<String> {
    clean_saved(run_lines(program, &[]))
}

/// Saved rules without comments, chain counters zeroed: they move.
fn clean_saved(lines: Vec<String>) -> Vec<String> {
    lines
        .into_iter()
        .filter(|l| !l.starts_with('#'))
        .map(|l| match (l.starts_with(':'), l.rfind(" [")) {
            (true, Some(i)) => format!("{} [0:0]", &l[..i]),
            _ => l,
        })
        .collect()
}

fn run_lines(program: &str, args: &[&str]) -> Vec<String> {
    match Command::new(program).args(args).output() {
        Ok(o) if o.status.success() => String::from_utf8_lossy(&o.stdout)
            .lines()
            .map(str::to_string)
            .collect(),
        Ok(o) => vec![format!(
            "error: {program} exited {}: {}",
            o.status,
            String::from_utf8_lossy(&o.stderr).trim()
        )],
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Vec::new(),
        Err(e) => vec![format!("error: {program}: {e}")],
    }
}

/// Every file and directory under dir, by path relative to it; empty when
/// dir does not exist.
pub fn read_files(dir: &Path) -> BTreeMap<String, FileState> {
    let mut out = BTreeMap::new();
    walk(dir, dir, &mut out);
    out
}

fn walk(root: &Path, dir: &Path, out: &mut BTreeMap<String, FileState>) {
    let Ok(rd) = fs::read_dir(dir) else {
        return;
    };
    for e in rd.flatten() {
        let p = e.path();
        let rel = p
            .strip_prefix(root)
            .map(|r| r.display().to_string())
            .unwrap_or_default();
        let Ok(md) = fs::symlink_metadata(&p) else {
            continue;
        };
        let mode = md.permissions().mode() & 0o7777;
        if md.is_dir() {
            out.insert(
                rel,
                FileState {
                    mode: format!("d{mode:04o}"),
                    content: String::new(),
                },
            );
            walk(root, &p, out);
        } else {
            let b = fs::read(&p).unwrap_or_default();
            let content = match String::from_utf8(b) {
                Ok(s) => s,
                Err(e) => {
                    let b = e.into_bytes();
                    format!(
                        "hex:{}",
                        b.iter().map(|c| format!("{c:02x}")).collect::<String>()
                    )
                }
            };
            out.insert(
                rel,
                FileState {
                    mode: format!("{mode:04o}"),
                    content,
                },
            );
        }
    }
}

fn scope(s: u8) -> String {
    match s {
        0 => "global".into(),
        200 => "site".into(),
        253 => "link".into(),
        254 => "host".into(),
        255 => "nowhere".into(),
        n => n.to_string(),
    }
}

fn ip_text(b: &[u8]) -> String {
    match b.len() {
        4 => std::net::Ipv4Addr::new(b[0], b[1], b[2], b[3]).to_string(),
        16 => {
            let mut o = [0u8; 16];
            o.copy_from_slice(b);
            std::net::Ipv6Addr::from(o).to_string()
        }
        _ => format!("{b:02x?}"),
    }
}

/// Replaces names and addresses picked at random with placeholders named
/// after what they belong to, so two runs of the same steps compare equal.
#[derive(Default, Debug)]
pub struct Normalizer {
    names: Vec<(String, String)>,
}

impl Normalizer {
    /// Records value as placeholder, unless it is known already.
    pub fn alias(&mut self, value: &str, placeholder: &str) {
        if !value.is_empty() && !self.names.iter().any(|(v, _)| v == value) {
            self.names
                .push((value.to_string(), placeholder.to_string()));
        }
    }

    /// The names and addresses of container id's interfaces, from its
    /// cached result (libcni's cache file): the host's veth as `veth-<id>`
    /// with `mac-veth-<id>`, the container's as `mac-<name>-<id>`.
    pub fn learn_cached(&mut self, id: &str, cache_file: &str) {
        let Ok(v) = serde_json::from_str::<serde_json::Value>(cache_file) else {
            return;
        };
        let Some(ifs) = v["result"]["interfaces"].as_array() else {
            return;
        };
        for i in ifs {
            let name = i["name"].as_str().unwrap_or("");
            let mac = i["mac"].as_str().unwrap_or("");
            if i.get("sandbox").is_some() {
                self.alias(mac, &format!("mac-{name}-{id}"));
            } else if name.starts_with("veth") {
                self.alias(name, &format!("veth-{id}"));
                self.alias(mac, &format!("mac-veth-{id}"));
            }
        }
    }

    /// text with every recorded value replaced, longest first.
    pub fn apply(&self, text: &str) -> String {
        let mut v: Vec<&(String, String)> = self.names.iter().collect();
        v.sort_by_key(|p| std::cmp::Reverse(p.0.len()));
        let mut s = text.to_string();
        for (from, to) in v {
            s = s.replace(from.as_str(), to);
        }
        s
    }

    /// ns with every recorded value replaced, its lists in order again.
    pub fn ns(&self, ns: &NsState) -> NsState {
        let text = serde_json::to_string(ns).expect("a state serializes");
        let mut n: NsState =
            serde_json::from_str(&self.apply(&text)).expect("a normalized state parses");
        n.links.sort_by(|a, b| a.name.cmp(&b.name));
        n.addrs.sort();
        n.routes.sort();
        n
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn placeholders_after_their_container() {
        let mut n = Normalizer::default();
        n.learn_cached(
            "a",
            r#"{"result":{"interfaces":[{"mac":"02:41:0a:79:00:01","name":"armada0"},{"mac":"aa:bb:cc:dd:ee:01","name":"veth1a2b3c4d"},{"mac":"aa:bb:cc:dd:ee:02","name":"eth0","sandbox":"/run/armada/netns/x"}]}}"#,
        );
        n.alias("/run/armada/netns/x", "/run/armada/netns/<a>");
        let ns = NsState {
            links: vec![
                LinkState {
                    name: "vethzzzz".into(),
                    ..LinkState::default()
                },
                LinkState {
                    name: "veth1a2b3c4d".into(),
                    mac: "aa:bb:cc:dd:ee:01".into(),
                    ..LinkState::default()
                },
            ],
            addrs: vec!["vethzzzz x".into(), "veth1a2b3c4d y".into()],
            ..NsState::default()
        };
        let got = n.ns(&ns);
        assert_eq!(got.links[0].name, "veth-a");
        assert_eq!(got.links[0].mac, "mac-veth-a");
        assert_eq!(got.addrs, ["veth-a y", "vethzzzz x"]);
        assert_eq!(
            n.apply("aa:bb:cc:dd:ee:02 /run/armada/netns/x 02:41:0a:79:00:01"),
            "mac-eth0-a /run/armada/netns/<a> 02:41:0a:79:00:01"
        );
    }

    #[test]
    fn saved_rules_lose_counters_and_comments() {
        let lines = [
            "# Generated",
            "*nat",
            ":POSTROUTING ACCEPT [12:720]",
            "-A X -j Y",
            "COMMIT",
        ];
        let got = clean_saved(lines.iter().map(|l| l.to_string()).collect());
        assert_eq!(
            got,
            ["*nat", ":POSTROUTING ACCEPT [0:0]", "-A X -j Y", "COMMIT"]
        );
    }
}
