//! The CNI `bridge` plugin (cni-plugins 1.10.0) in process (ADR 0058), as
//! the container network configures it: bridge `armada0` as the gateway,
//! hairpin mode, the MTU, `ipMasq` through iptables, and `host-local`
//! addresses (hostlocal.rs).
//!
//! ADD: the bridge made when missing and brought up; a veth pair made from
//! the container's namespace, `eth0` there and `veth<8 hex>` on the host,
//! the host end up and a port of the bridge with hairpin on and isolation
//! off; an address from host-local; in the container `accept_dad` 0,
//! `arp_notify` 1, the address, `eth0` up, and the default route through
//! the gateway; the gateway's address on the bridge (it is there already)
//! and its hardware address set again; IPv4 forwarding on; the masquerade
//! chain `CNI-<hash>`; and a wait for the host end to be up.
//!
//! DEL: `eth0` deleted in the container's namespace with its addresses
//! read first, the address released, and the masquerade chain of those
//! addresses removed. One difference from the plugin, on purpose: when the
//! namespace is gone, the plugin releases the address but leaves the
//! masquerade chain behind for good; here the chain of the address the
//! caller passes (the cached result's) is removed too.

use std::fs;
use std::net::Ipv4Addr;
use std::os::fd::AsRawFd;
use std::process::Command;
use std::time::Duration;

use crate::net::netlink::{Attrs, Errno, Msg, NLA_F_NESTED, NLM_F_ACK, NLM_F_CREATE, NLM_F_EXCL};
use crate::net::rtnl::{self, AF_INET, Handle, IfAddr, Route};

use super::hostlocal::Store;
use super::loopback::{NsError, with_netns};

const RTM_NEWLINK: u16 = 16;
const RTM_SETLINK: u16 = 19;
const AF_BRIDGE: u8 = 7;
const IFLA_IFNAME: u16 = 3;
const IFLA_MTU: u16 = 4;
const IFLA_MASTER: u16 = 10;
const IFLA_PROTINFO: u16 = 12;
const IFLA_LINKINFO: u16 = 18;
const IFLA_NET_NS_FD: u16 = 28;
const IFLA_INFO_KIND: u16 = 1;
const IFLA_INFO_DATA: u16 = 2;
const VETH_INFO_PEER: u16 = 1;
const IFLA_BRPORT_MODE: u16 = 4;
const IFLA_BRPORT_ISOLATED: u16 = 33;
/// IF_OPER_UP.
const OPER_UP: u8 = 6;

/// The bridge plugin's configuration as the container network sets it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Conf {
    /// The network's name (`armada`): the masquerade chain's hash and
    /// comment.
    pub network: String,
    /// The bridge (`armada0`).
    pub bridge: String,
    /// 0 for none.
    pub mtu: u32,
    pub gateway: Ipv4Addr,
    pub prefix: u8,
}

/// What ADD gives: the result the plugin prints.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Attached {
    pub bridge: (String, String),
    /// The host's end: name and hardware address.
    pub host: (String, String),
    /// The container's end: name, hardware address, namespace path.
    pub container: (String, String, String),
    pub address: Ipv4Addr,
    pub prefix: u8,
    pub gateway: Ipv4Addr,
}

impl Attached {
    /// The result as libcni caches it (CNI 1.0.0), with the routes
    /// host-local's configuration gives (`0.0.0.0/0`).
    pub fn result_json(&self) -> serde_json::Value {
        serde_json::json!({
            "cniVersion": "1.0.0",
            "interfaces": [
                {"mac": self.bridge.1, "name": self.bridge.0},
                {"mac": self.host.1, "name": self.host.0},
                {"mac": self.container.1, "name": self.container.0, "sandbox": self.container.2},
            ],
            "ips": [{
                "address": format!("{}/{}", self.address, self.prefix),
                "gateway": self.gateway.to_string(),
                "interface": 2,
            }],
            "routes": [{"dst": "0.0.0.0/0"}],
        })
    }
}

fn nl(e: Errno) -> String {
    e.to_string()
}

fn ifinfomsg(family: u8, index: i32) -> Vec<u8> {
    let mut b = vec![family, 0, 0, 0];
    b.extend(index.to_ne_bytes());
    b.extend(0u32.to_ne_bytes());
    b.extend(0u32.to_ne_bytes());
    b
}

fn message(ty: u16, flags: u16, head: Vec<u8>, a: Attrs) -> Msg {
    let mut body = head;
    body.extend(a.b);
    Msg {
        ty,
        flags: crate::net::netlink::NLM_F_REQUEST | flags,
        body,
    }
}

/// LinkAdd(&netlink.Veth{name, MTU, PeerName, PeerNamespace}): the peer
/// in the namespace of peer_ns, both with the MTU.
fn add_veth(name: &str, mtu: u32, peer: &str, peer_ns: i32) -> Msg {
    let mut a = Attrs::new();
    if mtu > 0 {
        a.u32(IFLA_MTU, mtu);
    }
    a.cstr(IFLA_IFNAME, name);
    a.nested(IFLA_LINKINFO, |l| {
        l.put(IFLA_INFO_KIND, b"veth");
        l.nested(IFLA_INFO_DATA, |d| {
            let mut p = Attrs::new();
            p.cstr(IFLA_IFNAME, peer);
            if mtu > 0 {
                p.u32(IFLA_MTU, mtu);
            }
            p.u32(IFLA_NET_NS_FD, peer_ns as u32);
            let mut body = ifinfomsg(0, 0);
            body.extend(p.b);
            d.put(VETH_INFO_PEER, &body);
        });
    });
    message(
        RTM_NEWLINK,
        NLM_F_CREATE | NLM_F_EXCL | NLM_F_ACK,
        ifinfomsg(0, 0),
        a,
    )
}

/// LinkAdd(&netlink.Bridge{name, MTU}).
fn add_bridge(name: &str, mtu: u32) -> Msg {
    let mut a = Attrs::new();
    if mtu > 0 {
        a.u32(IFLA_MTU, mtu);
    }
    a.cstr(IFLA_IFNAME, name);
    a.nested(IFLA_LINKINFO, |l| {
        l.put(IFLA_INFO_KIND, b"bridge");
    });
    message(
        RTM_NEWLINK,
        NLM_F_CREATE | NLM_F_EXCL | NLM_F_ACK,
        ifinfomsg(0, 0),
        a,
    )
}

/// LinkSetMasterByIndex.
fn set_master(index: i32, master: i32) -> Msg {
    let mut a = Attrs::new();
    a.u32(IFLA_MASTER, master as u32);
    message(RTM_SETLINK, NLM_F_ACK, ifinfomsg(0, index), a)
}

/// One bridge port setting (LinkSetHairpin, LinkSetIsolated).
fn set_port(index: i32, attr: u16, on: bool) -> Msg {
    let mut a = Attrs::new();
    a.nested(IFLA_PROTINFO | NLA_F_NESTED, |p| {
        p.u8(attr, u8::from(on));
    });
    message(RTM_SETLINK, NLM_F_ACK, ifinfomsg(AF_BRIDGE, index), a)
}

/// Writes a sysctl under /proc/sys of the calling thread's namespace;
/// failures are ignored, as the plugin ignores them.
fn sysctl(key: &str, value: &str) {
    let _ = fs::write(format!("/proc/sys/{key}"), value);
}

/// The plugin's random host veth name: `veth` and 8 hex digits.
fn random_veth_name() -> Result<String, String> {
    let mut b = [0u8; 4];
    let mut f = fs::File::open("/dev/urandom")
        .map_err(|e| format!("failed to generate random veth name: {e}"))?;
    std::io::Read::read_exact(&mut f, &mut b)
        .map_err(|e| format!("failed to generate random veth name: {e}"))?;
    Ok(format!(
        "veth{:02x}{:02x}{:02x}{:02x}",
        b[0], b[1], b[2], b[3]
    ))
}

/// The bridge as the container network keeps it before any container
/// (the agent's ensure_bridge): made when missing, the gateway's address
/// and no other, the fixed hardware address, the MTU, IPv6 off, up.
pub fn ensure_node_bridge(conf: &Conf, mac: &[u8]) -> Result<(), String> {
    let name = &conf.bridge;
    let mut h = Handle::open().map_err(|e| format!("bridge {name}: {e}"))?;
    if h.link_named(name).map_err(nl)?.is_none() {
        match h.exec(&rtnl::add_bridge(name)) {
            Ok(()) | Err(Errno(libc::EEXIST)) => {}
            Err(e) => return Err(format!("create bridge {name}: {e}")),
        }
    }
    let link = h
        .link_named(name)
        .map_err(nl)?
        .ok_or_else(|| format!("bridge {name}: Link not found"))?;
    if link.kind != "bridge" {
        return Err(format!("{name} exists and is not a bridge"));
    }
    let have = h.addrs(link.index, AF_INET).map_err(nl)?;
    if !have
        .iter()
        .any(|a| a.ip == conf.gateway.octets() && a.prefixlen == conf.prefix)
    {
        if let Some(a) = have.first() {
            return Err(format!(
                "bridge {name} has address {}/{}, want {}/{}",
                Ipv4Addr::new(a.ip[0], a.ip[1], a.ip[2], a.ip[3]),
                a.prefixlen,
                conf.gateway,
                conf.prefix
            ));
        }
        let a = IfAddr {
            index: link.index,
            family: AF_INET,
            ip: conf.gateway.octets().to_vec(),
            prefixlen: conf.prefix,
            ..IfAddr::default()
        };
        h.exec(&rtnl::addr(true, link.index, &a)).map_err(nl)?;
    }
    h.exec(&rtnl::set_mac(link.index, mac)).map_err(nl)?;
    if conf.mtu > 0 && link.mtu != conf.mtu {
        h.exec(&rtnl::set_mtu(link.index, conf.mtu)).map_err(nl)?;
    }
    sysctl(&format!("net/ipv6/conf/{name}/disable_ipv6"), "1");
    h.exec(&rtnl::set_up(link.index)).map_err(nl)
}

/// ensureBridge: the bridge made with the MTU when missing, accept_ra
/// off, up; its index and hardware address.
fn ensure_bridge(h: &mut Handle, conf: &Conf) -> Result<(i32, Vec<u8>), String> {
    let name = &conf.bridge;
    match h.exec(&add_bridge(name, conf.mtu)) {
        Ok(()) | Err(Errno(libc::EEXIST)) => {}
        Err(e) => {
            return Err(format!(
                "failed to create bridge {name:?}: could not add {name:?}: {e}"
            ));
        }
    }
    let link = h
        .link_named(name)
        .map_err(|e| format!("failed to create bridge {name:?}: could not lookup {name:?}: {e}"))?
        .ok_or_else(|| {
            format!("failed to create bridge {name:?}: could not lookup {name:?}: Link not found")
        })?;
    if link.kind != "bridge" {
        return Err(format!(
            "failed to create bridge {name:?}: {name:?} already exists but is not a bridge"
        ));
    }
    sysctl(&format!("net/ipv6/conf/{name}/accept_ra"), "0");
    h.exec(&rtnl::set_up(link.index))
        .map_err(|e| format!("failed to create bridge {name:?}: {e}"))?;
    Ok((link.index, link.mac))
}

/// The host's network namespace (the caller's thread's), open.
fn host_ns() -> Result<fs::File, String> {
    fs::File::open("/proc/thread-self/ns/net").map_err(|e| format!("open host netns: {e}"))
}

/// setupVeth's part in the container: `ifname` and its peer made, the
/// peer in the host's namespace; the peer's name and the container end's
/// hardware address.
fn make_veth(netns: &str, ifname: &str, mtu: u32) -> Result<(String, String), String> {
    let host = host_ns()?;
    let host_fd = host.as_raw_fd();
    let (ifname, path) = (ifname.to_string(), netns.to_string());
    let r = with_netns(netns, move || {
        let _keep = host;
        let mut h = Handle::open().map_err(nl)?;
        for _ in 0..10 {
            let peer = random_veth_name()?;
            match h.exec(&add_veth(&ifname, mtu, &peer, host_fd)) {
                Ok(()) => {
                    let link = h
                        .link_named(&ifname)
                        .map_err(nl)?
                        .ok_or_else(|| "Link not found".to_string())?;
                    return Ok((peer, rtnl::mac_text(&link.mac)));
                }
                Err(Errno(libc::EEXIST)) => {
                    // The peer's name is taken in the host's namespace, or
                    // the container's end exists.
                    if h.link_named(&ifname).map_err(nl)?.is_some() {
                        return Err(format!(
                            "container veth name ({ifname:?}) peer provided ({peer:?}) already exists"
                        ));
                    }
                    continue;
                }
                Err(e) => return Err(format!("failed to make veth pair: {e}")),
            }
        }
        Err("failed to find a unique veth name".to_string())
    });
    r.map_err(|e| match e {
        NsError::Gone(s) | NsError::Other(s) => {
            if s.starts_with("failed to Statfs") || s.starts_with("unknown FS magic") {
                format!("failed to open netns {path:?}: {s}")
            } else {
                s
            }
        }
    })
}

/// ADD for container id's interface ifname in the namespace at netns.
pub fn add(
    conf: &Conf,
    store: &Store,
    id: &str,
    ifname: &str,
    netns: &str,
) -> Result<Attached, String> {
    let mut h = Handle::open().map_err(nl)?;
    let (br_index, _) = ensure_bridge(&mut h, conf)?;
    let (host_name, cont_mac) = make_veth(netns, ifname, conf.mtu)?;

    // The host's end: up, accept_ra off, a port of the bridge.
    let host = h
        .link_named(&host_name)
        .map_err(nl)?
        .ok_or_else(|| format!("failed to lookup {host_name:?}: Link not found"))?;
    h.exec(&rtnl::set_up(host.index))
        .map_err(|e| format!("failed to set {host_name:?} up: {e}"))?;
    sysctl(&format!("net/ipv6/conf/{host_name}/accept_ra"), "0");
    h.exec(&set_master(host.index, br_index)).map_err(|e| {
        format!(
            "failed to connect {host_name:?} to bridge {}: {e}",
            conf.bridge
        )
    })?;
    h.exec(&set_port(host.index, IFLA_BRPORT_MODE, true))
        .map_err(|e| format!("failed to setup hairpin mode for {host_name}: {e}"))?;
    h.exec(&set_port(host.index, IFLA_BRPORT_ISOLATED, false))
        .map_err(|e| format!("failed to set isolated on for {host_name}: {e}"))?;

    let address = store.allocate(id, ifname)?;
    let release = |e: String| {
        let _ = store.release(id, ifname);
        e
    };

    // The container's end.
    let (gw, prefix, ifn) = (conf.gateway, conf.prefix, ifname.to_string());
    with_netns(netns, move || {
        sysctl(&format!("net/ipv6/conf/{ifn}/accept_dad"), "0");
        sysctl(&format!("net/ipv4/conf/{ifn}/arp_notify"), "1");
        let mut h = Handle::open().map_err(nl)?;
        let link = h
            .link_named(&ifn)
            .map_err(nl)?
            .ok_or_else(|| format!("failed to lookup {ifn:?}: Link not found"))?;
        let a = IfAddr {
            index: link.index,
            family: AF_INET,
            ip: address.octets().to_vec(),
            prefixlen: prefix,
            ..IfAddr::default()
        };
        h.exec(&rtnl::addr(true, link.index, &a)).map_err(|e| {
            format!("failed to add IP addr {{Version:4 Interface:2 Address:{{IP:{address} Mask:{}}} Gateway:{gw}}} to {ifn:?}: {e}", mask_hex(prefix))
        })?;
        h.exec(&rtnl::set_up(link.index))
            .map_err(|e| format!("failed to set {ifn:?} UP: {e}"))?;
        let r = Route {
            family: AF_INET,
            dst: Some((vec![0, 0, 0, 0], 0)),
            gw: Some(gw.octets().to_vec()),
            oif: link.index,
            ..Route::default()
        };
        h.exec(&rtnl::replace_route(&r)).map_err(|e| {
            format!("failed to add route '{{0.0.0.0 00000000}} via {gw} dev {ifn} metric 0 (Scope: universe, Table: 0)': {e}")
        })
    })
    .map_err(|e| release(e.to_string()))?;

    // isGateway: the gateway's address on the bridge, forwarding on.
    ensure_gateway(&mut h, conf, br_index).map_err(&release)?;
    if fs::read_to_string("/proc/sys/net/ipv4/ip_forward")
        .map(|s| s.trim() != "1")
        .unwrap_or(true)
    {
        fs::write("/proc/sys/net/ipv4/ip_forward", "1")
            .map_err(|e| release(format!("failed to enable forwarding: {e}")))?;
    }

    // ipMasq.
    setup_masq(&conf.network, id, address, prefix).map_err(&release)?;

    // The host's end up before answering.
    let waits = [0, 50, 500, 1000, 1000];
    for (i, wait) in waits.iter().enumerate() {
        std::thread::sleep(Duration::from_millis(*wait));
        let l = h.link_by_index(host.index).map_err(nl).map_err(&release)?;
        if l.oper == OPER_UP {
            break;
        }
        if i == waits.len() - 1 {
            return Err(release(format!(
                "bridge port in error state: {}",
                oper_text(l.oper)
            )));
        }
    }
    let host_mac = rtnl::mac_text(&h.link_by_index(host.index).map_err(nl)?.mac);
    let br_mac = rtnl::mac_text(&h.link_by_index(br_index).map_err(nl)?.mac);
    Ok(Attached {
        bridge: (conf.bridge.clone(), br_mac),
        host: (host_name, host_mac),
        container: (ifname.to_string(), cont_mac, netns.to_string()),
        address,
        prefix,
        gateway: gw,
    })
}

/// netlink.LinkOperState's text.
fn oper_text(o: u8) -> &'static str {
    match o {
        1 => "not-present",
        2 => "down",
        3 => "lower-layer-down",
        4 => "testing",
        5 => "dormant",
        6 => "up",
        _ => "unknown",
    }
}

fn mask_hex(prefix: u8) -> String {
    let m = if prefix == 0 {
        0
    } else {
        u32::MAX << (32 - prefix)
    };
    format!("{m:08x}")
}

/// ensureAddr for the gateway on the bridge, then its hardware address
/// set again (which marks it as set by hand).
fn ensure_gateway(h: &mut Handle, conf: &Conf, br: i32) -> Result<(), String> {
    let want = (conf.gateway.octets().to_vec(), conf.prefix);
    // The plugin looks at the first IPv4 address only: the gateway's, or
    // a different one, which it refuses.
    let first = h
        .addrs(br, AF_INET)
        .map_err(|e| format!("could not get list of IP addresses: {e}"))?
        .into_iter()
        .next();
    let found = match first {
        Some(a) if (a.ip.clone(), a.prefixlen) == want => true,
        Some(_) => {
            return Err(format!(
                "failed to set bridge addr: {:?} already has an IP address different from {}/{}",
                conf.bridge, conf.gateway, conf.prefix
            ));
        }
        None => false,
    };
    if !found {
        let a = IfAddr {
            index: br,
            family: AF_INET,
            ip: want.0,
            prefixlen: want.1,
            ..IfAddr::default()
        };
        match h.exec(&rtnl::addr(true, br, &a)) {
            Ok(()) | Err(Errno(libc::EEXIST)) => {}
            Err(e) => {
                return Err(format!(
                    "failed to set bridge addr: could not add IP address {}/{} to {:?}: {e}",
                    conf.gateway, conf.prefix, conf.bridge
                ));
            }
        }
    }
    let link = h.link_by_index(br).map_err(nl)?;
    let mut mac = link.mac.clone();
    if mac.iter().all(|c| *c == 0) {
        let mut b = [0u8; 6];
        if let Ok(mut f) = fs::File::open("/dev/urandom") {
            let _ = std::io::Read::read_exact(&mut f, &mut b);
        }
        b[0] = (b[0] & 0xfe) | 0x02;
        mac = b.to_vec();
    }
    h.exec(&rtnl::set_mac(br, &mac))
        .map_err(|e| format!("failed to set bridge addr: could not set bridge's mac: {e}"))
}

/// The masquerade chain's name: `CNI-` and the hex SHA-512 of network and
/// container ID, 28 characters (utils.FormatChainName).
pub fn chain_name(network: &str, id: &str) -> String {
    let d = ring::digest::digest(&ring::digest::SHA512, format!("{network}{id}").as_bytes());
    let hex: String = d.as_ref().iter().map(|b| format!("{b:02x}")).collect();
    format!("CNI-{hex}")[..28].to_string()
}

/// The rules' comment (utils.FormatComment, Go's %q).
pub fn comment(network: &str, id: &str) -> String {
    format!("name: {} id: {}", go_quote(network), go_quote(id))
}

fn go_quote(s: &str) -> String {
    let mut out = String::from("\"");
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\t' => out.push_str("\\t"),
            '\r' => out.push_str("\\r"),
            c if (c as u32) < 0x20 || c as u32 == 0x7f => {
                out.push_str(&format!("\\x{:02x}", c as u32))
            }
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

/// iptables (with --wait) on table; Err((exit code, output)).
fn ipt(table: &str, args: &[&str]) -> Result<String, (i32, String)> {
    let out = Command::new("iptables")
        .arg("--wait")
        .args(["-t", table])
        .args(args)
        .output()
        .map_err(|e| (-1, format!("failed to locate iptables: {e}")))?;
    let text = format!(
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    if out.status.success() {
        Ok(text)
    } else {
        Err((out.status.code().unwrap_or(-1), text))
    }
}

fn ipt_err(args: &[&str], e: (i32, String)) -> String {
    format!(
        "running [/usr/sbin/iptables -t nat {} --wait]: exit status {}: {}",
        args.join(" "),
        e.0,
        e.1.trim()
    )
}

fn chains(table: &str) -> Result<Vec<String>, String> {
    let out = ipt(table, &["-S"]).map_err(|e| format!("failed to list chains: {}", e.1.trim()))?;
    Ok(out
        .lines()
        .filter_map(|l| l.strip_prefix("-N ").or_else(|| l.strip_prefix("-P ")))
        .map(|l| l.split(' ').next().unwrap_or("").to_string())
        .collect())
}

/// AppendUnique.
fn append_unique(table: &str, chain: &str, rule: &[&str]) -> Result<(), String> {
    let mut check = vec!["-C", chain];
    check.extend(rule);
    if ipt(table, &check).is_ok() {
        return Ok(());
    }
    let mut add = vec!["-A", chain];
    add.extend(rule);
    ipt(table, &add).map(|_| ()).map_err(|e| ipt_err(&add, e))
}

/// Delete, a rule that is not there being no error.
fn delete_rule(table: &str, chain: &str, rule: &[&str]) -> Result<(), String> {
    let mut check = vec!["-C", chain];
    check.extend(rule);
    if ipt(table, &check).is_err() {
        return Ok(());
    }
    let mut del = vec!["-D", chain];
    del.extend(rule);
    ipt(table, &del).map(|_| ()).map_err(|e| ipt_err(&del, e))
}

/// SetupIPMasq for the container's address.
fn setup_masq(network: &str, id: &str, a: Ipv4Addr, prefix: u8) -> Result<(), String> {
    let chain = chain_name(network, id);
    let comment = comment(network, id);
    if !chains("nat")?.contains(&chain) {
        ipt("nat", &["-N", &chain]).map_err(|e| ipt_err(&["-N", &chain], e))?;
    }
    let net = format!("{a}/{prefix}");
    append_unique(
        "nat",
        &chain,
        &[
            "-d",
            &net,
            "-j",
            "ACCEPT",
            "-m",
            "comment",
            "--comment",
            &comment,
        ],
    )?;
    append_unique(
        "nat",
        &chain,
        &[
            "!",
            "-d",
            "224.0.0.0/4",
            "-j",
            "MASQUERADE",
            "-m",
            "comment",
            "--comment",
            &comment,
        ],
    )?;
    append_unique(
        "nat",
        "POSTROUTING",
        &[
            "-s",
            &a.to_string(),
            "-j",
            &chain,
            "-m",
            "comment",
            "--comment",
            &comment,
        ],
    )
}

/// TeardownIPMasq for the container's address.
fn teardown_masq(network: &str, id: &str, a: Ipv4Addr, prefix: u8) -> Result<(), String> {
    let chain = chain_name(network, id);
    let comment = comment(network, id);
    for src in [a.to_string(), format!("{a}/{prefix}")] {
        delete_rule(
            "nat",
            "POSTROUTING",
            &[
                "-s",
                &src,
                "-j",
                &chain,
                "-m",
                "comment",
                "--comment",
                &comment,
            ],
        )?;
    }
    if chains("nat")?.contains(&chain) {
        ipt("nat", &["-F", &chain]).map_err(|e| ipt_err(&["-F", &chain], e))?;
        ipt("nat", &["-X", &chain]).map_err(|e| ipt_err(&["-X", &chain], e))?;
    }
    Ok(())
}

/// DEL for container id's interface ifname in the namespace at netns ("" for
/// none, as the agent passes a namespace that is gone). cached is the
/// address the cached result holds: its masquerade chain is removed when
/// there is no namespace to read the addresses from.
pub fn del(
    conf: &Conf,
    store: &Store,
    id: &str,
    ifname: &str,
    netns: &str,
    cached: Option<(Ipv4Addr, u8)>,
) -> Result<(), String> {
    let gone = |store: &Store| -> Result<(), String> {
        store.release(id, ifname)?;
        // The plugin stops here and leaves the chain behind.
        match cached {
            Some((a, p)) => teardown_masq(&conf.network, id, a, p),
            None => Ok(()),
        }
    };
    if netns.is_empty() {
        return gone(store);
    }
    let ifn = ifname.to_string();
    let got = with_netns(netns, move || {
        let mut h = Handle::open().map_err(nl)?;
        let Some(link) = h.link_named(&ifn).map_err(nl)? else {
            return Ok(Vec::new());
        };
        let addrs = h
            .addrs(link.index, AF_INET)
            .map_err(|e| format!("failed to get IP addresses for {ifn:?}: {e}"))?;
        h.exec(&rtnl::del_link(link.index))
            .map_err(|e| format!("failed to delete {ifn:?}: {e}"))?;
        Ok(addrs
            .into_iter()
            .filter_map(|a| {
                let ip = Ipv4Addr::new(*a.ip.first()?, *a.ip.get(1)?, *a.ip.get(2)?, *a.ip.get(3)?);
                global_unicast(ip).then_some((ip, a.prefixlen))
            })
            .collect::<Vec<_>>())
    });
    let addrs = match got {
        Ok(a) => a,
        Err(NsError::Gone(_)) => return gone(store),
        Err(NsError::Other(e)) => return Err(e),
    };
    store.release(id, ifname)?;
    let mut errs = Vec::new();
    for (a, p) in addrs {
        if let Err(e) = teardown_masq(&conf.network, id, a, p) {
            errs.push(e);
        }
    }
    if errs.is_empty() {
        Ok(())
    } else {
        Err(errs.join("\n"))
    }
}

/// net.IP.IsGlobalUnicast for IPv4.
fn global_unicast(a: Ipv4Addr) -> bool {
    !(a.is_unspecified()
        || a.is_loopback()
        || a.is_multicast()
        || a.is_broadcast()
        || a.is_link_local())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn chain_names_and_comments_as_the_plugin_writes_them() {
        // From the recordings (node/tests/testdata/cni/first.json).
        assert_eq!(chain_name("armada", "a"), "CNI-93666c897adaa5afd3f07e36");
        assert_eq!(comment("armada", "a"), r#"name: "armada" id: "a""#);
        assert_eq!(chain_name("armada", "a").len(), 28);
    }

    #[test]
    fn veth_names_have_eight_hex_digits() {
        let n = random_veth_name().unwrap();
        assert_eq!(n.len(), 12);
        assert!(n.starts_with("veth") && n[4..].chars().all(|c| c.is_ascii_hexdigit()));
    }

    #[test]
    fn the_veth_message_puts_the_peer_in_the_host_namespace() {
        let m = add_veth("eth0", 1450, "veth01020304", 7);
        let h = m.hex();
        // eth0, veth, the peer's name and the namespace's descriptor.
        assert!(h.contains(&hex(b"eth0\0")));
        assert!(h.contains(&hex(b"veth")));
        assert!(h.contains(&hex(b"veth01020304\0")));
        assert!(h.contains(&format!("08001c00{}", hex(&7u32.to_ne_bytes()))));
    }

    fn hex(b: &[u8]) -> String {
        b.iter().map(|c| format!("{c:02x}")).collect()
    }
}
