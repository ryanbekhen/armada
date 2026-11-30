//! The firewall plugin's work (cni-plugins 1.10.0, ADR 0058 step 3) for
//! the configuration the agent writes (`{"type":"firewall"}`: no backend
//! named, the zone `trusted`, the admin chain `CNI-ADMIN`, no ingress
//! policy). Each call picks the backend as the plugin does: firewalld when
//! it owns its name on the system bus, else iptables.
//!
//! - iptables: `CNI-FORWARD` (jumped to first from FORWARD) and
//!   `CNI-ADMIN` (jumped to first from `CNI-FORWARD`) in the filter table,
//!   and per address `-d IP/32 -m conntrack --ctstate RELATED,ESTABLISHED
//!   -j ACCEPT` and `-s IP/32 -j ACCEPT`; DEL removes only those two, the
//!   chains stay.
//! - firewalld: the address joins (`addSource`) or leaves (`removeSource`)
//!   the zone over D-Bus (`dbus.rs`), an address already in it being no
//!   error, and DEL's failures ignored.
//!
//! The plugin also opens ip6tables and fails where it cannot; containers
//! have IPv4 addresses only, so nothing here needs it.

use std::net::Ipv4Addr;

use super::dbus;
use super::ipt::{append_unique, chains, delete_rule, ipt, ipt_err};

pub const ZONE: &str = "trusted";
const FORWARD_CHAIN: &str = "CNI-FORWARD";
const ADMIN_CHAIN: &str = "CNI-ADMIN";

const FIREWALLD: &str = "org.fedoraproject.FirewallD1";
const FIREWALLD_PATH: &str = "/org/fedoraproject/FirewallD1";
const FIREWALLD_ZONE: &str = "org.fedoraproject.FirewallD1.zone";
const ZONE_ALREADY_SET: &str = "ZONE_ALREADY_SET";

/// The firewalld connection when firewalld runs (owns its bus name).
fn firewalld() -> Option<dbus::Conn> {
    firewalld_on(dbus::Conn::system().ok()?)
}

fn firewalld_on(mut c: dbus::Conn) -> Option<dbus::Conn> {
    c.call(
        "org.freedesktop.DBus",
        "/org/freedesktop/DBus",
        "org.freedesktop.DBus",
        "GetNameOwner",
        &[FIREWALLD],
    )
    .ok()?;
    Some(c)
}

/// ADD for the container's addresses.
pub fn add(addrs: &[Ipv4Addr]) -> Result<(), String> {
    match firewalld() {
        Some(mut c) => add_firewalld(&mut c, addrs),
        None => add_iptables(addrs),
    }
}

/// DEL for the addresses the cached result holds (none: nothing to do).
/// Only the cached result's: once a DEL removed it, the address may be
/// another container's, whose rules a second DEL must leave alone.
pub fn del(addrs: &[Ipv4Addr]) -> Result<(), String> {
    match firewalld() {
        Some(mut c) => {
            del_firewalld(&mut c, addrs);
            Ok(())
        }
        None => {
            del_iptables(addrs);
            Ok(())
        }
    }
}

fn add_firewalld(c: &mut dbus::Conn, addrs: &[Ipv4Addr]) -> Result<(), String> {
    for a in addrs {
        let ip = format!("{a}/32");
        match c.call(
            FIREWALLD,
            FIREWALLD_PATH,
            FIREWALLD_ZONE,
            "addSource",
            &[ZONE, &ip],
        ) {
            Ok(_) => {}
            Err(e) if e.to_string().contains(ZONE_ALREADY_SET) => {}
            Err(e) => {
                return Err(format!(
                    "failed to add the address {ip} to {ZONE} zone: {e}"
                ));
            }
        }
    }
    Ok(())
}

fn del_firewalld(c: &mut dbus::Conn, addrs: &[Ipv4Addr]) {
    for a in addrs {
        let ip = format!("{a}/32");
        // The plugin ignores every failure here, the connection's too.
        let _ = c.call(
            FIREWALLD,
            FIREWALLD_PATH,
            FIREWALLD_ZONE,
            "removeSource",
            &[ZONE, &ip],
        );
    }
}

fn rules(a: Ipv4Addr) -> [Vec<String>; 2] {
    let ip = format!("{a}/32");
    [
        [
            "-d",
            &ip,
            "-m",
            "conntrack",
            "--ctstate",
            "RELATED,ESTABLISHED",
            "-j",
            "ACCEPT",
        ]
        .map(String::from)
        .to_vec(),
        ["-s", &ip, "-j", "ACCEPT"].map(String::from).to_vec(),
    ]
}

fn strs(v: &[String]) -> Vec<&str> {
    v.iter().map(String::as_str).collect()
}

/// utils.EnsureChain: a chain created meanwhile (exit status 1) is fine.
fn ensure_chain(chain: &str) -> Result<(), String> {
    let have =
        chains("filter").map_err(|e| format!("failed to check iptables chain existence: {e}"))?;
    if have.iter().any(|c| c == chain) {
        return Ok(());
    }
    match ipt("filter", &["-N", chain]) {
        Ok(_) | Err((1, _)) => Ok(()),
        Err(e) => Err(ipt_err("filter", &["-N", chain], e)),
    }
}

/// The rule first in chain unless it is there already.
fn ensure_first(chain: &str, rule: &[&str]) -> Result<(), String> {
    let mut check = vec!["-C", chain];
    check.extend(rule);
    match ipt("filter", &check) {
        Ok(_) => return Ok(()),
        Err((1, _)) => {}
        Err(e) => return Err(ipt_err("filter", &check, e)),
    }
    let mut ins = vec!["-I", chain, "1"];
    ins.extend(rule);
    ipt("filter", &ins)
        .map(|_| ())
        .map_err(|e| ipt_err("filter", &ins, e))
}

fn add_iptables(addrs: &[Ipv4Addr]) -> Result<(), String> {
    if addrs.is_empty() {
        return Ok(());
    }
    ensure_chain(FORWARD_CHAIN)?;
    ensure_chain(ADMIN_CHAIN)?;
    ensure_first(
        "FORWARD",
        &[
            "-m",
            "comment",
            "--comment",
            "CNI firewall plugin rules",
            "-j",
            FORWARD_CHAIN,
        ],
    )?;
    ensure_first(
        FORWARD_CHAIN,
        &[
            "-m",
            "comment",
            "--comment",
            "CNI firewall plugin admin overrides",
            "-j",
            ADMIN_CHAIN,
        ],
    )?;
    let all: Vec<Vec<String>> = addrs.iter().flat_map(|a| rules(*a)).collect();
    for r in &all {
        if let Err(e) = append_unique("filter", FORWARD_CHAIN, &strs(r)) {
            // As the plugin: every rule of this ADD out again.
            for r in &all {
                let _ = delete_rule("filter", FORWARD_CHAIN, &strs(r));
            }
            return Err(e);
        }
    }
    Ok(())
}

fn del_iptables(addrs: &[Ipv4Addr]) {
    for a in addrs {
        for r in rules(*a) {
            let _ = delete_rule("filter", FORWARD_CHAIN, &strs(&r));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::super::dbus::fake::{Answer, serve};
    use super::*;

    #[test]
    fn firewalld_gets_the_addresses_in_the_trusted_zone() {
        let dir = std::env::temp_dir().join(format!("armada-fwd-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let sock = dir.join("bus");
        let server = serve(sock.clone(), |(member, args)| {
            match (member.as_str(), args.get(1).map_or("", String::as_str)) {
                ("GetNameOwner", _) => Answer::Str(":1.7".into()),
                ("addSource", "10.121.0.3/32") => Answer::Error(
                    "org.fedoraproject.FirewallD1.Exception".into(),
                    "ZONE_ALREADY_SET: '10.121.0.3/32' already bound to 'trusted'".into(),
                ),
                ("addSource", "10.121.0.4/32") => Answer::Error(
                    "org.fedoraproject.FirewallD1.Exception".into(),
                    "INVALID_ZONE: trusted".into(),
                ),
                ("removeSource", _) => Answer::Error(
                    "org.fedoraproject.FirewallD1.Exception".into(),
                    "UNKNOWN_SOURCE".into(),
                ),
                _ => Answer::Str("trusted".into()),
            }
        });
        let mut c = firewalld_on(dbus::Conn::open(sock.to_str().unwrap()).unwrap()).unwrap();
        let a = |s: &str| s.parse::<Ipv4Addr>().unwrap();
        assert_eq!(
            add_firewalld(&mut c, &[a("10.121.0.2"), a("10.121.0.3")]),
            Ok(())
        );
        assert_eq!(
            add_firewalld(&mut c, &[a("10.121.0.4")]),
            Err(
                "failed to add the address 10.121.0.4/32 to trusted zone: INVALID_ZONE: trusted"
                    .into()
            )
        );
        del_firewalld(&mut c, &[a("10.121.0.2")]);
        drop(c);
        let calls = server.join().unwrap();
        let seen: Vec<String> = calls
            .iter()
            .map(|(m, args)| format!("{m} {}", args.join(" ")))
            .collect();
        assert_eq!(
            seen,
            [
                "GetNameOwner org.fedoraproject.FirewallD1",
                "addSource trusted 10.121.0.2/32",
                "addSource trusted 10.121.0.3/32",
                "addSource trusted 10.121.0.4/32",
                "removeSource trusted 10.121.0.2/32",
            ]
        );
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn rules_as_the_plugin_writes_them() {
        let [a, b] = rules("10.121.0.2".parse().unwrap());
        assert_eq!(
            a.join(" "),
            "-d 10.121.0.2/32 -m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT"
        );
        assert_eq!(b.join(" "), "-s 10.121.0.2/32 -j ACCEPT");
    }
}
