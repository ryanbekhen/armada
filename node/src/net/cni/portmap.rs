//! The portmap plugin's work (cni-plugins 1.10.0, ADR 0058 step 3) for the
//! configuration the agent writes (`{"type":"portmap","snat":true}` with
//! the `portMappings` capability): its iptables backend in the nat table,
//! with the default mark bit (13) and no conditions.
//!
//! - `CNI-HOSTPORT-SETMARK` marks a connection for masquerade, and
//!   `CNI-HOSTPORT-MASQ` (jumped to first from POSTROUTING) masquerades
//!   what is marked.
//! - `CNI-HOSTPORT-DNAT` is jumped to from PREROUTING and OUTPUT for local
//!   destinations; it jumps to the container's own chain
//!   `CNI-DN-<hash>` for the container's host ports.
//! - The container's chain marks hairpin and localhost connections and
//!   DNATs the host port to the container's address.
//! - `route_localnet` on the interface the container is reached through,
//!   so localhost reaches the host port.
//!
//! DEL removes the container's chain and the jumps to it; the shared
//! chains stay. The plugin also deletes UDP conntrack entries of the host
//! ports and works on ip6tables for IPv6 addresses; the agent publishes
//! TCP on IPv4 only, so nothing here needs either.

use std::net::{IpAddr, Ipv4Addr};

use super::bridge::hashed_name;
use super::ipt::{chains, ensure_chain, insert_unique, ipt, ipt_err};
use crate::net::rtnl::Handle;

const DNAT_CHAIN: &str = "CNI-HOSTPORT-DNAT";
const SETMARK_CHAIN: &str = "CNI-HOSTPORT-SETMARK";
const MASQ_CHAIN: &str = "CNI-HOSTPORT-MASQ";
const OLD_SNAT_CHAIN: &str = "CNI-HOSTPORT-SNAT";
/// 1 << DefaultMarkBit (13), as `%#x/%#x`.
const MARK: &str = "0x2000/0x2000";

/// A published port, as the agent passes it in `portMappings` (always
/// TCP).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Mapping {
    /// The address the port is published on; empty or unspecified means
    /// every local address.
    pub host_ip: String,
    pub host_port: u16,
    pub container_port: u16,
}

/// A chain and the rules that jump to it, as the plugin's `chain`.
struct Chain {
    name: String,
    entry_chains: &'static [&'static str],
    entry_rules: Vec<Vec<String>>,
    rules: Vec<Vec<String>>,
    prepend_entry: bool,
}

fn strs(v: &[String]) -> Vec<&str> {
    v.iter().map(String::as_str).collect()
}

fn words(w: &[&str]) -> Vec<String> {
    w.iter().map(|s| s.to_string()).collect()
}

impl Chain {
    fn setup(&self) -> Result<(), String> {
        ensure_chain("nat", &self.name)?;
        for r in &self.rules {
            insert_unique("nat", &self.name, false, &strs(r))?;
        }
        for ec in self.entry_chains {
            for r in &self.entry_rules {
                let mut r = strs(r);
                r.extend(["-j", &self.name]);
                insert_unique("nat", ec, self.prepend_entry, &r)?;
            }
        }
        Ok(())
    }

    /// The chain, its rules, and every rule jumping to it gone; nothing to
    /// do when it is not there.
    fn teardown(&self) -> Result<(), String> {
        if let Ok(have) = chains("nat")
            && !have.contains(&self.name)
        {
            return Ok(());
        }
        for ec in self.entry_chains {
            for r in &self.entry_rules {
                let mut r = strs(r);
                r.extend(["-j", &self.name]);
                let mut del = vec!["-D", ec];
                del.extend(r);
                let _ = ipt("nat", &del);
            }
        }
        if clear_and_delete(&self.name).is_ok() {
            return Ok(());
        }
        // A jump the entry rules did not name (DEL never knows them): every
        // rule of an entry chain ending in a jump to this chain goes.
        let jump = format!("-j {}", self.name);
        for ec in self.entry_chains {
            let Ok(listed) = ipt("nat", &["-S", ec]) else {
                continue;
            };
            for line in listed.lines().skip(1) {
                if !line.ends_with(&jump) {
                    continue;
                }
                let parts = shell_words(line)
                    .map_err(|e| format!("error parsing iptables rule: {line}: {e}"))?;
                let rule: Vec<&str> = parts.iter().skip(2).map(String::as_str).collect();
                delete_referring(ec, &rule)?;
            }
        }
        clear_and_delete(&self.name)
    }
}

/// ClearAndDeleteChain: flushed, then deleted; a chain not there is no
/// error.
fn clear_and_delete(chain: &str) -> Result<(), String> {
    if !chains("nat")?.iter().any(|c| c == chain) {
        return Ok(());
    }
    ipt("nat", &["-F", chain]).map_err(|e| ipt_err("nat", &["-F", chain], e))?;
    ipt("nat", &["-X", chain])
        .map(|_| ())
        .map_err(|e| ipt_err("nat", &["-X", chain], e))
}

/// utils.DeleteRule: a rule (or chain) already gone is no error.
fn delete_referring(chain: &str, rule: &[&str]) -> Result<(), String> {
    let mut del = vec!["-D", chain];
    del.extend(rule);
    match ipt("nat", &del) {
        Ok(_) => Ok(()),
        Err((1 | 2, _)) => Ok(()),
        Err(e) => Err(format!(
            "Failed to delete referring rule nat {chain}: {}",
            ipt_err("nat", &del, e)
        )),
    }
}

/// The words of a rule as `iptables -S` prints it (go-shellwords for
/// what iptables quotes: double quotes with backslash escapes).
fn shell_words(line: &str) -> Result<Vec<String>, String> {
    let mut out = Vec::new();
    let mut cur = String::new();
    let mut started = false;
    let mut chars = line.chars();
    while let Some(c) = chars.next() {
        match c {
            ' ' | '\t' => {
                if started {
                    out.push(std::mem::take(&mut cur));
                    started = false;
                }
            }
            '\\' => {
                started = true;
                cur.push(chars.next().ok_or("invalid command line string")?);
            }
            '"' => {
                started = true;
                loop {
                    match chars.next() {
                        None => return Err("invalid command line string".into()),
                        Some('"') => break,
                        Some('\\') => match chars.next() {
                            Some(n @ ('"' | '\\' | '$' | '`')) => cur.push(n),
                            Some(n) => {
                                cur.push('\\');
                                cur.push(n);
                            }
                            None => return Err("invalid command line string".into()),
                        },
                        Some(n) => cur.push(n),
                    }
                }
            }
            '\'' => {
                started = true;
                loop {
                    match chars.next() {
                        None => return Err("invalid command line string".into()),
                        Some('\'') => break,
                        Some(n) => cur.push(n),
                    }
                }
            }
            c => {
                started = true;
                cur.push(c);
            }
        }
    }
    if started {
        out.push(cur);
    }
    Ok(out)
}

/// The container's chain: `CNI-DN-` and the hex SHA-512 of network and
/// id, 28 characters.
pub fn dnat_chain_name(network: &str, id: &str) -> String {
    hashed_name("CNI-DN-", network, id)
}

/// The plugin's earlier per-container SNAT chain, torn down on DEL.
fn old_snat_chain_name(network: &str, id: &str) -> String {
    hashed_name("CNI-SN-", network, id)
}

/// trimComment: at most 255 bytes.
fn trim_comment(v: String) -> String {
    if v.len() <= 255 {
        return v;
    }
    let mut end = 253;
    while !v.is_char_boundary(end) {
        end -= 1;
    }
    format!("{}...", &v[..end])
}

fn setmark_chain() -> Chain {
    Chain {
        name: SETMARK_CHAIN.into(),
        entry_chains: &[],
        entry_rules: vec![],
        rules: vec![words(&[
            "-m",
            "comment",
            "--comment",
            "CNI portfwd masquerade mark",
            "-j",
            "MARK",
            "--set-xmark",
            MARK,
        ])],
        prepend_entry: false,
    }
}

fn masq_chain() -> Chain {
    Chain {
        name: MASQ_CHAIN.into(),
        entry_chains: &["POSTROUTING"],
        entry_rules: vec![words(&[
            "-m",
            "comment",
            "--comment",
            "CNI portfwd requiring masquerade",
        ])],
        rules: vec![words(&["-m", "mark", "--mark", MARK, "-j", "MASQUERADE"])],
        prepend_entry: true,
    }
}

fn toplevel_chain() -> Chain {
    Chain {
        name: DNAT_CHAIN.into(),
        entry_chains: &["PREROUTING", "OUTPUT"],
        entry_rules: vec![words(&["-m", "addrtype", "--dst-type", "LOCAL"])],
        rules: vec![],
        prepend_entry: false,
    }
}

/// genDnatChain with fillDnatRules for the container at addr/prefix.
fn dnat_chain(network: &str, id: &str, addr: Ipv4Addr, prefix: u8, maps: &[Mapping]) -> Chain {
    let comment = trim_comment(format!(r#"dnat name: "{network}" id: "{id}""#));
    // Every mapping is TCP: one protocol, its host ports 15 to a rule.
    let ports: Vec<String> = maps.iter().map(|m| m.host_port.to_string()).collect();
    let entry_rules = ports
        .chunks(15)
        .map(|c| {
            words(&[
                "-m",
                "comment",
                "--comment",
                &comment,
                "-m",
                "multiport",
                "-p",
                "tcp",
                "--destination-ports",
                &c.join(","),
            ])
        })
        .collect();
    let masq = format!("{addr}/{prefix}");
    let mut rules = Vec::new();
    for m in maps {
        let mut base = words(&["-p", "tcp", "--dport", &m.host_port.to_string()]);
        if !m.host_ip.is_empty() {
            match m.host_ip.parse::<IpAddr>() {
                // Another family's address (or none Go would parse): not
                // this container's mapping.
                Ok(IpAddr::V4(ip)) => {
                    if !ip.is_unspecified() {
                        base.extend(words(&["-d", &m.host_ip]));
                    }
                }
                _ => continue,
            }
        }
        let mut hairpin = base.clone();
        hairpin.extend(words(&["-s", &masq, "-j", SETMARK_CHAIN]));
        rules.push(hairpin);
        let mut local = base.clone();
        local.extend(words(&["-s", "127.0.0.1", "-j", SETMARK_CHAIN]));
        rules.push(local);
        let mut dnat = base;
        dnat.extend(words(&[
            "-j",
            "DNAT",
            "--to-destination",
            &format!("{addr}:{}", m.container_port),
        ]));
        rules.push(dnat);
    }
    Chain {
        name: dnat_chain_name(network, id),
        entry_chains: &[DNAT_CHAIN],
        entry_rules,
        rules,
        prepend_entry: false,
    }
}

/// parseConfig's checks of the mappings.
fn check(maps: &[Mapping]) -> Result<(), String> {
    for m in maps {
        if m.container_port == 0 {
            return Err("failed to parse config: Invalid container port number: 0".into());
        }
        if m.host_port == 0 {
            return Err("failed to parse config: Invalid host port number: 0".into());
        }
    }
    Ok(())
}

/// ADD for the container at addr/prefix (the bridge's result) with its
/// published ports; none: nothing to do.
pub fn add(
    network: &str,
    id: &str,
    addr: Ipv4Addr,
    prefix: u8,
    maps: &[Mapping],
) -> Result<(), String> {
    check(maps)?;
    if maps.is_empty() {
        return Ok(());
    }
    setmark_chain()
        .setup()
        .map_err(|e| format!("unable to create chain {SETMARK_CHAIN}: {e}"))?;
    // The plugin names the mark chain in this error too.
    masq_chain()
        .setup()
        .map_err(|e| format!("unable to create chain {SETMARK_CHAIN}: {e}"))?;
    toplevel_chain()
        .setup()
        .map_err(|e| format!("failed to create top-level DNAT chain: {e}"))?;
    dnat_chain(network, id, addr, prefix, maps)
        .setup()
        .map_err(|e| format!("unable to setup DNAT: {e}"))?;
    if let Some(ifname) = routable_host_if(addr) {
        let key = format!("/proc/sys/net/ipv4/conf/{ifname}/route_localnet");
        std::fs::write(&key, "1")
            .map_err(|e| format!("unable to enable route_localnet: open {key}: {e}"))?;
    }
    Ok(())
}

/// getRoutableHostIF: the interface of the first route to addr, None when
/// there is none.
fn routable_host_if(addr: Ipv4Addr) -> Option<String> {
    let mut h = Handle::open().ok()?;
    let routes = h.route_get(&addr.octets()).ok()?;
    routes
        .iter()
        .find_map(|r| h.link_by_index(r.oif).ok().map(|l| l.name))
}

/// DEL with the mappings the container was published with (the agent
/// passes them again); none: nothing to do.
pub fn del(network: &str, id: &str, maps: &[Mapping]) -> Result<(), String> {
    check(maps)?;
    if maps.is_empty() {
        return Ok(());
    }
    if let Err(e) = chains("nat") {
        return Err(format!(
            "neither iptables nor ip6tables is usable, (iptables) {e}"
        ));
    }
    // DEL's chain has no entry rules: the jumps to it are found by listing.
    Chain {
        name: dnat_chain_name(network, id),
        entry_chains: &[DNAT_CHAIN],
        entry_rules: vec![],
        rules: vec![],
        prepend_entry: false,
    }
    .teardown()
    .map_err(|e| format!("could not teardown ipv4 dnat: {e}"))?;
    let _ = Chain {
        name: old_snat_chain_name(network, id),
        entry_chains: &[OLD_SNAT_CHAIN],
        entry_rules: vec![],
        rules: vec![],
        prepend_entry: false,
    }
    .teardown();
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn chain_names_as_the_plugin_writes_them() {
        // From the host-port recording: the container p of network armada.
        assert_eq!(
            dnat_chain_name("armada", "p"),
            "CNI-DN-2ff8e74fd23b22c453faa"
        );
        assert_eq!(dnat_chain_name("armada", "p").len(), 28);
        assert!(old_snat_chain_name("armada", "p").starts_with("CNI-SN-2ff8e74fd23b22c4"));
    }

    #[test]
    fn rules_as_the_plugin_writes_them() {
        let m = |ip: &str, hp| Mapping {
            host_ip: ip.into(),
            host_port: hp,
            container_port: 80,
        };
        let c = dnat_chain(
            "armada",
            "p",
            "10.121.0.2".parse().unwrap(),
            24,
            &[
                m("10.99.0.1", 8080),
                m("", 8081),
                m("0.0.0.0", 8082),
                m("::1", 8083),
            ],
        );
        let rules: Vec<String> = c.rules.iter().map(|r| r.join(" ")).collect();
        assert_eq!(
            rules,
            [
                "-p tcp --dport 8080 -d 10.99.0.1 -s 10.121.0.2/24 -j CNI-HOSTPORT-SETMARK",
                "-p tcp --dport 8080 -d 10.99.0.1 -s 127.0.0.1 -j CNI-HOSTPORT-SETMARK",
                "-p tcp --dport 8080 -d 10.99.0.1 -j DNAT --to-destination 10.121.0.2:80",
                "-p tcp --dport 8081 -s 10.121.0.2/24 -j CNI-HOSTPORT-SETMARK",
                "-p tcp --dport 8081 -s 127.0.0.1 -j CNI-HOSTPORT-SETMARK",
                "-p tcp --dport 8081 -j DNAT --to-destination 10.121.0.2:80",
                "-p tcp --dport 8082 -s 10.121.0.2/24 -j CNI-HOSTPORT-SETMARK",
                "-p tcp --dport 8082 -s 127.0.0.1 -j CNI-HOSTPORT-SETMARK",
                "-p tcp --dport 8082 -j DNAT --to-destination 10.121.0.2:80",
            ]
        );
        assert_eq!(
            c.entry_rules
                .iter()
                .map(|r| r.join(" "))
                .collect::<Vec<_>>(),
            [
                r#"-m comment --comment dnat name: "armada" id: "p" -m multiport -p tcp --destination-ports 8080,8081,8082,8083"#
            ]
        );
        // Sixteen ports: two entry rules.
        let many: Vec<Mapping> = (1..=16).map(|p| m("", p)).collect();
        let c = dnat_chain("armada", "p", "10.121.0.2".parse().unwrap(), 24, &many);
        assert_eq!(c.entry_rules.len(), 2);
        assert!(c.entry_rules[1].last().unwrap() == "16");
    }

    #[test]
    fn ports_are_checked_first() {
        let m = Mapping {
            host_ip: String::new(),
            host_port: 0,
            container_port: 80,
        };
        assert_eq!(
            del("armada", "p", &[m]),
            Err("failed to parse config: Invalid host port number: 0".into())
        );
    }

    #[test]
    fn rules_read_back_into_words() {
        assert_eq!(
            shell_words(
                r#"-A CNI-HOSTPORT-DNAT -p tcp -m comment --comment "dnat name: \"armada\" id: \"p\"" -m multiport --dports 8080 -j CNI-DN-2ff8e74fd23b22c453faa"#
            )
            .unwrap(),
            [
                "-A",
                "CNI-HOSTPORT-DNAT",
                "-p",
                "tcp",
                "-m",
                "comment",
                "--comment",
                r#"dnat name: "armada" id: "p""#,
                "-m",
                "multiport",
                "--dports",
                "8080",
                "-j",
                "CNI-DN-2ff8e74fd23b22c453faa",
            ]
        );
        assert!(shell_words(r#"-A X "open"#).is_err());
    }

    #[test]
    fn long_comments_are_cut() {
        let long = "x".repeat(300);
        let c = trim_comment(long);
        assert_eq!(c.len(), 256);
        assert!(c.ends_with("..."));
    }
}
