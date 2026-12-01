//! The iptables calls the plugins make through go-iptables: the same
//! commands, so the rules read back the same, and the same error texts.

use std::process::Command;

/// iptables (with --wait) on table; Err((exit code, output)).
pub(super) fn ipt(table: &str, args: &[&str]) -> Result<String, (i32, String)> {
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

pub(super) fn ipt_err(table: &str, args: &[&str], e: (i32, String)) -> String {
    format!(
        "running [/usr/sbin/iptables -t {table} {} --wait]: exit status {}: {}",
        args.join(" "),
        e.0,
        e.1.trim()
    )
}

pub(super) fn chains(table: &str) -> Result<Vec<String>, String> {
    let out = ipt(table, &["-S"]).map_err(|e| format!("failed to list chains: {}", e.1.trim()))?;
    Ok(out
        .lines()
        .filter_map(|l| l.strip_prefix("-N ").or_else(|| l.strip_prefix("-P ")))
        .map(|l| l.split(' ').next().unwrap_or("").to_string())
        .collect())
}

/// AppendUnique.
pub(super) fn append_unique(table: &str, chain: &str, rule: &[&str]) -> Result<(), String> {
    let mut check = vec!["-C", chain];
    check.extend(rule);
    if ipt(table, &check).is_ok() {
        return Ok(());
    }
    let mut add = vec!["-A", chain];
    add.extend(rule);
    ipt(table, &add)
        .map(|_| ())
        .map_err(|e| ipt_err(table, &add, e))
}

/// Delete, a rule that is not there being no error.
pub(super) fn delete_rule(table: &str, chain: &str, rule: &[&str]) -> Result<(), String> {
    let mut check = vec!["-C", chain];
    check.extend(rule);
    if ipt(table, &check).is_err() {
        return Ok(());
    }
    let mut del = vec!["-D", chain];
    del.extend(rule);
    ipt(table, &del)
        .map(|_| ())
        .map_err(|e| ipt_err(table, &del, e))
}

/// utils.EnsureChain: a chain created meanwhile (exit status 1) is fine.
pub(super) fn ensure_chain(table: &str, chain: &str) -> Result<(), String> {
    let have =
        chains(table).map_err(|e| format!("failed to check iptables chain existence: {e}"))?;
    if have.iter().any(|c| c == chain) {
        return Ok(());
    }
    match ipt(table, &["-N", chain]) {
        Ok(_) | Err((1, _)) => Ok(()),
        Err(e) => Err(ipt_err(table, &["-N", chain], e)),
    }
}

/// utils.InsertUnique: the rule, unless it is there already, appended or
/// (prepend) first.
pub(super) fn insert_unique(
    table: &str,
    chain: &str,
    prepend: bool,
    rule: &[&str],
) -> Result<(), String> {
    let mut check = vec!["-C", chain];
    check.extend(rule);
    match ipt(table, &check) {
        Ok(_) => return Ok(()),
        Err((1, _)) => {}
        Err(e) => return Err(ipt_err(table, &check, e)),
    }
    let mut add = if prepend {
        vec!["-I", chain, "1"]
    } else {
        vec!["-A", chain]
    };
    add.extend(rule);
    ipt(table, &add)
        .map(|_| ())
        .map_err(|e| ipt_err(table, &add, e))
}
