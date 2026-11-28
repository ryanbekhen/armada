# 0058. The container network in Armada's own code

- Status: Proposed
- Date: 2026-11-28

## Context

Every app container joins the node's network through a CNI plugin chain
(`agent/src/supervisor/cni.rs`): `bridge` (the node's bridge `armada0`, a
veth pair, the container's address, routes, MTU, hairpin, masquerade)
with `host-local` addresses (files on tmpfs under `/run/armada/cni/ipam`),
`portmap`, `firewall`, and `loopback`. The agent runs them as libcni v1.3
runs them: the same input, environment, and cache files under
`<cni>/cache/results`, so a container an earlier release attached is
released from its cache like any other.

The plugins are the official release (`cni-plugins` 1.10.0 in
`pack/lock.json`), five static Go programs of 5 to 9 MB each, 32 MB of
the runtime pack. Once etcd leaves (ADR 0057) they are most of it. Each
carries its own Go runtime, netlink, and iptables libraries, and the
advisories `armada-pack outdated` reports for their Go modules and Go
release are Armada's to wait out. Every container start and removal
executes four or five of them in turn.

What the chain does is small, and Armada already does most of it in its
own code for the cluster network (`node/src/net`: netlink encoded by hand,
iptables chains, nftables). `portmap` only acts when a replica publishes a
host port, which no cluster with a cluster network does (ADR 0025): there
it is executed for every container and changes nothing.

## Decision

`armada-node` does the container network itself, in Rust, in process,
behaving exactly as the plugin chain does, then the plugins leave the
pack.

### Exactly what the plugins do

For a container's `ADD`, `DEL`, and the state they leave, the new code
produces what the chain produces today:

- **loopback:** `lo` up in the container's namespace.
- **host-local:** the same allocation order and the same files (one file
  per address holding the container ID and interface, `last_reserved_ip.0`,
  the lock file) in the same directory, so addresses the plugin gave are
  kept and released by the new code, and the other way round.
- **bridge:** `armada0` with its fixed MAC (`bridge_mac`), `isGateway`,
  `hairpinMode`, the MTU, the veth pair named as the plugin names it, the
  container's `eth0` address and default route, and `ipMasq`'s
  `CNI-<hash>` NAT chain, with the hash computed as the plugin computes
  it.
- **firewall:** the `CNI-FORWARD` chains and rules the plugin installs.
- **portmap:** the `CNI-HOSTPORT-*` and `CNI-DN-<hash>` chains, only for a
  replica with a host port; otherwise nothing runs.
- **The cache:** the same libcni cache file per container, so a container
  attached by the plugins is released by the new code, and one attached by
  the new code is released by an older release's agent (a rollback of the
  agent before the plugins left the pack).

Names, hashes, file formats, and the order of operations are behaviour:
they are fixed by recordings, as etcd's behaviour fixes armada-kv's
(ADR 0057).

### Steps

1. Record the plugins: run the pinned chain in a network namespace for a
   set of cases (first container, many, an address reused, a host port,
   removals in every order, a container whose namespace is already gone),
   and record the links, addresses, routes, iptables rules, IPAM files,
   and cache files each step leaves. These recordings are goldens.
2. `loopback` and `host-local` in `armada-node` (`node/src/net/cni`),
   replayed against the recordings.
3. `bridge`, then `firewall` and `portmap`, the same way.
4. The agent calls `armada-node`'s code instead of executing the chain,
   behind a setting, then by default; mixed tests: attached by the
   plugins, released by the new code, and the reverse.
5. The end-to-end test on real machines and the upgrade under load; then
   the plugins leave `pack/lock.json`, `THIRD_PARTY_NOTICES.md`, and the
   release archives' licenses.

Releases in between carry both, so a node can go back to the plugins
until the release that drops them.

## Consequences

- The runtime pack loses 32 MB and its last Go programs; their advisories
  stop reaching Armada.
- A container start and removal execute no plugin programs.
- Armada owns the container network's correctness; the recordings of the
  plugins are its test.
- No change to what users see: addresses, names, rules, and files stay
  the same.

## Risks

- A bug leaves new containers without a network or leaks addresses or
  rules. The recordings, the mixed tests, and the end-to-end and upgrade
  tests must pass before the new code is the default, and the plugins
  stay in the pack until a release after that.
- iptables behaves differently between its legacy and nftables back ends;
  the new code uses the host's `iptables` program as the plugins do, so
  the back end the host chose stays in use.
