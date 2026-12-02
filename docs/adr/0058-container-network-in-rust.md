# 0058. The container network in Armada's own code

- Status: Accepted (done)
- Date: 2026-11-28; accepted 2026-11-30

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
the runtime pack. With etcd gone (ADR 0057) they are most of it. Each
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
- **firewall:** the `CNI-FORWARD` chains and rules the plugin installs,
  or, where firewalld runs, the address in firewalld's `trusted` zone.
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
   Done: `scripts/cni-record.sh` runs each case of
   `agent/src/supervisor/cni_record.rs` as root in a network and mount
   namespace of its own (a tmpfs on `/run`), through the agent's own
   `cni::Network` with the plugins of `pack/lock.json`, and writes
   `node/tests/testdata/cni/<case>.json`: after every step the host's and
   each container's namespace (`node/src/net/cni/snapshot.rs`: interfaces
   with their bridge port settings, addresses, routes, the sysctls the
   network sets, iptables rules, nftables tables, read with Armada's own
   netlink code) and the IPAM and cache files. veth names and hardware
   addresses, which the plugins pick at random, are named after their
   container, so recording again gives the same files; `meta.json` names
   the plugins, kernel, and iptables they were recorded with.
2. `loopback` and `host-local` in `armada-node` (`node/src/net/cni`),
   replayed against the recordings. Done: `hostlocal.rs` gives and
   releases addresses with the plugin's files, modes (under the same
   umask), allocation order, wrap-around, and error texts, and
   `loopback.rs` brings `lo` up and down in a container's namespace;
   `node/tests/cni.rs` replays every recorded setup and teardown through
   `hostlocal::Store` and compares the address or error and every IPAM
   file after each step (no root), and, as root in a network namespace of
   its own, checks `lo` as every recording holds it. The agent still runs
   the plugins.
3. `bridge`, then `firewall` and `portmap`, the same way. `bridge` done:
   `bridge.rs` makes the veth pair from the container's namespace
   (`veth` and 8 random hex digits on the host), sets the port's hairpin
   and isolation, `accept_ra`, `accept_dad`, `arp_notify`, the address and
   default route, the gateway on the bridge, IPv4 forwarding, and the
   `CNI-<hash>` masquerade chain (SHA-512 of network and container ID, 28
   characters) with the plugin's iptables commands; `node/tests/cni.rs`
   replays every recording through bridge, loopback, and host-local as
   root, each case in a network namespace of its own, and compares the
   host's and every container's namespace and the cached result after
   each step.
   One difference from the plugin, on purpose: when a container's
   namespace is gone before its release, the plugin releases the address
   but leaves the masquerade chain behind for good; `bridge::del` removes
   the chain of the address the cached result holds. `firewall` done:
   `firewall.rs` picks the backend per call as the plugin does. Without
   firewalld it ensures `CNI-FORWARD` and `CNI-ADMIN`, each jumped to
   first (from FORWARD, and from `CNI-FORWARD`), and appends the
   address's two rules; DEL removes those rules and leaves the chains.
   Where firewalld owns its name on the system bus, it adds the address to
   the `trusted` zone (`addSource`, an address already there being no
   error) and removes it on DEL (`removeSource`, failures ignored), over
   `dbus.rs`, a D-Bus client written for this (EXTERNAL authentication,
   method calls with string arguments, no crate). DEL takes only the
   cached result's addresses: a second DEL has none, so it never touches
   the address another container holds by then. The replay compares the
   filter table too; `firewalld_like_the_plugin` runs the pinned plugin and
   the new code through the same steps against firewalld on a lab
   machine, comparing the zone's sources, the filter table, and the error
   texts. `portmap` done: `portmap.rs` ensures `CNI-HOSTPORT-SETMARK`
   (marking with bit 13), `CNI-HOSTPORT-MASQ` (jumped to first from
   POSTROUTING, masquerading what is marked), and `CNI-HOSTPORT-DNAT`
   (jumped to from PREROUTING and OUTPUT for local destinations), then the
   container's `CNI-DN-<hash>` chain (the hairpin and localhost marks and
   the DNAT to the container, its host ports 15 to an entry rule), and sets
   `route_localnet` on the interface the container is reached through.
   DEL finds the jumps to the container's chain by listing
   `CNI-HOSTPORT-DNAT`, as the plugin does, and removes them and the
   chain; the shared chains stay. The plugin's UDP conntrack cleanup and
   its ip6tables side are left out: the agent publishes TCP on IPv4 only.
   The replay runs bridge, portmap, firewall, loopback, and host-local in
   the agent's order and compares the whole NAT table and every sysctl.
4. The agent calls `armada-node`'s code instead of executing the chain,
   behind a setting, then by default; mixed tests: attached by the
   plugins, released by the new code, and the reverse. The setting is
   done: with agent.json's `containerNetwork` set to `armada` (default
   `plugins`), `cni::Network` runs `chain.rs` in process: libcni's order
   (ADD bridge, portmap, firewall, loopback; DEL the reverse), its
   container ID check, and its `plugin type="..." failed (add|delete)`
   texts, writing and reading the same cache file, whose address DEL
   passes to the firewall and the bridge. The mixed tests run the
   recorder's cases through the agent's `cni::Network` with armada-node
   doing every step, attaching what the plugins release, and releasing
   what the plugins attach (`CNI_CHECK=armada|armada-then-plugins|
   plugins-then-armada sh scripts/cni-record.sh`); each must give the
   plugins' recording at every step, cache files included, but for the
   masquerade chain of a container whose namespace was gone, which
   armada-node removes. With the setting, the conformance suite passed on
   a lab VM with the plugins moved out of the pack, and the whole
   end-to-end test on four lab VMs (`E2E_CONTAINER_NETWORK=armada`,
   switched once the cluster was up). Then armada-node became the
   default: `containerNetwork` empty or `armada` runs it, `plugins` runs
   the plugins, deprecated (the agent logs a warning and doctor's
   `container-net` check warns, `docs/compatibility.md`).
5. The end-to-end test on real machines and the upgrade under load; then
   the plugins leave `pack/lock.json`, `THIRD_PARTY_NOTICES.md`, and the
   release archives' licenses. The upgrade passed on five lab VMs: a
   cluster built on v0.1.0-beta.7, its containers attached by the plugins,
   upgraded machine by machine under load, then every app rolled out
   under load, so armada-node released what the plugins attached; on
   every machine host-local's addresses, their rules, and the bridge's
   veths agreed throughout (`test/e2e/upgrade.sh`). v0.1.0-beta.8 warned
   about the plugins (`docs/compatibility.md`); the release after it
   drops them. Done: the pack, the notices, and `cni::Network`'s plugin
   path are gone, armada-node's chain is the agent's only one (through
   `host::Host`'s `cni_add` and `cni_del`, which the runtime's tests stand
   in for), and the recorder became a check (`scripts/cni-check.sh`,
   `agent/src/supervisor/cni_check.rs`): every case through the agent's
   `cni::Network` against its recording, which nothing writes again. A
   node whose `agent.json` still says `"containerNetwork": "plugins"` runs
   armada-node all the same; its agent and doctor (`container-net`) say
   to remove the line.

Releases from v0.1.0-beta.8 back to step 4 carried both, so a node could
go back to the plugins until the release that dropped them.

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
