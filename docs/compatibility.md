# Compatibility and deprecation

What stays the same from one release to the next, what may change, and
how a change that breaks something is announced. Armada holds the state of
the apps you run, so upgrades are planned around one rule: **an upgrade
never stops an app that was serving, and never changes what it runs.**

## Release stages

Versions follow [semantic versioning](https://semver.org): `vMAJOR.MINOR.PATCH`,
with a pre-release suffix during development.

| Stage | Tags | What may change |
| --- | --- | --- |
| Alpha | `v0.1.0-alpha.N` | Anything, including commands, spec fields, and the API. Each change that breaks something is named in the release notes with what to do. Running clusters and their apps keep working across the upgrade. |
| Beta | `v0.1.0-beta.N` | Features are frozen: fixes only. Nothing that this page calls stable changes, unless a security fix needs it. |
| Stable | `v0.1.0`, `v0.1.1`, ... | Patch releases fix bugs and security issues and never break what this page calls stable. |
| Next minor | `v0.2.0` | May remove what an earlier minor release deprecated (see [Deprecation](#deprecation)), never without a release in between that warned. |

Before `v1.0.0`, a minor release (`0.1` to `0.2`) is where deprecated
things go away; from `v1.0.0` on, only a major release removes anything.

## What is stable

From the first beta, these keep working across upgrades within the stable
rules above:

- **App and job specs.** Every field keeps its name and meaning. New
  fields are optional and leave existing specs as they were. Specs are
  parsed strictly, so a spec using a field from a newer release is refused
  by an older one with an error that names the field. A spec exported with
  `armada app show -o yaml` deploys on any release of the same minor line
  or newer.
- **Revisions already stored.** A revision runs as it was deployed,
  whatever release reads it: a rollback to it, a restart, or a secret
  rollout never reinterprets its spec.
- **The command line.** Commands (`armada NOUN VERB`), their arguments,
  and their flags keep their names and meaning. New flags are optional.
  Errors and table output are for people and may change; scripts read
  `-o json`, whose fields are only added to (see [the API](#the-api)).
  Exit codes keep their meaning: 0 for success, and for `armada app exec`
  the command's own.
- **The API.** The gRPC service in `api/armada/v1` only gains methods and
  fields. Field numbers are never reused; a removed field is reserved.
- **Metrics, events, and audit records.** Metric names and their labels,
  event reasons, and audit actions keep their names. New ones are added;
  one that goes away is deprecated first.
- **Machine commands.** `armadad` commands, their flags, the files they
  write under `/etc/armada` and the data directory, and the systemd units.

Not stable: anything named experimental in its documentation, and
behaviour the documentation does not describe.

Clusters keep their state in armada-kv (ADR 0057). The move from etcd in
v0.1.0-beta.3 and beta.4 changed the data directory once: `etcd/` became
`etcd.moved/` and `kv/` the server's member, which this release's
`armadad kv` removes, with `armada-etcd.service`. Backups are format 4
(`kv.snapshot`, the manifest's `"state": "kv"`); etcd's format 3 is
refused (restore it with v0.1.0-beta.4).

Ports 7445 and 7446 (armada-kv's) joined the ports an internal TCP app may
not use: an app spec with either is refused, and a node leaves either out of
its proxy. 2379 and 2380 (etcd's) stay refused as well through this
release.

External apps of a space other than `default` are served one level under
the root domain, at `<name>--<space>.<root domain>` (traffic labels at
`<label>--<name>--<space>`), since the release after v0.1.0-beta.6; the
two-level `<name>.<space>.<root domain>` is no longer served. Point links
and DNS records that name an app of a space at the new host. Apps of
`default`, custom domains, and internal names (`<name>.<space>.internal`)
are unchanged.

## Versions side by side

A cluster is upgraded one machine at a time, so versions mix for a while
([operations guide](operations.md#where-an-upgrade-starts)).

- **Servers and agents.** Agents of the release before the servers' keep
  running their replicas and taking new ones; the agent protocol only
  gains fields, and a feature an older agent cannot run safely is placed
  only on agents that announce it. Upgrade the servers first, then the
  nodes, one at a time.
- **State.** When a release changes the layout of the state, upgraded
  servers wait until every server is upgraded before one of them leads
  and migrates it ([ADR 0012](adr/0012-upgrades-and-state-schema.md)). A
  feature that needs the new layout is refused with an error naming it
  until then.
- **The client and the cluster.** An `armada` client works with servers of
  the same release and the release before. A command the servers do not
  know yet fails with an error and changes nothing; an older client sees
  everything except the fields added since.
- **Skipping releases.** Upgrading from any earlier release of the same
  minor line straight to the latest works: state migrations run in order.
  Across minor lines, upgrade to the latest patch of each minor line in
  turn.

## What never happens on an upgrade

- No app restarts because of the upgrade itself. `armadad upgrade`
  restarts Armada's own services; containers keep running and are adopted
  by the new agent. A change that needs containers recreated (a new
  runtime, a new network mode) is a separate step a person takes, one
  node or app at a time.
  One exception, for runc's removal below: v0.1.0-alpha.44 moves the
  containers runc created to crun at a pace, and a node upgraded to this
  release before that move finished has some left, which no runtime of
  this release can stop or enter. Its agent ends them and creates them
  again on crun at once, HAProxy's container beside the old one
  ([operations guide](operations.md#crun)). Let alpha.44's move finish
  first and nothing is recreated.
- No setting changes. The container runtime, the
  network mode, spaces, roles, secrets, and specs stay as they were; new
  defaults apply to what is created after the upgrade.
- No downgrade. A binary refuses state written by a newer release instead
  of misreading it, and `armadad upgrade` refuses older releases. The way
  back is the backup taken before the upgrade (`armadad backup`, or the
  scheduled one in the bucket).
- Where an upgrade starts. This release accepts upgrades only from
  v0.1.0-beta.3 or v0.1.0-beta.4, on a cluster whose state moved from
  etcd to armada-kv there. A machine on an older release upgrades to
  v0.1.0-beta.4 first (`sudo armadad upgrade --version v0.1.0-beta.4`),
  and the cluster's state moves there, before any machine takes this
  release ([operations guide](operations.md#where-an-upgrade-starts)).

## Deprecation

When something stable has to go:

1. The release that deprecates it says so in its notes, with what to use
   instead. The documentation marks it deprecated.
2. Using it keeps working and warns where a person sees it, with the
   replacement named: a line on the CLI's standard error, or a warning
   from `armadad doctor` for what lives on a machine.
3. It goes away no earlier than the next minor release (before `v1.0.0`)
   or the next major release (from `v1.0.0` on), and never in a patch
   release.

A security fix may break something sooner, when keeping it would leave
clusters exposed; its release notes say so and why.

Deprecated: nothing at the moment.

Removed:

- **The CNI plugins in the runtime pack**
  ([ADR 0058](adr/0058-container-network-in-rust.md)), deprecated in
  v0.1.0-beta.8: armada-node runs every node's container network itself.
  `agent.json`'s `"containerNetwork": "plugins"` no longer runs anything
  else: such a node runs armada-node, and its agent logs and `armadad
  doctor` warns (`container-net`) to remove the line. Containers the
  plugins attached under an earlier release keep their network and are
  released like any other.

- **etcd** ([ADR 0057](adr/0057-state-store-in-rust.md)), deprecated in
  v0.1.0-beta.3: `armadad etcd`, `armada-etcd.service`, etcd and etcdutl
  in the runtime pack, `armadad init --state etcd` (`--state` is hidden
  and takes only `kv`, kept for scripts that pass it), backups of format 3
  (`etcd.snapshot`), and the move from etcd: `armada cluster update
  --state-move`, the state lines of `armada cluster status`, the
  `StateMoveStarted`, `StateMoved`, and `StateMoveFailed` events (and the
  alert reason), and the `armada_state_store` and
  `armada_state_move_failures` metrics (their API fields are reserved).
  Let the state move to armada-kv on v0.1.0-beta.4 before upgrading
  ([operations guide](operations.md#where-an-upgrade-starts)): on a server
  still on etcd, `armadad server`, `armadad kv`, the state commands,
  `armadad upgrade`, and the installer refuse to run and `armadad doctor`
  fails, each saying to upgrade it to v0.1.0-beta.4 first; a server of
  this release cannot join a cluster still on etcd. A node-only machine
  is not affected.

- **runc in the runtime pack** ([ADR 0056](adr/0056-crun.md)),
  deprecated in v0.1.0-alpha.44, which moves every container runc
  created to crun. crun is the only OCI runtime; `armadad runtime
  --bin-dir DIR` needs crun in DIR and no runc. Before upgrading a node
  from v0.1.0-alpha.44, check that its `sudo armadad doctor` shows no
  `runc` warning; a container left on runc is ended and created again on
  crun by this release's agent
  ([operations guide](operations.md#crun)). Nothing to change in specs
  or commands.

- **The containerd runtime** (`--runtime embedded`), deprecated since the
  supervisor runtime became the default
  ([ADR 0046](adr/0046-runtime-supervisor.md)), has left the runtime
  pack: `embedded` is not a valid `--runtime` value, and `armadad runtime
  migrate` is gone. Move every node still on containerd to the supervisor
  runtime with v0.1.0-alpha.44 **before** upgrading it
  ([operations guide](operations.md#container-runtimes)). On a node that
  is still on containerd, the agent starts and removes nothing and
  `armadad doctor` fails, both saying to upgrade through v0.1.0-alpha.44
  first.
- **The leader's automatic move of containerd nodes** (`armada cluster
  update --runtime-move`, its lines in `armada cluster status`, and the
  `RuntimeMove*` events and alert reason), which only served nodes still
  on containerd.
- **The one downgrade `armadad upgrade --version` allowed**: every
  downgrade is refused.
- **The `runtimeAgent`, `netAgent`, and `volumeAgent` settings** of
  `agent.json`: ignored if present; armada-node does that work on every
  node.
- **The hidden `armadad server` flags** `--agent`, `--proxy`,
  `--secrets-dir`, `--internal-dns`, and `--etcd-member`: the server
  refuses to start with any of them, so remove them from
  `/etc/armada/server.env` before upgrading. The agent's flags belong in
  `/etc/armada/agent.env` (`ARMADA_AGENT_FLAGS`).

## Platforms

Armada runs on Linux machines, amd64 and arm64, with systemd, cgroup v2,
and overlayfs ([quickstart](quickstart.md)); the client also runs on macOS
and in WSL 2. A release that drops a platform is a minor release, and the
one before it warns. [Tested environments](tested-environments.md) lists
where each release was tested end to end.
