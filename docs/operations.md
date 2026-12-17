# Operations guide

How to run a cluster once it is up (the [quickstart](quickstart.md) gets
you there). Each section stands on its own:

- **Control plane and its data:** [cluster settings](#cluster-settings), [one server or three](#control-plane-one-server-or-three),
  [data directory](#what-is-in-the-data-directory), [backup](#backup),
  [restore](#restore), [upgrades](#upgrades), [certificates](#certificates)
- **People and tools:** [access control](#access-control),
  [spaces](#spaces)
- **Nodes:** [labels and placement](#node-labels-and-placement),
  [when a node fails](#when-a-node-fails), [removing a node](#removing-a-node)
- **Network and traffic:** [container network](#container-network),
  [how requests reach replicas](#how-requests-reach-replicas),
  [behind a proxy or CDN](#behind-a-proxy-or-cdn)
- **Apps:** [deleting an app](#deleting-an-app), [exec](#running-commands-in-replicas),
  [autoscaling](#autoscaling), [traffic splitting](#traffic-splitting),
  [jobs](#jobs), [volumes](#volumes)
- **Watching it:** [resource usage](#resource-usage), [events](#events),
  [metrics](#metrics)

## The control plane in short

Armada's control plane keeps the cluster's state in armada-kv, Armada's
own replicated store ([ADR 0057](adr/0057-state-store-in-rust.md)). A
server machine runs three systemd units: `armada-kv` (this server's
member of the state), `armada-server` (the control plane), and
`armada-agent` (the node's agent, as on every other node).
`armada-server.service` wants the others, so `systemctl enable --now
armada-kv armada-server` (as `armadad init` and `armadad server join`
print it) starts all three; each restarts on its own, so a restart of
the control plane no longer restarts the node's agent, and an agent
restart costs no election. A cluster runs one control plane server or, for high
availability, three (see below). With one server, its data directory
(`/var/lib/armada` by default) is the cluster: lose it without a backup and
you have to build a new cluster and redeploy everything. With three, any
one can fail, but a mistake (a deleted app, a bad secret) is replicated to
all of them. Back up either way.

**armada-kv.** Each server runs `armada-kv` (`armadad kv`), listening on
the private IP on 7445 and 7446 with mutual TLS. Clusters made before
v0.1.0-beta.3 kept their state in etcd; v0.1.0-beta.3 and beta.4 moved it
to armada-kv by themselves, and the releases after v0.1.0-beta.4 run no
etcd (see [Where an upgrade starts](#where-an-upgrade-starts)). A server
whose state is still in etcd (`etcd/` and no `kv/` in its data directory)
is refused by `armadad server`, `armadad kv`, `armadad backup`,
`armadad upgrade`, and the installer, and `armadad doctor` fails its
`etcd` check, all saying to upgrade it to v0.1.0-beta.4 and let the state
move to armada-kv first. On a server whose state moved, `armadad kv`
removes `etcd.moved/` (etcd's copy from before the move) and
`armada-etcd.service` when it starts, and says so in its log.

## Cluster settings

Settings that every server must share, because any of them can lead, live
in the cluster's state ([ADR 0031](adr/0031-cluster-settings.md)). Change
them from any machine with admin credentials; they apply within seconds on
every server, and stay after a failover. `armada cluster update` returns once
the leader answers again with them:

```bash
armada cluster show
armada cluster update --acme-email ops@example.com --acme-ca letsencrypt
printf '%s' "$TOKEN" | armada cluster update --dns-provider cloudflare --dns-token -
armada cluster update --metrics-port 9443 --node-lost-timeout 5m
armada cluster update --root-domain apps.example.com --trusted-proxies 173.245.48.0/20,...
```

| Setting | Flag of `armada cluster update` | Default |
| --- | --- | --- |
| Certificates on or off (off: apps also answer over plain HTTP on port 80) | `--tls` | on |
| ACME directory | `--acme-ca` | `letsencrypt` |
| ACME account email | `--acme-email` | none |
| DNS provider for the root domain (wildcard) | `--dns-provider cloudflare\|none` with `--dns-token FILE\|-` | none (HTTP-01) |
| Metrics endpoint | `--metrics-port` (each server's private address) | off |
| Node-lost timeout | `--node-lost-timeout` | 5m |
| Control plane backups to a bucket ([below](#scheduled-backups-to-a-bucket)) | `--backup-url FILE\|-`, `--backup-key FILE\|-`, `--backup-every`/`--backup-schedule`, `--backup-keep`, `--backup none` | off |

The DNS token is stored encrypted with the master key and never shown.
Changing a setting makes the leader restart its control plane in the same
process: apps keep serving, and the API and agents reconnect within a
second or two. The root domain, trusted proxies, and backups apply without
that.

**Without certificates** (`armada cluster update --tls=false`), for machines
on a private network with no public domain: port 80 serves the apps over
plain HTTP instead of redirecting to HTTPS, with the same routing, client
address rules, and `X-Real-IP` as port 443, and `X-Forwarded-Proto: http`.
Port 443 keeps serving with a self-signed certificate, and app URLs start
with `http://`. The root domain needs no TXT record, so a name only your
network resolves works (`--root-domain lab.test`); see
[Apps on a private network without a domain](guides/private-network.md).
Sticky cookies lose their `secure` attribute so browsers send them over
HTTP. Traffic is not encrypted: keep port 80 off the internet, or narrow it
with `ingress.ipAllow`.

`/etc/armada/server.env` keeps only what belongs to one machine
(`--acme-listen`, `--join-listen`, `--metrics-listen` for another address,
`--log-format`); the agent's own flags (`--proxy`, `--internal-dns`,
`--secrets-dir`) go in `/etc/armada/agent.env`. A cluster
from before these settings existed moves the flags its leader was started
with into the cluster's state once; after that the cluster's value wins, a
server whose flags disagree logs it, and `armadad doctor` points at such
flags left in `server.env`.

## Control plane: one server or three

| Servers | Tolerates the loss of | Use |
| --- | --- | --- |
| 1 | none: while it is down, apps keep serving but nothing can be changed | small clusters, labs |
| 2 | none, and losing **either** stops changes | avoid: worse than one |
| 3 | one server | recommended for production |
| 5 | two servers | large clusters |

The servers elect a leader, which serves the API and runs the reconcilers
and certificate renewal; the others stand by with a replica of the state.
When the leader is stopped, another takes over within about a second; when
it crashes or loses the network, within 10–15 seconds. Agents and the CLI
know every server and follow the leader on their own. Apps keep serving
throughout. See [ADR 0010](adr/0010-ha-control-plane.md).

The CLI keeps its client config's list of servers current by itself: the
leader sends the list with every answer, and a list that changed is written
back to the config (a shared config only when run with sudo; a config
that lists a loopback address of no server, as through an SSH tunnel, is
left alone, by `armada server list` too). On every
Armada machine the agent also keeps `/etc/armada/servers` current, and the
CLI on that machine tries those addresses after its config's own, so even a
config that has not been used since servers were added still finds the
leader.

**Network:** control plane nodes must reach each other on the private
network on ports 7445 and 7446 (armada-kv, mutual TLS)
and 7443/7444 (API and join listener). Allow these between servers only; nothing on the public
interface. Each node's HAProxy serves its own statistics in Prometheus
format at `http://127.0.0.1:8404/metrics`, on the node's loopback address
only, since they name every space's apps; scrape them from the node itself.

### Adding a server

On a machine with Armada installed (steps 1–2 of the
[quickstart](quickstart.md)), in the same private network:

```bash
armada server join-token               # anywhere with the admin config
sudo armadad server join 10.0.0.2:7444 --ca-hash sha256:...   # on the new machine; paste the token
sudo systemctl enable --now armada-kv armada-server
armada server list                     # waits for "voting"
```

Like `armadad init`, the join writes `/etc/armada/admin.config` for the
machine's cluster-admins (group `armada`), unless it exists, and adds the
person who ran it through sudo to the group (log in again, or run
`newgrp armada`, before `armada` works without `sudo`). The certificate in
it is for that person's user name
(`--user-name` names another) and has the rights the cluster gives that
user; a name the cluster has no record of is recorded as a cluster-admin
by the leader first, like the first user. A leader of an older version
records nothing, so no config is written then; create the user with
`armada user create` once every server is upgraded.

On a machine without Armada, run the install line `armada server
join-token` prints first. Nothing else to copy: the new server uses the
cluster's settings (see [cluster settings](#cluster-settings)).

The new server receives the cluster CA key and the secrets master key over
the CA-pinned connection, so the server token is as sensitive as those keys:
it works once and lasts 15 minutes by default (at most an hour). Start the
server right after the join. Add servers one at a time, and go from one
straight to three: with two, losing either stops the control plane.

`armada server list` shows each server's role and status: `voting`,
`catching up` (just joined), `unreachable` (its member of the state does
not answer), or `not a member` (removed, or a join that never started).
It also writes the servers' addresses into your client config, leader
first. Any other command does the same (see above), so there is nothing to
run on each admin machine after adding or removing servers; a config that
lists none of the current servers needs their addresses put in by hand.

### Removing a server

```bash
sudo systemctl disable --now armada-server   # on the server being removed
armada server delete NAME                     # once another server leads
armada node delete NAME                       # its agent, if you no longer want it as a node
```

The leader cannot remove itself: stop it first, and run the command once
another server leads. Then **[wipe the removed server](#wiping-a-machine)**: it
still holds the CA key and the master key. Remove a dead server before
adding its replacement, so the cluster never counts a member that will not
come back.

### Wiping a machine

Before a removed server or node joins again, or leaves for good, wipe what
Armada left on it:

```bash
sudo systemctl disable --now armada-server armada-agent armada-kv
sudo armadad runtime reset                       # removes Armada's containers and stops armada-dns
sudo umount -R /var/lib/armada/volumes           # the agent mounts it onto itself
sudo rm -rf /var/lib/armada
```

On a node still on containerd, `runtime reset` refuses; wipe it without
that step.

## What is in the data directory

| File | What it is | Without it |
| --- | --- | --- |
| `kv/` | This server's armada-kv member, run by `armada-kv` (`kv.db`, its member certificate): apps, revisions, replicas, nodes, domains, encrypted secrets, the ACME account and certificates. | No cluster (unless other servers have it) |
| `etcd/` | Only on a server whose state is still in etcd, which this release refuses: upgrade it to v0.1.0-beta.4 and let the state move first. | |
| `etcd.moved/` | Left by the move to armada-kv in v0.1.0-beta.3 or beta.4: `armadad kv` removes it when it starts. | Nothing (it is not used) |
| `master.key` | Encrypts every secret in the state | Secrets are unrecoverable |
| `ca.crt`, `ca.key` | Cluster CA: signs node, admin, and server certificates, and lets each server renew its own | Every node must join again; every admin config is invalid |
| `server.crt`, `server.key` | Control plane TLS identity | Re-issuable from the CA |
| `node.crt`, `node.key`, `agent.json` | Identity of the agent on the control plane node, and its container runtime | The node must join again |
| `runtime/`, `node/`, `supervisor/`, `containers/`, `logs/` | The container runtime: the extracted runtime pack, images (`node/`), the containers' bundles (`supervisor/`), per-container files, container output | Recreated: the binaries are extracted again, images pulled again, and the agent recreates its containers |
| `volumes/` | App volumes held by this node (on every node, not only servers) | The apps' data, unless backed up with `armada volume backup` |

`armadad backup` includes all of these except the runtime directories and volumes (the state as armada-kv's snapshot; the
member's own certificate is issued again from the CA). With several
servers, back up on any one of them: they hold the same state. It does not include
the admin config (`/etc/armada/admin.config` or `~/.armada/config`): keep a copy of that file
somewhere safe as well. It stays valid after a restore because the CA is
the same.

## Backup

```bash
sudo armadad backup -o /root/armada-$(date +%F).tar.gz
```

- Safe while the server is running: the state is copied as a consistent
  snapshot through the running server's member (if the server is stopped,
  `backup` starts the member itself): armada-kv's snapshot
  (`kv.snapshot`, with its format, revision, and SHA-256; the archives are
  format 4, and releases before armada-kv refuse them). Backups of a
  server on etcd (format 3, `etcd.snapshot`) do not restore here, from a
  file or a bucket: restore one with v0.1.0-beta.4, let the state move to
  armada-kv there, and back it up again. Before the archive is written, the snapshot is
  restored into a scratch member and checked, so a backup that could not
  be restored fails now and not when you need it.
- The archive is created with mode `0600` and never overwrites an existing
  file. It starts with a manifest (Armada version, schema version, master
  key ID, CA fingerprint, and a SHA-256 for every file).
- **The archive contains the CA key and the master key in plaintext.**
  Anyone who has it controls the cluster and can read every secret. Encrypt
  it before it leaves the machine, for example with
  [age](https://age-encryption.org):

  ```bash
  sudo armadad backup -o - | age -r age1yourpublickey... > armada-$(date +%F).tar.gz.age
  ```

  `-o -` refuses to write to a terminal.

A daily backup with a systemd timer:

```ini
# /etc/systemd/system/armada-backup.service
[Unit]
Description=Back up the Armada control plane

[Service]
Type=oneshot
UMask=0077
ExecStart=/bin/sh -c 'armadad backup -o - | age -r age1yourpublickey... > /var/backups/armada/armada-$(date +%%F-%%H%%M).tar.gz.age'
```

```ini
# /etc/systemd/system/armada-backup.timer
[Timer]
OnCalendar=daily
Persistent=true

[Install]
WantedBy=timers.target
```

Copy the encrypted archives off the machine (object storage, another
provider), and test a restore now and then.

### Scheduled backups to a bucket

Instead of a timer, the leader can back the control plane up to an
S3-compatible bucket by itself ([ADR 0051](adr/0051-control-plane-backups.md)),
encrypted and deduplicated like volume backups:

```bash
printf '%s' 'https://ACCESS_KEY:SECRET_KEY@s3.example.com/acme-backups/armada' > url.txt
openssl rand -base64 48 | tr -d '\n' > key.txt     # keep a copy outside the cluster
chmod 600 url.txt key.txt
armada cluster update --backup-url url.txt --backup-key key.txt --backup-every 1h --backup-keep last=24,daily=7,weekly=4
armada cluster status
```

```
backups: to s3.example.com/acme-backups/armada/, last 2026-11-21 10:00:04 on cp-1 (24.0Mi, 1 kept, 9.8Mi stored), next 2026-11-21 11:00:04
```

- Each backup holds what `armadad backup` writes, taken on the server that
  leads at the time, checked the same way before it is uploaded. Only
  chunks the bucket does not hold yet are uploaded, sealed with keys
  derived from `--backup-key`. They go under `_control-plane/` below the
  URL's prefix, apart from volume backups.
- `--backup-every` (5m to 168h), or `--backup-schedule "0 3 * * *"` with
  `--backup-time-zone`. `--backup-keep` is a number of the latest backups,
  or `last=N,hourly=N,daily=N,weekly=N,monthly=N`; older ones are deleted
  after each backup.
- The URL and the key are read from files (mode `0600`) or stdin (`-`, one
  of them), stored encrypted with the master key, and never shown. The URL
  is `https://`, or `http://` for a bucket on a private IP address. A new
  URL or key starts a new series and backs up at once; a new key needs a
  new URL (another prefix), since the old repository only opens with its
  own key.
- **The backups hold the CA key and the master key.** Whoever has the
  bucket and the key controls the cluster; without the key the backups
  cannot be read, so keep it outside the cluster too. Limit the access key
  to this bucket; versioning or object lock keeps backups from someone who
  holds it.
- A failed backup is retried after five minutes (or `--backup-every`, if
  shorter), shown by `armada cluster status`, and starts a
  `ControlPlaneBackupFailed` event that alert channels receive; it clears
  once a backup works. Metrics:
  `armada_control_plane_backup_last_success_timestamp_seconds`,
  `armada_control_plane_backup_last_size_bytes`,
  `armada_control_plane_backup_failures_total`.
- `armada cluster update --backup none` stops them; the bucket keeps what it
  holds.

List what the bucket holds from any machine with Armada installed:

```bash
sudo armadad backup list --backup-url url.txt --backup-key key.txt
```

```
ID                             TAKEN                SERVER  SIZE
20261121T030004.112Z-4f1c09ab  2026-11-21 10:00:04  cp-1    25165824 bytes
```

## Restore

A restore is for when the state is lost: a single server is gone, or a
majority of the servers is. (If one of three servers fails, you do not need
a backup: remove it and join a new one.)

Restore onto a machine that has **the same private IP** as the server the
backup was taken on. Nodes connect to that address and the server
certificate is issued for it. Most providers let you choose the private IP
of a new machine or move a reserved one; moving a server to a different IP
is not supported in v0.1.

1. Stop every old control plane server for good where you can
   (`sudo systemctl disable --now armada-server armada-kv armada-agent`).
   A restored server must never run next to servers of the old cluster.
   Old servers you cannot reach now (a provider outage) fence themselves
   once they come back and reach the restored server over the private
   network: see [old servers that come back](#old-servers-that-come-back).
2. Install Armada (see the [quickstart](quickstart.md)) and run
   `armadad doctor`.
3. Restore into an empty data directory:

   ```bash
   age -d -i key.txt armada-2026-10-31.tar.gz.age | sudo armadad restore -
   # or: sudo armadad restore /root/armada-2026-10-31.tar.gz
   # or, from the bucket (the latest backup, or --snapshot ID from armadad backup list):
   sudo armadad restore --backup-url url.txt --backup-key key.txt
   ```

   A backup from the bucket brings back the server it was taken on
   (`armadad backup list` names it): restore it onto a machine with that
   server's private IP.

   The archive is extracted into a temporary directory and checked before
   anything is moved into place: only known file names are accepted
   (no paths outside the data directory, no links), sizes are capped,
   every file must match its checksum in the manifest, the state snapshot
   must pass its own checksum and open as Armada state this version
   understands, the master key must be the one the state was encrypted
   with, and the server certificate must be signed by the CA. If any check
   fails, nothing is changed. `restore` never writes into a data directory
   that is not empty.

   The state goes into a new armada-kv store of this server alone (`kv/`,
   started by `armada-kv`, which `armada-server` wants). A backup of a
   server on etcd (format 3) is refused: restore it with v0.1.0-beta.4,
   where the state moves to armada-kv, and back it up again.

4. Start the server: `sudo systemctl enable --now armada-server`.
5. Check: `armada node list` and `armada cluster status`. Agents reconnect on their
   own within seconds.
6. With several servers before: the restored server forms a cluster of one.
   `armada server list` shows the others as `not a member`. Delete each
   one, and its node, which keeps the name otherwise; then
   [wipe the machine](#wiping-a-machine) and join it again as a new server
   (with `armada server join-token`), and set its node labels again:

   ```bash
   armada server delete server2
   armada node delete server2 --force
   ```

### Old servers that come back

The restored server forms a new armada-kv cluster. An old server that was
out of reach during the restore, and comes back while others of its
cluster do too, could elect a leader of the old cluster and run the old
state beside the restored one. Instead, as soon as an old server's
armada-kv member reaches the restored server (it does at the same private
IP and port 7446, which the restore requires), it is told its cluster was
superseded, records that in `/var/lib/armada/kv/superseded`, and stops for
good; the other old servers follow from their own elections. On such a
server:

- `armada-kv` stops and stays stopped; it refuses to start again, and
  `armada-server` does too.
- The agent stops every replica and job attempt the machine ran and
  starts nothing more.
- `journalctl -u armada-kv` says `stopping for good, this member's cluster
  was superseded`, the restored server's journal that a member of the
  cluster it was restored from reached it, and `armadad doctor` fails its
  `superseded` check.

Do not block the old servers' traffic to the restored one with a firewall:
it is what lets them fence themselves. Stop them anyway as soon as you can
reach them, and in any case delete them from the restored cluster, [wipe
them](#wiping-a-machine), and join them again (step 6 above).

Everything that changed after the backup is gone:

- Nodes that joined after the backup are unknown and must join again.
  Nodes removed after the backup come back in the list; remove them again.
- Apps, revisions, scale changes, and secrets set after the backup must be
  deployed or set again.
- Agents adopt the containers that are still running and converge to the
  restored state, so replicas of apps deployed after the backup are
  removed.
- Users and services are as they were at the backup. Users and services
  created after it are refused (their certificates name someone the
  cluster has no record of): create them again. Roles given or taken,
  deletions, and certificate replacements made after the backup are
  undone, so a user deleted since can use their old certificate again:
  make those changes again at once. A backup taken before the upgrade to
  the version with schema v14 does not tell later users apart; `restore`
  warns, and each user created after it must be deleted with
  `armada user delete NAME --yes` at once, then created again.

## Upgrades

Within v0.x, run the same Armada version on every node. Mixed versions are
expected only while an upgrade is in progress. Upgrade the control plane
servers first, one at a time, then the other nodes one at a time.

**Is there a newer release?** `armada version` shows your client, the
servers, and the latest release; `armadad doctor` warns when its machine
is behind; and `armada` says so on a terminal at most once a day. Set
`ARMADA_NO_UPDATE_CHECK=1` to turn all of that off (it is off when `CI` is
set). Only these ask GitHub, at most once an hour per user (the answer is
kept in the user's cache); servers and agents never do. When GitHub's limit
of 60 requests an hour for one address is reached, `armada version` shows
the last release it found, and `sudo armadad upgrade --version vX.Y.Z`
upgrades without asking.

1. **Back up** (see above) and read the release notes.
2. **Control plane servers**, one at a time (wait for `armada server list`
   to show the upgraded one as `voting` before the next):

   ```bash
   sudo armadad upgrade                      # or --version v0.2.0
   armada server list && armada cluster status
   ```

   `armadad upgrade` downloads the release, checks its checksum (and its
   signature when [cosign](https://docs.sigstore.dev/cosign/system_config/installation/)
   is installed; `--require-signature` insists), replaces `armadad`,
   `armada`, and the systemd units, and restarts `armada-runtime` where it
   runs (it installs the runtime pack and exits, so usually it does not),
   then `armada-kv`, `armada-server`, and `armada-agent`, each where it
   runs; `armada-agent` installs the new
   runtime pack (crun, `armada-shim`, `armada-log`, ...) at its start, and
   containers keep running.
   It prints each step as it happens (each download with its size and
   time, the signature and checksum, every file installed, and each restart
   with how long the service took to run again) and ends with
   `Upgraded to vX (from vY)`; a step that fails says `failed` before the
   error. `--no-restart` restarts nothing; `armadad doctor` then warns
   (`runtime-pack`) until `armada-agent` is restarted. It refuses to go
   back to an older release. On a machine that cannot reach GitHub, set
   `ARMADA_DOWNLOAD_BASE` to a mirror of the release files (`https://` or
   `file://`).

   When a release changes the layout of the state (the release notes say
   so), upgraded servers stand by and the servers still on the old version
   keep leading until the last one is upgraded; then an upgraded server
   leads and migrates the state (ADR 0012). Until then `armada server list`
   names the servers it waits for. A server that is gone for good but
   still listed blocks the migration: delete it with `armada server
   delete`. An older binary refuses state written by a newer one instead
   of misreading it, so the backup from step 1 is your way back.

   While a server restarts, apps keep serving: every node's HAProxy and
   containers keep running. With one server, deploys and other changes are
   unavailable for those seconds; with three, another server leads in the
   meantime. Agents reconnect on their own: every second for two minutes
   after losing the leader, so each node's proxy has the new leader's
   configuration within about a second of it serving.

3. **Every other node**, one at a time: `sudo armadad upgrade`.

   Containers keep running and keep serving; the restarted agent adopts
   them, and `armada node list` shows the node's new version. Containers
   started from then on use the new pack's `armada-shim` and log writer,
   and the ones already running keep theirs until they are replaced. The node's resolver (`armada-dns`, below) keeps answering
   containers' lookups through the restart; a release with a new
   `armada-dns` starts it beside the old one, which hands over what it
   knows and stops, so no lookup goes unanswered.

   On Debian and Ubuntu, needrestart restarts services after package
   upgrades, and after `armadad upgrade` it counts `armada-runtime` among
   them (the containers' log processes still run the old binary).
   `armadad upgrade` and the installer write
   `/etc/needrestart/conf.d/armada.conf`, so needrestart lists Armada's
   services but never restarts them; `armadad doctor` warns
   (`needrestart`) when that file is missing.

4. **Your own computer:** reinstall the client with the
   [installer](quickstart.md#1-install) (`sudo ARMADA_CLIENT_ONLY=1 sh` on
   Linux and in WSL 2 on Windows). `armadad upgrade` already replaced the
   client on the cluster's own machines.

### Where an upgrade starts

This release accepts upgrades only from v0.1.0-beta.3 or v0.1.0-beta.4,
on a cluster whose state has moved from etcd to armada-kv there. Commands,
flags, specs, configuration files, the data directory, ports, and the
units' names stay as they were, and running apps see nothing.

Before upgrading from v0.1.0-beta.3 or beta.4:

- **The state must have moved.** This release runs no etcd
  ([ADR 0057](adr/0057-state-store-in-rust.md)). A cluster made on
  v0.1.0-beta.3 or beta.4 with `armadad init` is on armada-kv already; a
  cluster made earlier, or with `--state etcd`, moves by itself on
  v0.1.0-beta.4. Check with beta.4's tools before upgrading any server:
  `armada cluster status` says the state is in armada-kv (not moving,
  with no failures), every server's data directory has `kv/`, and
  `sudo armadad doctor` checks `kv` (not `etcd`). The upgrade into this
  release is run by beta.4's own `armadad upgrade`, which cannot check
  for you: on a server still on etcd, this release's `armada-kv` stays
  stopped and `armada-server` refuses to start, both saying to upgrade it
  to v0.1.0-beta.4 and let the state move first. `armadad upgrade`
  refuses to go back, so reinstall v0.1.0-beta.4 with the installer
  (`sudo ARMADA_VERSION=v0.1.0-beta.4 sh install.sh`) and restart
  `armada-etcd armada-server`. The installer of this release refuses such
  a server up front.
- **A machine on an older release** (before v0.1.0-beta.3) upgrades to
  v0.1.0-beta.4 first (`sudo armadad upgrade --version v0.1.0-beta.4`),
  the whole cluster runs it, and its state moves, before any machine
  takes this release. A node-only machine (no server) needs no move, but
  upgrades the same way.
- **Backups.** Take a new backup after the move: this release restores
  armada-kv's backups (format 4) only.
- **Joining servers.** A server of this release cannot join a cluster
  still on etcd: it is refused before the cluster adds a member.

After the upgrade, `systemctl status armada-kv armada-server armada-agent`
shows all three running on a server, and `armadad doctor` checks the
member (`kv`). `armadad kv` removed `etcd.moved/` and
`armada-etcd.service`, and logged each (`journalctl -u armada-kv`).

Releases before `armadad upgrade` existed reach v0.1.0-alpha.44 with the
installer (`sudo ARMADA_VERSION=v0.1.0-alpha.44 sh install.sh`, then
`sudo systemctl restart armada-runtime armada-server`, or
`armada-agent`), and go on from there to v0.1.0-beta.4.

### Rolling back an upgrade

An older binary refuses state that a newer one has already changed to a
newer layout, instead of misreading it. To go back:

- If the layout did not change, reinstall the older version and restart.
- If it did, stop the server, move the data directory aside, reinstall the
  older version, and restore the backup taken before the upgrade. Changes
  made since the upgrade are lost.

`armadad upgrade` refuses older releases.

## Certificates

| Certificate | Lifetime | Renewal |
| --- | --- | --- |
| Node (`node.crt`) | 30 days | The agent renews it in the last third of its lifetime. A node off for more than 30 days must be removed and joined again; on a server, `armada-server` renews it at start if the node is still registered |
| Server (`server.crt`) and the state's member (armada-kv's) | 1 year | Each server renews its own at start and every 12 hours once a third of the lifetime is left, with no restart; a server that was off past expiry renews them before it starts serving |
| App certificates (Let's Encrypt) | 90 days | The leader renews them about 30 days before they expire |
| User in `/etc/armada/admin.config` | 1 year | Each server renews the one in its own file at start and every 12 hours once a third of the lifetime is left, while the cluster still accepts that user |
| User in `~/.armada/config` and other copies | 1 year | By hand: `armada user renew` before it expires |
| Metrics scraper | 1 year | By hand: `armada metrics credentials` again |
| Service | 90 days | By hand: `armada service renew` |

`armadad doctor` checks the certificates on its machine and the user
certificate in the client config: it warns 30 days before the user
certificate expires and when one Armada renews itself was not renewed,
and fails on an expired one. If the user certificate has expired, renew
it on a server as root, with the CA in its data directory:

```bash
sudo armadad user renew                     # /etc/armada/admin.config, stays shared with the armada group
sudo armadad user renew --config /home/NAME/.armada/config   # a copy; stays NAME's
```

## Access control

Who may do what is a matter of roles ([ADR 0033](adr/0033-access-control.md)).
**Users** are people, each with a certificate under their own name, so the
audit log names them and their access can be taken back alone. **Services**
are tools such as a CI system or a self-service portal. Both hold roles:

| Role | Given in | Allows |
| --- | --- | --- |
| `viewer` | a space, or the whole cluster | apps, jobs, revisions, specs, secret names, domains, volumes, logs, usage, events |
| `deployer` | a space (not `default`) | what a viewer may, and deploy, scale, roll back, split traffic, set secrets, run jobs, verify domains |
| `admin` | a space (not `default`) | what a deployer may, and exec, volume backup, restore, and delete, deleting apps and jobs |
| `space-creator` | the cluster | creating spaces (becoming `admin` of each) and deleting empty ones it is `admin` of |
| `cluster-admin` | the cluster | everything: nodes, servers, cluster settings, tokens, metrics credentials, access control |

`armadad init` creates the first user, named after the user who ran it
with sudo, with `cluster-admin`, in `/etc/armada/admin.config`, and adds
that user to the `armada` group that reads it. `armada` reads the file `--config` names, else
`$ARMADA_CONFIG`, else `~/.armada/config` when it exists, else
`/etc/armada/admin.config`. Only `cluster-admin` manages access:

```bash
armada user create alice -o alice.config --role deployer --space shop   # hand it over privately; it holds her key
armada role grant viewer --user alice                        # also see every space
armada role revoke deployer --user alice  --space shop
armada user list                          # users, their roles, who created them, you
armada user credentials alice -o new.config   # a lost key: her older certificates stop working
armada user delete alice --yes            # refuse every certificate of alice at once
armada role list                          # the roles; role show ROLE lists their API methods
```

Alice installs the client, keeps the file as `~/.armada/config` (mode
`0600`), and runs `armada app list` from a computer that reaches a control
plane server's private address on port 7443, directly, through a VPN, or
through SSH: created with `--ssh alice@bastion.example.com`, her config
runs `ssh -W` to the servers' private addresses for every command, with
nothing to keep open (see the
[quickstart](quickstart.md#9-use-armada-from-your-own-computer)). Roles
apply to her next command, and to the streams she has open within
seconds: `armada app logs -f`, `armada cluster events -f`, and
`armada app exec` end once she is deleted, her certificate is replaced or
expires, or her role in the app's space is taken back. Only `viewer` can be given in the `default`
space, whose containers may reach the platform unless isolated; deploying
there needs `cluster-admin`. Nobody can delete themselves or take their own
`cluster-admin`, so one is always left. A user certificate lasts a year:
its holder renews it with `armada user renew` (see
[certificates](#certificates)). Every user certificate names a user on
record: `armadad init`, `armadad server join`, and `armadad user renew`
record the name, with `cluster-admin`, before the CA on a server signs one
for a name the cluster does not know. A certificate of a name with no
record is refused, unless it was issued before the cluster moved to
schema v14 (the first administrator of a cluster from before records); such
a certificate has `cluster-admin` and appears in the list once it is
renewed. Never share one file between people.

A service gets a client config of its own and renews it itself:

```bash
armada service create portal --role space-creator --allow-label tier=shared
armada role grant admin --service portal  --space staging
armada service credentials portal -o portal.json   # 0600; keep it with the tool
armada --config portal.json app deploy web --file web.yaml --space staging
armada --config portal.json service renew          # before the 90 days run out
armada service delete portal --yes                 # its certificates stop working at once
```

Its certificates last 90 days; renewing revokes its others. `--allow-label
KEY=VALUE` (on `create`, or `update` for users and services) is a node label
the apps it deploys may require, for nodes you keep for some spaces
(restricted nodes). A user or service without `cluster-admin` sees only the
spaces it holds a role in, and no nodes, servers, or cluster events; it
reaches the API on the private network like the CLI.

Upgrading from a release before access control turns every administrator
into a user with `cluster-admin`, and every automation identity into a
service with `admin` in each of its spaces, plus `space-creator` when it
could create spaces. Their certificates keep working.

## Spaces

A space holds apps, jobs, secrets, domains, and volumes, and names only
need to be unique within one (ADR 0026). Every cluster has the space
`default`, which holds everything deployed without a space.

```bash
armada space create staging
armada space use staging               # commands now work in staging
armada app deploy --file web.yaml
armada app list                          # only the space's apps; -A for every space
armada secret set web db-password < password.txt
armada secret create db --from-env-file .env   # a secret the space's apps share
armada app list --space default        # --space names another space for one command
armada space list
armada space use default
armada space delete staging            # only once it is empty
```

A command works in the space `armada space use` saved in the client
config, else in `default`; `--space` (or `ARMADA_SPACE`) names
another for one command, and an app's ID, `NAME.SPACE`, names an app of
any space: `armada app deploy web.staging --min 3`. Events and
metrics show apps of other spaces by that ID, and so do their revisions
(`web.staging--r1`) and replicas. Lists show the space's items, and
every space's with `-A` (`--all-spaces`). Internal apps of a space are reached at
`NAME.SPACE.internal`, or by `NAME` alone from apps of the same space,
and external apps at `NAME--SPACE.<root domain>`: one level under the
root domain, like the apps of `default`, so the root domain's wildcard
certificate, and a CDN's, covers them too. `NAME--SPACE` must fit in 63
characters, and a traffic label of such an app is at
`LABEL--NAME--SPACE.<root domain>`. Names never hold `--`, so these
hosts only meet in one case: app `canary` of space `web` and label
`canary` of app `web` in `default` are both `canary--web`, and the app
keeps the host (the label's app records a `RouteConflict` event).

### Network isolation

On a cluster with the cluster network (`armadad init --cluster-cidr`, ADR
0025), every node keeps apps and spaces apart (ADR 0026):

- A container reaches another app only through its internal name
  (`http://NAME.internal`, `http://NAME.SPACE.internal`): traffic straight
  to another app's container address is dropped, on one node and between
  nodes. Replicas of the same app still reach each other directly.
- A container resolves only the internal names of its own space, and
  its node's proxy routes an internal name only for containers of that
  app's space, whatever `Host` header they send. `ingress.allow` in a
  spec narrows an internal app to the listed apps of its space (see the
  spec reference). Anything else, the node itself included, gets a 404.
- Containers of every space but `default` are isolated from the platform:
  they reach the internet, their node's DNS server, and internal and public
  ingress (TCP apps' ports included, on the bridge gateway only, and only
  where the proxy listens), and nothing else. The nodes, the control plane, the private
  network and every machine on it, and the cloud's metadata service
  (`169.254.169.254`) are out of reach.

`default` is not isolated from the platform unless you turn it on, so apps
that use a database on the private network keep working:

```bash
armada space update default --network-isolation        # once its apps no longer need the private network
armada space update default --network-isolation=false
armada space list                                   # the NETWORK column
```

`armadad doctor` checks that the firewall tables are in place (`isolation`;
the kernel needs nf_tables). Connections opened before a change keep going
until they end. Clusters without the cluster network are not filtered.

### Sharing a cluster

Containers of every space share each node's kernel, so spaces separate
apps you operate together; they do not contain code someone hostile wrote.
For that, use a separate cluster or restricted nodes. Spaces also share the
cluster's capacity: `scale.max` bounds what an app can take, and `armada app
top --spaces` shows what each space uses.

Container output is limited on every node: each container may write 1 MiB
per second (4 MiB at once) to its log, kept in 3 files of 10 MB; `armada
app logs` shows a line such as `[armada: dropped 52428800 bytes of output over
the log rate limit ...]` where output was dropped.

Live logs (`armada app logs` without `--since`) are bounded too: the
cluster serves at most 128 such calls at once, 8 per person or service
(more are refused with `too many log streams are open`), each node streams
at most 32 at once (more get `busy with other log streams`), and a tail
keeps at most 4 MiB of output in a node's memory before it is sent, the
newest lines, however many `--tail` asks for.

### Log history

Each node keeps the output of its app containers after they rotate out or
the container is removed ([ADR 0043](adr/0043-log-history.md)), so a
search finds what an app printed before a deploy, a crash, or a move:

```bash
armada app logs api --since 2h --grep error          # every replica, gone ones included
armada app logs api --since 2026-11-13T09:00:00+07:00 --until 30m --timestamps
armada app logs api --since 1d --replica api-r8-q2k0d --limit 2000
armada app logs api --since 10m -f                   # then keep following live output
armada app logs api -f --grep error --timestamps     # live: only matching lines, filtered on the nodes,
                                                     # and replicas that start later join
```

`--grep` is plain text, ignoring case, and also filters live output. A search returns the newest 500
lines (`--limit`, at most 5000) merged by time across nodes, and each node
reads at most 1 GiB of output for it within 30 seconds, saying so when it
stops early. History lives in the runtime's log directory, readable only
by root, and is kept 7 days and at most 10% of the disk (5 GiB) per node,
the oldest dropped first. A search returns a node's lines only for
replicas that ran on that node, from a record the control plane keeps of
where each replica was created; replicas removed before the servers ran a
release with these records are no longer found by a search:

```bash
armada cluster update --log-retention 336h --log-max-disk 10Gi   # every node, no restart
armada cluster show                                           # log history: ...
```

### Sending logs elsewhere

The [logs guide](guides/logs.md) walks through live logs, searches, and
sending logs to a log store step by step.

Every node can also send its apps' output to a log store
([ADR 0044](adr/0044-log-export.md)), a Loki push URL or an OTLP/HTTP logs
URL, from the moment it is set:

```bash
armada cluster update --log-export loki --log-endpoint https://logs.example.com/loki/api/v1/push \
  --log-export-user 123456 --log-token - < loki-token     # basic authentication
armada cluster update --log-export otlp --log-endpoint https://otlp.example.com/v1/logs \
  --log-token - < otlp-token                               # bearer token
armada cluster update --log-export loki --log-endpoint http://10.0.0.20:3100/loki/api/v1/push \
  --log-export-tenant platform                             # private address: http allowed
armada cluster update --log-export none                       # stop and remove the token
```

The URL must be `https://`, or `http://` to a private IP address, with no
credentials or query in it; the token is read from a file or stdin and
stored encrypted. Loki streams are labelled `app`, `space`, `container`,
`stream`, and `node`, with `replica` and `revision` as structured metadata
(Loki 3 or later); OTLP resources carry `service.name` (app),
`service.namespace` (space), `service.instance.id` (replica),
`service.version` (revision), and `host.name` (node). Each node needs to
reach the endpoint. Delivery is at least once: while the endpoint is down,
output waits in the node's log history and is sent when it answers again,
and `armada cluster events` shows `LogExportFailing` for each node that
cannot send.

A domain serves one space: an app cannot use a domain that an app of
another space uses, and a domain another space left behind needs a
new TXT record. A domain's verification ends when the last app that
names it is deleted, or with its space: a space created again under the
same name, and an app deployed again with the domain, get a new token
and must publish it again.

## Node labels and placement

Nodes carry labels that apps choose them by
([ADR 0014](adr/0014-node-labels-and-placement.md)):

```bash
armada node label raspi-mks region=sulawesi kind=raspi   # set
armada node label raspi-mks kind-                         # remove
armada node join-token --label region=sulawesi           # nodes joining with it get the label
armada node restrict gpu-1                               # only apps that ask for its labels
armada node unrestrict gpu-1
armada node list                                         # LABELS column, "restricted" in STATE
```

Every node also has `armada.os` and `armada.arch`, which its agent
reports, and nodes outside the cluster's first site have `armada.site`,
the site an admin gave them (`armada node join-token --site`, `armada
node site NODE SITE`; [ADR 0050](adr/0050-sites.md)). Nodes of the first
site have no `armada.site`, so give every node a site to spread an app
over sites with it.
Label keys and values are yours to choose; Armada gives no name a meaning.
Apps select nodes with `placement.require` and spread over a label's values
with `placement.spreadBy` (see the
[spec reference](spec-reference.md#placement)). Only admins set labels; a
node cannot label itself.

To survive the loss of a site, label every node with where it is and
spread apps by that label:

```bash
armada node label node-1 site=jakarta
armada node label node-2 site=jakarta
armada node label node-3 site=makassar
```

An app with `placement.spreadBy: site` then runs half of its replicas in
each site. Nodes without the label get none of its replicas, so label
every node.

Changing a node's labels or restricting it moves the replicas it may no
longer run, the same way a drain does: a replacement starts on an allowed
node first, then the old replica is drained. When no allowed node has room,
the replica stays where it is until one does, and `armada app show` says so.

Every replica reserves its `resources.cpu` (100m when unset) and
`resources.memory` on its node, and nodes are never overcommitted; see the
[spec reference](spec-reference.md#resources). Armada keeps 100m of CPU
and 128Mi of memory on each node for itself, and another 100m on control
plane servers. Replicas that no longer fit after an upgrade keep running;
only new ones need room. If a rollout waits for a node, `armada app show`
names what is short: scale another app down, lower its reservation, or add
a node.

Nodes keep only the images they need: every 10 minutes each agent removes
images that no container uses and that no replica assigned to the node
names, once they were pulled more than an hour ago. Rolling back to a
revision whose image is gone pulls it again, so its registry credentials
must still work. A private image already on a node serves only apps whose
credentials fetched it: an app with other credentials, or none, makes the
node ask the registry once whether it may read the image, and the start
fails when the registry refuses or cannot be reached.

Clusters may mix architectures (amd64 and arm64, say): each app stays on
the nodes its image has a variant for, as reported by the first node that
pulls it (`armada revision list APP` shows the platforms). If no node
can run an image, `armada app show` names the platforms it is built for.

Nodes may be far apart: agents cope with latency. Keep the **control plane
servers** close to each other (the same city or region), since every change
needs a round trip between them.

## One agent per node

Every machine runs one agent, `armada-agent.service`, servers included
(`armada-server.service` wants it there; the server runs none itself). The
agent holds a lock on the data directory, so a second agent on a node,
such as an `armadad agent` started by hand beside the unit, refuses to
start and says why: two would take turns replacing each other's
connection to the control plane and fail each other's replicas.

## Container runtimes

A node runs its containers on the supervisor runtime (ADR 0046): the agent
keeps the images itself, and one small `armada-shim` process per app
supervises that app's containers on the node, with no container daemon.
It is the only runtime this release carries: Armada's embedded containerd
(`--runtime embedded`) has left the runtime pack, and `armadad init`,
`join`, and `server join` refuse `--runtime embedded` (`--runtime
supervisor` is still accepted).

The setting is in `agent.json` (`"runtime"`). A node set up on containerd
by an earlier release (`"runtime": "embedded"`, or no runtime) moves to the
supervisor runtime on v0.1.0-alpha.44 **before** it takes this release
([Where an upgrade starts](#where-an-upgrade-starts)): on such a node this
release's agent starts and removes nothing, `armada-runtime` fails, and
`armadad doctor` fails its runtime check, each saying to upgrade through
v0.1.0-alpha.44 first. A node already upgraded while on containerd has two
ways out: install v0.1.0-alpha.44 on it again (`sudo
ARMADA_VERSION=v0.1.0-alpha.44 sh install.sh`), move it there, and
upgrade; or remove it (`armada node delete NODE`, then [wipe
it](#wiping-a-machine)) and join it again, which sets it up on the
supervisor runtime. A node that moved leaves containerd's data in
`/var/lib/armada/containerd`; remove it once the node runs.

Each `armada-shim` is a systemd unit of its own (`armada-shim-*`), so
restarting the agent leaves it and its containers running. If one ends, its
containers end with it and the agent starts them again. A shim that is only
slow to answer keeps its containers: the agent ends them only once the
shim's unit is no longer active (`systemctl status 'armada-shim-*'`).

### crun

The shim creates and runs every container with crun, the OCI runtime in
the runtime pack ([ADR 0056](adr/0056-crun.md)); its state is in
`/run/armada/shim/<shim>/crun`, and each container's record
(`/var/lib/armada/supervisor/containers/<ID>/record.json`) says
`"runtime": "crun"`.

Containers created by releases before v0.1.0-alpha.44 ran on runc, which
crun cannot manage; alpha.44 moved them to crun, and this release's pack
has no runc. A node upgraded before that move finished still has some
(their records name no runtime). Its agent ends them without runc and
creates them again on crun, at its start and in every pass:

- **Replicas** go one per app at a time, apps in parallel. A replica
  whose app has another ready replica (on the node, or on another node
  per the node's proxy configuration) is first reported starting while
  it still runs, so the proxies stop sending it requests, and ended 5
  seconds later; an app's only replica is ended at once, as there is
  nothing to drain to. Ending one: every process in the container's
  cgroup (`/sys/fs/cgroup/armada/<ID>`) is killed and the cgroup removed,
  then the container's network, bundle, root filesystem, and runc's
  state of it (`/run/armada/shim/<shim>/runc/<ID>`). The replica starts
  again on crun right away, reported starting meanwhile, and `armada app
  show` names the restart: "its container was created by runc, which
  this release does not carry; recreated on crun". The app's next
  replica waits until this one runs and is ready, for at most 5 minutes
  (the agent then logs `a replica recreated on crun is not ready; going
  on with its app's next`). An agent restarted in the middle waits the
  same way for a replica created on crun in the last 5 minutes that is
  not ready yet. So an app with more than one replica keeps serving; one
  whose only replica is there is down for about its start time. A runc
  container that already stopped is ended at once.
- **Job attempts** still running are left to end by themselves; finished
  ones leave with the job's history.
- **HAProxy** gets a new container on crun beside the old one (both
  listen on 80 and 443), then the old one is told to stop listening and
  finish its connections, and is stopped after 30 seconds at the latest;
  a failure is tried again 10 minutes later.
- A shim of alpha.44 left holding only such containers is stopped.

The agent's log (`journalctl -u armada-agent`) says `taking a replica
runc created out of service before recreating it on crun` for a drain,
`ended a container runc created; recreating it on crun` and `recreated
a replica on crun` for each, and `moving the proxy
from runc to crun` and `moved the proxy to crun` for HAProxy. To list
what is left on a node:

```bash
sudo grep -L '"runtime":"crun"' /var/lib/armada/supervisor/containers/*/record.json
```

### The container network

Each container joins the node's bridge `armada0` with an address of the
node's subnet. armada-node does that work in the agent's process
([ADR 0058](adr/0058-container-network-in-rust.md)); the agent's log
says `the container network runs in armada-node` when it starts. It gives
the same addresses, names, rules, and files the CNI plugins of earlier
releases gave, so containers they attached keep their network across the
upgrade and are released like any other.

The runtime pack carries no CNI plugins since the release after
v0.1.0-beta.8. A node whose `agent.json` still says
`"containerNetwork": "plugins"` runs armada-node all the same: its agent
logs a warning when it starts and `armadad doctor` warns about it
(`container-net`); remove the line. Any value other than `armada` or
`plugins` is refused: the agent, `armadad runtime reset`, and doctor say
so and name `agent.json`.

### The node's resolver

Containers resolve names through their node's resolver on the bridge
gateway: it answers `<app>.internal` for apps of the container's own space
and forwards every other name to the machine's resolvers (ADR 0007,
ADR 0026). It is `armada-dns`, a program from the runtime pack in a systemd
unit of its own (`armada-dns-*`, ADR 0053), so it keeps answering while
`armadad` restarts; the agent tells it the apps and the node's containers
and starts it again if it stops. Builds without the runtime pack run the
resolver inside `armadad` instead.

```bash
systemctl status 'armada-dns-*'
journalctl -u 'armada-dns-*'
```

## Deleting an app

```sh
armada app delete web --yes
```

The app stops taking new requests at once, its replicas drain like those of any
rollout, and then the app is gone with its revisions and secrets. This cannot be
undone; `armada app list` shows the app as being removed until then, and creating
the same name waits until it is gone.

Its volumes and their data stay. Delete them with `armada volume delete`, or
create the same name again to use them. A space can be deleted once it holds no
apps and no volumes.

## Init containers and sidecars

A replica can run more containers beside the app's own: init containers
that finish before it starts, and sidecars that run with it on its
localhost ([ADR 0038](adr/0038-init-containers-and-sidecars.md); see the
[spec reference](spec-reference.md#initcontainers-sidecars)).

- **A replica stuck starting.** While its init containers run, a replica is
  `starting`. Follow one with `armada app logs APP --container NAME -f`.
- **A failed init container** shows in `armada app show` and
  `armada app events` as `init container NAME exited with code N`. The
  replica's containers are kept until the next attempt, which comes after the
  same growing delay as a crash (1s, 2s, 4s, up to 5 minutes), so
  `armada app logs APP --container NAME` still has its output. Each attempt
  runs every init container again: write them so they can run more than once
  (a migration that skips what is applied, for example).
- **A sidecar that exits** restarts its replica, with the message
  `sidecar NAME exited with code N`.
- **Upgrades.** The state layout changes for them (schema 10), so the
  upgraded servers lead once every server is upgraded. Replicas with init
  containers or sidecars are only placed on nodes whose agent runs them;
  until nodes are upgraded, `armada app show` says no node fits.

## Container network

Every node's containers live on the node's own bridge subnet, a /24 of
the cluster CIDR (`armadad init --cluster-cidr`, default `10.120.0.0/16`,
[ADR 0025](adr/0025-cluster-network.md)). The leader gives a node its
subnet when it joins, and `armadad join` prints it. A node removed from the
cluster frees its subnet for the next one. The cluster CIDR is set once,
holds from 16 (a /20) to 4096 (a /12) nodes, must be a private range, and
must not contain the nodes' private IPs or overlap routes on them
(`armadad doctor` checks the node's subnet).

A node takes at most 250 replicas, whatever CPU and memory it has left: a /24
has no more addresses to give. With every node at that limit, new replicas wait and
`armada app show` says so. Add a node to make room.

Container addresses are unique in the cluster, and the bridge's gateway
(where `<app>.internal` and the node's DNS answer) differs per node. Every
Linux node routes the other nodes' subnets over its `armada-net` interface,
so containers and nodes reach a container on any node at its own address,
and a replica sees the caller's real address. `armadad init --network`
chooses how that traffic travels; `plain` and `wireguard` can be switched
later on a running cluster (below):

| Mode | Tunnel | Port to allow between nodes | Overhead |
| --- | --- | --- | --- |
| `plain` (default) | VXLAN, not encrypted | UDP 4789 | 50 bytes |
| `wireguard` | WireGuard, encrypted and authenticated | UDP 51820 | 80 bytes |
| `mesh` | WireGuard between the nodes' public addresses, carrying everything between nodes | UDP 51820, from anywhere | 80 bytes |

Choose `wireguard` when you do not trust the private network (shared or
provider-managed networks) or must encrypt traffic between machines. It
costs CPU on every node that sends or receives traffic between nodes:
measured on two machines with two dedicated vCPUs each, about 2.3 Gbit/s
between containers of two nodes against 3.4 Gbit/s in `plain`, 88 MB/s
against 148 MB/s for a large upload through HAProxy, and about 30% fewer
requests per second to a replica on the other node, with twice the CPU
for the same transfer. Calls between apps that stay on their node
(local-first routing) do not pay it. The mode needs the kernel's
WireGuard (Linux 5.6 or later): on a machine without it the node's
cluster network fails and `armadad doctor` says so.

Allow the mode's port between the nodes in the provider firewall; Armada
accepts it on each node only on the private IP and only from the other
nodes (in the `mesh` mode, from anywhere).

The `mesh` mode is for machines with no private network between them
([guide](guides/machines-without-a-private-network.md), ADR 0049). Each
node has a mesh address (from `--mesh-cidr`, default `10.122.0.0/16`) in
place of a private IP, held only on `armada-net`, and an endpoint, its
public IPv4 address (`--endpoint` on `init` and `join`, else the only one
on its interfaces; `sudo armadad endpoint set IP` changes it later, for
instance when the provider gives the machine a new address). The control plane API, the state's member, HTTP-01 forwarding, and
metrics listen on mesh addresses, so nothing but 80, 443, and UDP 51820
faces the internet; packets for the mesh range that arrive anywhere but
the tunnel are dropped. Machines join over the leader's endpoint: its
join listener (TCP 7444) opens only while a join token is unused and
unexpired, and closes once the last one is used. Mesh tokens last 10
minutes by default and at most an hour, and `join-token --from IP`
makes the listener close connections from any other address. Each node
keeps the last peer list in `mesh.json` in the data directory and brings
the tunnel up from it before armada-kv or the agent start, so a cluster comes
back when every machine restarts at once; a node with no list (restored
from a backup) comes up alone and gets its peers from the control plane.
The mode needs the kernel's WireGuard (no userspace fallback), and is
chosen only at `init`. In the `wireguard` mode each node keeps its key in `network.key` in
the data directory (not in backups; a restored node makes a new one) and
announces the public half; a node that announces another node's key is
refused. To give a node a new key, run `armada node rotate-key NODE` (the
node must be connected); its `NetworkKeyRotated` event says when the other
nodes have it.

### Sites

A `plain` or `wireguard` cluster can take machines from more than one
place, each with its own private network ([ADR 0050](adr/0050-sites.md); task guide: [Machines in more than one site](guides/more-than-one-site.md)).
Nodes in one site reach each other in the cluster's mode; nodes in
different sites always reach each other over WireGuard between their
endpoints (their public IPv4 addresses, `sudo armadad endpoint set IP` on a
machine whose address is not on its interfaces). The cluster's first site
has no name; give the others one:

```bash
armada node join-token --site office     # a machine joining from the office
armada node site NODE office             # move a node; --clear for the first site
```

A machine of another site joins over the leader's endpoint, as in a
`mesh` cluster: the join listener (TCP 7444) opens there only while a
token for another site is unused and unexpired, those tokens last 10
minutes by default and at most an hour, and `--from IP` limits the
listener to the machine's address. The machine joins with its private IP
and brings up its tunnels to the other sites before its agent starts. The
leader needs an endpoint for this, and every node with peers in another
site needs one: allow UDP 51820 to every node from anywhere, which the
nodes accept once a cluster has a second site. Node addresses must be
unique across sites.

A server joins another site the same way, with `armada server join-token
--site office` and `armadad server join` on the machine: its member of the state
and API listen on its node address, which the other servers reach over
WireGuard. Every write waits for a majority of servers, so keep the
servers in one site, or in sites close together.

A machine with no private network (or whose private IP another node
already holds: `armadad join --no-private-ip`) gets a mesh address instead,
and every other node, in its site or not, reaches it over WireGuard. Mesh
addresses come from `10.122.0.0/16`, recorded with the first such node. If
a private network of the cluster uses that range, pick another before then:

```bash
armada cluster update --mesh-cidr 10.123.0.0/16
```

`armadad doctor` on a node with peers in other sites checks their
WireGuard handshakes (`network-sites` in a `plain` cluster), and warns
(`sites`) when another site's node address lies inside one of the node's
local networks: the node reaches that address through the tunnel, so a
host on its local network at the same address becomes unreachable from it.
Join such a node again with `--no-private-ip` to give it a mesh address.

### Switching between plain and wireguard

A running cluster switches between `plain` and `wireguard` without
stopping traffic ([ADR 0050](adr/0050-sites.md)):

```bash
armada cluster update --network wireguard
armada cluster status        # how far it is, and the nodes it waits for
```

Allow the new mode's port between the nodes first (UDP 51820 for
`wireguard`, UDP 4789 for `plain`). The switch goes in three steps:

1. Every node brings the new tunnel up beside the current one, on
   `armada-next`, and checks that it reaches every other node through it.
   `armada cluster status` names the nodes that do not reach some peer yet,
   which usually means the port is closed in the provider's firewall.
2. Once every node reaches every other, the routes move to the new tunnel.
   The old one stays up until every node has moved.
3. The old tunnel goes and `armada-next` becomes `armada-net`, which takes
   the interface down for a moment.

A switch waits for every node that is connected, and for a disconnected
one until it counts as lost; a lost node takes the new mode when it comes
back. Every node must run an Armada that knows switches, and a switch to
`wireguard` needs the kernel's WireGuard on every node. Running `armada
cluster update --network` with the current mode during the first step gives
the switch up; once the routes move, it finishes. Each step is an event
(`armada cluster events`). `mesh` clusters cannot switch: their nodes'
addresses depend on the mode. A switch changes only how the first site's
nodes reach each other, so it is refused while a node is in another site
(`armada node site NODE --clear` first), and no node changes site while a
switch runs.

The tunnel takes its overhead from each packet: the bridge and containers
get the MTU of the interface that holds the private IP less 50 or 80 (at
least 1280 is required). Containers created before the node joined the tunnel keep
their old MTU until they are replaced. After a switch to `wireguard`, the
bridge and the containers keep VXLAN's larger MTU; containers created after
the agent's next start get the new one. In every mode each node clamps the
TCP segment size of connections leaving through the tunnel to its MTU, so
TCP traffic is not affected. `armadad doctor` shows the MTU,
whether `armada-net` is up and routes every other node, and in the
`wireguard` mode whether every peer has a recent handshake. `armadad runtime
reset` on a removed node takes the interface and its firewall rules off.

Replicas publish no port: the agent reports each at its own address and
the app's port (`armada app show` shows `10.120.x.y:PORT`), and every node's
HAProxy reaches it there, through the tunnel for other nodes' replicas.
Other machines on the private network cannot reach containers at all, not
even by routing a node's subnet through its private IP. Replicas started
before a node joined the tunnel keep their published port until they are
replaced. Clusters created
by an Armada without the cluster network keep one bridge subnet on every
node (`--container-subnet`, default `10.121.0.0/24`).

### The cluster network in armada-node

Every node sets up its cluster network (the tunnels, routes, firewall
rules, and isolation tables) through the runtime pack's `armada-node`
(ADR 0054), and `armadad doctor` and `armadad runtime reset` use it too.
A pass that fails is logged with its reason and tried again on the next
one. The `wireguard` and `mesh` modes, and nodes of another site, need
the kernel's WireGuard (Linux 5.6 or later): without it the pass fails
and `armadad doctor` says so.

### Containers in armada-node

On a node that runs the supervisor runtime, armada-node keeps the node's
images (`/var/lib/armada/node/images`) and runs its containers' root
filesystems, bundles, and `armada-shim` requests, samples what the
replicas use (once per round for all of them), reads the Redis and
RabbitMQ queues queue rules and queue-triggered jobs count, from inside
the replica's or the job's network namespace, starts the processes
`armada app exec`, command probes, and queue commands run in containers,
mounts and unmounts NFS volumes, and keeps the connection tracking limit
raised. The agent keeps building each container, running its network and
logs, carrying the input and output of every exec, and resolving a
broker's name. Nodes still on containerd run none of this
([Container runtimes](#container-runtimes), above).

### Volume archives and backups in armada-node

`armada volume backup` and `armada volume restore` archives, and the
volume sizes nodes report every minute, are made by the runtime pack's
`armada-node` on every node; the agent carries the archives between the
node and the client. Volume backups to a bucket (`volumes[].backup`,
`armada snapshot create`, `armada snapshot list`, `armada volume restore
--snapshot`) are made, listed, pruned, and restored by `armada-node` the
same way. An operation that fails says why and
can be run again. The control plane's own backups (`cluster update
--backup-url`) are made by the leader.

## Host firewall

Armada binds its ports to the private address and leaves the machine's own
firewall alone. When the machines run one (ufw, or nftables or iptables
rules of your own), it has to let through:

| Traffic | Why |
| --- | --- |
| 80 and 443/tcp from anywhere | HAProxy, on every node |
| Everything from the cluster's other machines, on the private interface | The control plane API, armada-kv, joins, HTTP-01 challenges forwarded to the leader, and the cluster network (see the [ports](quickstart.md#what-you-need)) |
| 53 (UDP and TCP) and 80/tcp in on `armada0` | Containers asking the node's resolver, and calling `<app>.internal` |
| The port of every internal TCP app in on `armada0` | Containers calling a [TCP app](#tcp-apps-inside-the-cluster) |
| The metrics port, once set, on **every** server | The scraper; only the leader answers, and any server can become the leader ([metrics](#metrics)) |

With ufw, on a machine whose private interface is `eth1`, in a cluster
whose other machines are `10.0.0.6` and `10.0.0.7` and whose Prometheus
is at `10.0.0.9`:

```bash
sudo ufw allow 80/tcp
sudo ufw allow 443/tcp
sudo ufw allow in on eth1 from 10.0.0.6           # each other machine of the cluster
sudo ufw allow in on eth1 from 10.0.0.7
sudo ufw allow in on armada0 to any port 53
sudo ufw allow in on armada0 to any port 80 proto tcp
sudo ufw allow from 10.0.0.9 to any port 9443 proto tcp   # on every server
```

An app inside the cluster that reads the metrics endpoint connects from its
container's address, not its node's: allow the cluster CIDR
(`10.120.0.0/16` unless `armadad init --cluster-cidr` set another) to the
metrics port on every server instead. Only containers of a space that is
not isolated from the platform reach the servers at all
([network isolation](#network-isolation)).

Traffic between containers and out of them is forwarded through Armada's
own rules, which come before ufw's, so ufw's `deny (routed)` default can
stay. `armadad doctor` (`firewall`) warns when ufw is active without the
two `armada0` rules. A server or node added later needs the rules too,
and the existing machines need a rule for it.

## How requests reach replicas

Every node's HAProxy serves the app's public domains and `<app>.internal`,
and sends each request to one of the app's ready replicas
([ADR 0024](adr/0024-local-first-routing.md)). Calls between apps
(`<app>.internal`) prefer the replicas on the caller's node while they are
about as busy as the others: at low load such a call never leaves the node,
and under load, or with no replica up on the node, the others take the
excess. Public requests take turns over every replica, wherever they
arrive, and under load a node's own replicas take about a tenth more. Apps that split traffic between
revisions are balanced over every replica by weight instead.

Pointing public DNS at every node that should take traffic still spreads
the work of the proxies themselves.

An app that keeps sessions in a replica's memory can set `ingress.sticky:
true` (`armada app deploy APP --sticky`): a cookie sends each client back to
the replica it reached first, on every node
([ADR 0036](adr/0036-sticky-sessions.md)). Such an app has no local-first
routing. A client whose replica is gone moves to another one.

Long-lived connections have their own limits: a silent WebSocket closes after
1 hour, and the old proxy process that a reload leaves behind for open
connections stops at most 1 hour after the reload, closing what it still holds.
See [`ingress`](spec-reference.md#ingress) for what clients should do.

### Behind a proxy or CDN

Public ingress removes the headers that name a client's address
(`Forwarded`, `X-Forwarded-For`, `CF-Connecting-IP`, `True-Client-IP`),
then adds the connection's own address to `X-Forwarded-For`, so an app sees
who really connected and nobody can claim another address. It also sets
**`X-Real-IP`** on every request to the client's address, worked out the
same way as for [client address rules](#who-may-reach-an-app) (the
connection, or behind trusted proxies the last address they appended),
replacing whatever the request carried; apps should read that one header.
A trusted proxy that names no valid client leaves no `X-Real-IP`. Calls
through `<app>.internal` get none. When a proxy or CDN sits in front of
your nodes, list its address ranges so requests from it keep those headers
and `X-Real-IP` names the visitor:

```bash
armada cluster update --trusted-proxies 192.0.2.0/24,198.51.100.0/24
armada cluster update --trusted-proxies ""    # no proxy trusted again
```

Requests from anywhere else still lose them. A range that matches every
address is refused. The cluster's own container addresses are never
trusted: a range that holds them, such as `10.0.0.0/8`, trusts the rest of
the range, and a range inside them is refused. A cluster without a cluster
network whose agents use another `--container-subnet` than the default
`10.121.0.0/24` should leave that subnet out of the list. The list is a cluster setting, audited, and applied with a
proxy reload. Keep it current with the provider's published ranges.

**A TCP load balancer** that forwards connections without looking at
HTTP, and replaces the client's address with its own, hides the client
from every header. If it can send the PROXY protocol (v1 or v2), turn that
on in the load balancer and list its addresses:

```bash
armada cluster update --proxy-protocol 10.0.0.0/24
armada cluster update --proxy-protocol ""     # off again
```

Connections from those ranges must then start with the PROXY header, on
port 80 and 443 alike; the client it names counts as the connection's own
address, for `X-Real-IP`, `X-Forwarded-For`, client address rules, and the
trusted proxies above. Connections from anywhere else must not send one, so
nobody else can name a client. List the load balancer's own addresses (the
ones it connects to the nodes from), never a range clients connect from;
container addresses are never listed, like trusted proxies. Turn it on in
the load balancer and in Armada together: until both agree, connections
from the load balancer fail.

To stop clients going around the proxy altogether, limit ports 80 and 443 on
the nodes to the same ranges in your firewall: HAProxy runs on the host's
network, so firewall rules on the host apply to it.

The internal frontend leaves these headers alone, so an app that proxies to
another one can pass its client's address on.

### Browsers on other origins

A web app on `https://app.example.com` that calls an API on another origin
needs the API to allow it. `ingress.cors` does that in the proxy
([ADR 0037](adr/0037-cors.md)):

```bash
armada app deploy api --cors-origin https://app.example.com --cors-origin http://localhost:3000
armada app deploy api --no-cors
```

Methods, headers, `maxAge`, and `allowCredentials` go in the spec file. The
proxy answers preflight `OPTIONS` requests itself (they never reach the app
or wake it) and adds `Access-Control-Allow-Origin` with the exact listed
origin. CORS only tells browsers what pages may read. It keeps no other
client out: use `ipAllow` or the app's own authentication for that.

### Who may reach an app

`ingress.ipAllow` lets only some clients reach an external app, and
`ingress.ipDeny` keeps some out
([ADR 0035](adr/0035-client-address-rules.md)):

```bash
armada app deploy admin --ip-allow '203.0.113.0/24,name=office,description=the VPN the admins use' --ip-allow 2001:db8::/32   # replaces the list
armada app deploy shop --ip-deny 198.51.100.7
armada app deploy admin --no-ip-rules                                       # everyone again
```

- **Names.** In the spec each rule can be `{range, name, description}`, so
  others know what a range is for. `armada app show` lists them:

  ```
  Allowed from:  203.0.113.0/24  office: the VPN the admins use
                 2001:db8::/32
  ```

- **Refused clients** get `403` from the proxy. The app never sees them, and
  an app scaled to zero stays asleep. Calls through `<app>.internal` are
  not affected; `allow` chooses those.
- **Which address is checked.**
  - The connection's own address, unless the connection comes from a
    trusted proxy.
  - Then the **last** address in `X-Forwarded-For`, the one that proxy
    appended. What a client writes before it does not count. A trusted
    proxy in that spot is stepped over, up to four in a row.
  - No other header (`Forwarded`, `X-Real-IP`, a CDN's own) is read.
  - Apps get the same address in `X-Real-IP`.
- **Fail closed.** A trusted proxy that sends no valid `X-Forwarded-For`
  gets `403` for apps with rules, in both modes.
- **The rules are only as strict as your trusted proxies.** A shared CDN
  that lets its customers make requests to your nodes can bring any of them
  in from its own addresses. Trust only proxies whose appended address you
  rely on.
- **To check what a client sees**, run
  `curl -s -o /dev/null -w '%{http_code}' https://admin.example.org/` from
  that client.

### TCP apps inside the cluster

A database, broker, or cache that other apps of its space use takes plain
TCP through each node's proxy ([ADR 0039](adr/0039-internal-tcp-ingress.md)):

```bash
armada app deploy db --image postgres:17 --port 5432 --ingress internal --protocol tcp --space shop
# the apps of space shop connect to db.shop.internal:5432
```

- **Never from outside.** The proxy listens for TCP apps only on each node's
  bridge gateway, which only that node's containers reach. Nothing opens on
  the node's private or public addresses; for clients outside the cluster,
  run them as apps or use an HTTP API.
- **One app per port and space.** Another app of the space cannot take
  the same port (the deploy is refused); another space can, because the
  caller's space picks the app. `allow` narrows the callers as for HTTP;
  a refused caller's connection is closed at once.
- **Needs the cluster network** (`armadad init --cluster-cidr`): the proxy
  knows its callers only there.
- **Idle connections** close after an hour without data in either
  direction, and connections opened before a reload of the proxy (a new
  app, a port or `allow` change) close at most an hour after it. Connection
  pools should use TCP keepalives or reconnect.
- **A port another program has.** When a program on a node already listens
  on the app's port on every address, that node's proxy leaves the port out
  rather than fail to reload, and the agent logs `another program listens on
  these TCP ports`. Callers on that node get no connection until the port is
  free. Armada's own ports (22, 53, 80, 443, 2379, 2380, 4789, 7443, 7444,
  7445, 7446, 7480, 8404, 51820) are refused in the spec.
- **To check from an app**, run
  `armada app exec api --space shop -- nc -zv db.shop.internal 5432`, if
  its image has `nc`.

## Running commands in replicas

`armada app exec` runs a command in one replica of an app and exits with the
command's exit code ([ADR 0015](adr/0015-exec.md)):

```bash
armada app exec web                               # a shell (/bin/sh)
armada app exec web -- cat /etc/resolv.conf       # one command, stdout and stderr kept apart
armada app exec web -i -- sh -c 'cat > /tmp/x' < x # pass standard input
armada app exec web --replica 5muie -- env        # a specific replica (armada replica list web)
```

- Without `--replica`, Armada picks a running, ready replica of the
  serving revision. `--replica` takes the short name `armada replica list`
  prints (the end of the replica ID) or the full ID.
- From a terminal, the command gets standard input and a terminal of its
  own; `-i=false` or `-t=false` turns either off, and without a terminal
  `-i` passes standard input.
- `--container NAME` runs the command in one of the replica's sidecars
  instead of the app's own container
  ([ADR 0038](adr/0038-init-containers-and-sidecars.md)). Init containers
  have run to their end; read what they printed with
  `armada app logs APP --container NAME`.
- The command runs with the container's own user, capabilities,
  `no-new-privileges`, seccomp profile, limits, and namespaces; there is no
  option to run it with more privileges.
- Exec is for diagnosis. What a command changes inside a container is lost
  when the replica is replaced; change the spec or the image instead.
- Every session is recorded in the audit log with the admin, the app, the
  replica, and the command's name, never its arguments. Still, prefer
  reading secret values from files over passing them as arguments.
- A node runs at most 8 sessions at once, and a session without input or
  output for 30 minutes is ended. Sessions also end when the control
  plane's leader changes.

## Resource usage

`armada app top` and `armada node top` show what replicas use, from samples
every agent takes every 10 seconds ([ADR 0016](adr/0016-top.md)):

```bash
armada app top              # per app of the space (-A: every space)
armada app top web          # per replica of web
armada node top             # per node
armada app top --spaces   # per space, with requests and egress
armada app top web -o json  # with the time of each sample
```

```
REPLICA          NODE   STATE    CPU        MEMORY
web-r1-5muie     node1  running  37m/250m   61Mi/256Mi
web-r1-q2k0d     node2  running  41m/250m   58Mi/256Mi
```

- CPU is `used/reserved` in millicores, averaged over the last 10 seconds.
  The reservation (`resources.cpu`, 100m by default) is also the limit when
  the app sets one; a replica may use more than its reservation when the
  node has CPU to spare and no limit is set.
- Memory is `used/limit`: memory in use without page cache the kernel can
  reclaim, the figure that counts toward the limit. A replica that stays
  close to its limit is killed and restarted when it goes over; raise
  `resources.memory`.
- `armada node top` shows what each node's replicas use and reserve, and
  what the node can give replicas after what Armada keeps for itself.
- A replica with sidecars or init containers counts them all: its use is
  the sum of its containers, and its reservation covers its container and
  sidecars, or its largest init container if that is more
  ([ADR 0038](adr/0038-init-containers-and-sidecars.md)).
- `--spaces` adds up each space's replicas and volumes, and counts the
  requests the proxies sent to its replicas and the bytes its containers
  sent over their network, replies and traffic to other replicas included.
  A user or service without `cluster-admin` sees only the spaces it
  holds a role in.
- Requests and egress count from when the control plane's leader started
  (`countedSince` in `-o json`), and start over when the leader changes. They are
  sums of samples: what a container sends in its first and last 10 seconds
  can be missed, and so can what the last sample before a lost connection
  or a crashed proxy did not cover. For history, scrape the
  [metrics](#metrics) and use `rate()` or `increase()`.
- `-` means no recent sample: the replica is not running yet or the node is
  disconnected. Numbers appear 10 to 20 seconds after a replica starts or
  the control plane's leader changes, since samples are kept in the
  leader's memory only.

## Autoscaling

An app with `scale.rules` scales itself between `scale.min` and
`scale.max` ([ADR 0020](adr/0020-autoscaling.md); rules in the
[spec reference](spec-reference.md#autoscaling)).
Change the bounds with `armada app deploy web --min 3` (at least three
running) or `--max`; `armada app deploy web --no-autoscale --min 3` stops
autoscaling at a fixed count and removes the rules. A later `app deploy --file` sets the bounds
the file names again.

```
$ armada app show web
Name:       web
Revision:   web--r4
Image:      ghcr.io/acme/web:1.4
Ready:      4/4
Ingress:    external
Autoscale:  2-10 replicas, http 41/50, cpu 38%/70%: steady: http 41 of 50 per replica, cpu 38 of 70%
...
```

`armada app deploy web --min 2 --max 10 --scale-http 50` sets bounds and one
rule from the command line; more rules go in the spec file.

- **Rules with no data.** A rule shows `-` while it has no data. CPU and
  memory need the runtime to sample containers (`armada app top`). `http` needs
  a proxy on at least one node.
- **Events.** Scaling is recorded as `ScaledUp` or `ScaledDown` events, and
  audited as `armada:autoscaler`.
- **Capacity.** Plan room for `scale.max`, because replicas reserve CPU and
  memory as usual. Replicas that do not fit wait, with an `Unschedulable`
  event.
- **Leader changes.** After the leader changes, the app does not scale
  down for 5 minutes.
- **Scale to zero.** Apps with `scale.min: 0` show `0/0` and
  `scaled to zero; the next request wakes it` while asleep. `armada app
  events` shows `ScaledToZero`, and `Woken` with the node whose proxy took the
  request. The first request after a quiet period waits for a whole cold
  start, so keep `min: 1` for apps where that delay matters.
- **Queues** ([ADR 0034](adr/0034-queue-and-schedule-autoscaling.md)). A
  `queue` rule's command runs every 15 seconds in one ready replica per
  node and prints the queue's length. `app show` reads like
  `queue 450/100 per replica`. While the command fails or prints something
  other than a number, the rule shows `-` and the app holds. Run the command
  yourself with `armada app exec APP -- CMD` to see what it prints. The
  agent logs only that it failed, never the command or its output.
  `redis` and `rabbitmq` rules read the list or queue themselves, from inside
  a replica's network. While they show `-`, check that the app reaches the
  broker with the URL in its secret. The agent's debug log names the kind of
  failure (unreachable, refused credentials, unexpected answer, missing
  queue), never the URL.
- **Schedules.** A `schedule` rule shows `schedule 3 until Wed 18:00` while
  its window is open, and `schedule 3 (closed)` otherwise. After a window
  closes, the count falls through the usual 5 minutes.
- **No ready replicas.** The autoscaler counts only ready replicas. If
  every replica fails its readiness probe under load, it holds until one is
  ready again, so give replicas enough CPU to answer their probes when
  busy.
- **Alerts.** Watch `armada_app_replicas_desired` reach the max.

## Traffic splitting

Apps with `revisions.mode: multiple` split their requests between
revisions ([ADR 0022](adr/0022-traffic-splitting.md); fields in the
[spec reference](spec-reference.md#revisions)). A canary looks like this:

```bash
armada app deploy web --file web.yaml   # traffic: web--r3 90, latest 10 (label canary)
armada app show web                     # the split, replicas per revision, the label's URL
armada app traffic web r3=50 r4=50      # more traffic to the new revision
armada app traffic web r4=100           # all of it; r3 drains and stops
```

```
Traffic:  web--r3 90%, web--r4 10% (canary)
URLs:     https://web.example.com/
          https://canary--web.example.com/ (web--r4)
```

- **Comparing revisions.** `armada app logs`, `armada app top`, and the replica
  metrics carry the revision. `armada_app_traffic_weight` shows the split.
- **Events and audit.** Each change is a `TrafficChanged` event and an
  audit entry.
- **Lasting changes.** `armada app traffic` lasts until the next update, so
  put lasting weights in the spec.
- **Finishing.** To finish a canary, update the app with the spec in single
  mode. That
  is a rolling update, and every revision in the traffic serves until the
  new one is ready.
- **Capacity.** Every revision in the traffic runs at least one replica and
  reserves its CPU and memory.

## Jobs

Jobs run a container to completion, on demand, on a schedule, or from a queue
([ADR 0019](adr/0019-jobs.md); fields in the
[spec reference](spec-reference.md#jobs)):

```bash
armada job deploy --file backup.yaml   # kind: job (or from flags: --image, --schedule, ...)
armada job deploy db-backup --schedule "0 2 * * *"   # changes apply to the next runs
armada job start db-backup               # start a run now
armada job start db-backup --wait        # and wait: exits non-zero unless the run succeeded
armada job list                        # schedule, latest run, next run
armada job show db-backup              # one job; -o yaml prints its spec
armada run list db-backup          # runs, newest first
armada job logs db-backup              # the newest run's output (--run N for another)
armada job cancel db-backup            # stop the active run
armada job delete db-backup            # delete the job, its runs, and their logs
```

```
RUN  STATE      TRIGGER   ATTEMPTS  NODE   STARTED  DURATION  EXIT  MESSAGE
12   succeeded  schedule  1         node2  7h ago   2m        0     -
11   failed     schedule  3         node1  1d ago   30m       -     timed out after 30m0s
```

- Runs go to nodes that the job's placement allows and that have room for
  its reservation, like replicas. A run that cannot be placed waits, and
  fails when its timeout passes.
- A failed attempt is retried while `retries` allow, possibly on another
  node. Only the latest attempt's logs are kept.
- Runs keep going when their node is drained; a run on a lost node counts
  as failed and is retried.
- Jobs do not appear in `armada app list`. `armada app events JOB` shows
  their runs, and `armada app top` shows the resources a running job uses.
- Alert on `time() - armada_job_last_success_timestamp_seconds > 90000`
  for a daily job that has not succeeded in 25 hours.

### Jobs started by a queue

A job with `trigger.queue` runs while its Redis list or RabbitMQ queue
holds messages ([ADR 0040](adr/0040-queue-triggered-jobs.md)):

```bash
printf 'redis://:%s@redis-01:6379/0' "$PASSWORD" | armada secret set mailer redis-url
armada job deploy --file mailer.yaml    # trigger.queue, perRun, parallelism
armada job show mailer
```

```
Trigger:      redis list mail:outbox, 50 per run, at most 5 at once, read every 30s
Queue:        120 waiting, read 12s ago from node2
```

- One node reads each job's queue, from a network sandbox: a network
  namespace with an address of the node's subnet that the firewall treats
  as one of the job's containers, and no process. The node is one the job
  may run on, connected, and on the cluster network; `armada job show`
  names it. When it goes, another takes over.
- Each reading starts ⌈length ÷ `perRun`⌉ runs at most `parallelism`, less
  the active ones. A run should take its batch and exit.
- The broker must be reachable from the job's space, as from its
  containers: in an isolated space, not on a node's own address or outside
  the cluster's private ranges. `Queue: not read yet` that lasts means the
  sandbox cannot reach it, or the URL is wrong; the cluster records a
  `QueueReadFailed` event naming the node and the kind of failure (refused
  credentials, a refused virtual host, an authentication mechanism the
  URL names but no reader supports or the broker does not offer, a broker
  out of reach, ...; never the URL), and the agent's log on that node says
  the same.
- In a URL, a user without a password logs in with an empty password:
  `amqp://worker@mq/` is the user `worker` with no password, not the
  default `guest`, and `redis://worker@redis/` sends `AUTH worker ""` (an
  ACL user marked `nopass` takes it). A URL must name its host.
- `Queue: not read: no node can` means no connected node of the cluster
  network may run the job (placement, cordons), or every such node already
  reads 64 queues; the cluster records a `QueueUnread` event. Nodes take
  queues one space at a time, so one space's jobs cannot take every place.
- Triggers need a cluster network (`armadad init --network`).
- Sandboxes live in `/run/armada/sandboxes`, one file per job, and are
  removed with the job or by `armadad runtime reset`.
- `armada_job_queue_length{job}` is the last length read; alert when it
  stays high while `armada_job_runs_active` is at `parallelism`.

## Events

`armada cluster events` shows what the cluster did in the last hour
([ADR 0018](adr/0018-event-history.md)): replicas scheduled, started,
restarted, or moved; rollouts started, completed, or failed; nodes
connected, lost, or drained; apps that cannot be placed or that the
autoscaler scaled, scaled to zero, or woke; traffic changes; job runs;
domains and certificates.

```bash
armada cluster events                    # the last hour, everything
armada app events web                    # only web and its replicas
armada app events                        # the space's apps (-A: every space's)
armada cluster events --node node2       # only node2 and its replicas
armada cluster events --since 6h -f      # six hours back, then new events as they happen
armada cluster events -o json            # one JSON object per line
```

```
TIME            KIND         OBJECT                        REASON           COUNT  MESSAGE
10:01:50        rollout      web--r2                       Started              1  rolling out web--r2 (image nginx:1.27)
10:02:11        replica      web-r2-k3j9a                  Restarted            4  restarted: exit code 137
10:58:03        node         node2                         Lost                 1  no contact for 5m0s; moving its replicas
```

- An event that repeats within 10 minutes is counted (`COUNT`) instead of
  shown again; `TIME` is its last occurrence.
- Events are kept for 24 hours, at most 2000 of them, or 20 per app and node on a larger cluster (up to 50,000). For longer history,
  run `armada cluster events -f -o json` into your log system, or alert on
  `armada_events_total` from the metrics endpoint.
- Messages from nodes are shortened to 512 bytes, with control characters
  replaced.

### Alerts

The leader can send a notice about events that need a person, such as a
lost node, a crash, running out of memory, or a failed rollout, job,
certificate, or backup, to Slack, Discord, Telegram, email, or your own
webhook ([ADR 0045](adr/0045-alerts.md)):

```bash
armada alert create ops --type slack --url - < slack-webhook-url
armada alert test ops                                    # a test notice, now
armada alert update ops --space shop             # only shop's apps
armada alert list                                # sent, failed, last error
```

A lasting problem sends one notice when it starts and one when it is
resolved; repeats within 10 minutes are not sent, and a channel gets at
most 20 notices a minute. [Get alerts](guides/alerts.md) walks through
every channel type.

## Metrics

The leader serves Prometheus metrics ([ADR 0017](adr/0017-metrics-endpoint.md))
once a port is set. Every server listens on its own private address, so
the endpoint follows the leader:

```bash
armada cluster update --metrics-port 9443     # 0 turns it off
```

`--metrics-listen IP:PORT` in a server's `/etc/armada/server.env` still picks
another address on that machine.

The endpoint needs a client certificate. Create one for the scraper from any
machine with admin credentials:

```bash
armada metrics credentials prometheus -o /etc/prometheus/armada   # ca.pem, cert.pem, key.pem
```

The key is generated on that machine and never sent to the server. The
certificate (`metrics:prometheus`) can only scrape: the API refuses it. It
lasts a year; create a new one before it expires. Admin certificates may
scrape too. `armada metrics list` shows the scrapers with a valid
certificate, and `armada metrics revoke NAME --yes` refuses every certificate
of a name at once. Certificates created before Armada recorded them (before
v0.1.0-alpha.20) keep working until their name is revoked or given a new
one.

Scrape every server, and open the port to the scraper on every one of
them in the [host firewall](#host-firewall). Only the leader answers, so
exactly one target is up:

```yaml
scrape_configs:
  - job_name: armada
    scheme: https
    tls_config:
      ca_file: /etc/prometheus/armada/ca.pem
      cert_file: /etc/prometheus/armada/cert.pem
      key_file: /etc/prometheus/armada/key.pem
      server_name: armada-server
    static_configs:
      - targets: ["10.0.0.5:9443", "10.0.0.6:9443", "10.0.0.7:9443"]
```

A program of your own that reads the endpoint follows the same rule: give it
every server's address and have it try them in turn until one answers
([monitoring guide](guides/monitoring-and-alerts.md#reading-the-endpoint-from-your-own-program)).

The leader reads the cluster's state for the endpoint at most once every 10
seconds: scrapes in between, from one scraper or several, get the same
values, so the app, replica, node, space, job, and volume metrics may be
up to 10 seconds old. `armada_reconcile_*`, `armada_job_runs_total`,
and `armada_events_total` are always current. A
scrape interval under 10 seconds costs nothing more, but shows nothing new.

| Metric | Labels | Meaning |
| --- | --- | --- |
| `armada_server_leader` | `server` | 1 on the server that serves the endpoint |
| `armada_agents_connected` | | agents connected to the leader |
| `armada_reconcile_duration_seconds` | | histogram of reconcile times |
| `armada_reconcile_errors_total` | | failed reconciles |
| `armada_app_autoscale_current`, `armada_app_autoscale_target` | `app`, `rule` | an autoscaling rule's average per ready replica (absent while unmeasured) and its target |
| `armada_app_traffic_weight` | `app`, `revision` | a revision's percent of the app's requests in multiple revision mode |
| `armada_job_runs_total` | `job`, `result` | job runs that ended: `succeeded`, `failed`, `cancelled`; resets when the leader changes |
| `armada_job_runs_active` | `job` | runs pending or running |
| `armada_job_queue_length` | `job` | the length of the queue that starts the job, as last read (ADR 0040); absent while unread |
| `armada_job_last_success_timestamp_seconds` | `job` | when the newest kept successful run finished |
| `armada_events_total` | `kind`, `reason` | events the leader recorded (see [Events](#events)); resets when the leader changes |
| `armada_app_replicas_desired`, `armada_app_replicas_ready` | `app` | desired replicas, and those running, ready, and not draining |
| `armada_app_rollout` | `app`, `state` | 1 for the current rollout state: `idle`, `progressing`, `failed` |
| `armada_app_replicas_min`, `armada_app_replicas_max` | `app` | an autoscaled app's bounds |
| `armada_app_autoscale_last_scale_timestamp_seconds` | `app` | when the autoscaler last changed the replica count (absent until it does) |
| `armada_revision_info` | `app`, `revision`, `image` | 1 for each revision that serves, rolls out, or still has replicas, with the image its spec names |
| `armada_replica_ready` | `app`, `replica`, `revision`, `node` | 1 when the replica serves |
| `armada_replica_draining` | `app`, `replica`, `node` | 1 while it is out of the proxy and being stopped: an older revision after a rollout, a scale down, or a move to another node. `armada_replica_ready` is 0 then too |
| `armada_replica_state` | `app`, `replica`, `node`, `state` | 1 for its current state: `pending`, `pulling`, `starting`, `running`, `exited`, `failed`, `unknown` |
| `armada_replica_info` | `app`, `replica`, `revision`, `node`, `ip` | 1 for each replica, with the IP address it is reached at (empty until it has one) |
| `armada_replica_start_time_seconds` | `app`, `replica`, `node` | when the replica was scheduled |
| `armada_replica_restarts_total` | `app`, `replica`, `node` | how often its container was recreated (crash, out of memory, failed probe) |
| `armada_replica_last_restart_timestamp_seconds` | `app`, `replica`, `node`, `reason` | when it last was, and why: `exited`, `out_of_memory`, `liveness`, `startup`, `network`, `volume`, `machine_restart` (the machine rebooted), `other`, `unknown` |
| `armada_replica_cpu_usage_cores`, `armada_replica_memory_usage_bytes` | `app`, `replica`, `node` | usage from the latest sample (absent without one) |
| `armada_replica_cpu_reserved_cores`, `armada_replica_cpu_limit_cores`, `armada_replica_memory_limit_bytes` | `app`, `replica`, `node` | reservation and limits (CPU limit only when set) |
| `armada_space_replicas` | `space` | replicas of the space's apps |
| `armada_space_cpu_usage_cores`, `armada_space_memory_usage_bytes` | `space` | what they use (absent without a sample) |
| `armada_space_cpu_reserved_cores`, `armada_space_memory_reserved_bytes` | `space` | what they reserve |
| `armada_space_volume_used_bytes` | `space` | bytes in the space's volumes, from their latest measurements |
| `armada_space_requests_total`, `armada_space_egress_bytes_total` | `space` | requests the proxies sent to its replicas and bytes its containers sent; reset when the leader changes |
| `armada_node_ready`, `armada_node_cordoned` | `node` | node state |
| `armada_node_replicas` | `node` | replicas assigned to the node |
| `armada_node_cpu_allocatable_cores`, `armada_node_memory_allocatable_bytes` | `node` | what the node can give replicas |
| `armada_node_cpu_reserved_cores`, `armada_node_memory_reserved_bytes` | `node` | what its replicas reserve |
| `armada_node_cpu_usage_cores`, `armada_node_memory_usage_bytes` | `node` | what its replicas use |
| `armada_node_conntrack_entries`, `armada_node_conntrack_max` | `node` | connections its kernel tracks, and the limit |
| `armada_volume_used_bytes` | `app`, `volume`, `node` | bytes in a volume's files, from its node's latest measurement |
| `armada_volume_backup_last_success_timestamp_seconds` | `app`, `volume` | when the volume's last backup to its bucket worked ([ADR 0041](adr/0041-volume-backups.md)) |
| `armada_volume_backup_stored_bytes`, `armada_volume_backup_snapshots` | `app`, `volume` | what the volume's repository held after that backup |
| `armada_volume_backup_failing` | `app`, `volume` | 1 while the last backup failed |
| `armada_control_plane_backup_last_success_timestamp_seconds`, `armada_control_plane_backup_last_size_bytes` | | when the control plane's last backup to its bucket worked, and the bytes of its files ([ADR 0051](adr/0051-control-plane-backups.md)) |
| `armada_control_plane_backup_failures_total` | | backups of the control plane that failed since the leader's term began |

Example alerts: `armada_app_replicas_ready < armada_app_replicas_desired`
for 10 minutes, `armada_app_rollout{state="failed"} == 1`,
`armada_replica_memory_usage_bytes / armada_replica_memory_limit_bytes > 0.9`,
`increase(armada_events_total{reason="Restarted"}[10m]) > 3`,
`armada_node_conntrack_entries / armada_node_conntrack_max > 0.8`, and
`armada_node_ready == 0`.

### Connection tracking

The kernel tracks every connection through a node, and keeps a closed one for
two minutes. Past the limit it drops new connections, and clients wait a
second or more for a retransmit, so requests slow down with no error anywhere.
Clients that open a new connection per request fill the table fastest: each
one takes two entries, one on each side of the proxy.

The agent raises `net.netfilter.nf_conntrack_max` to 262144, or to one entry
per 4 KiB of memory on machines under 1 GiB, and never lowers a higher limit.
A full table then takes about 6% of the memory at most. Raise it further with
`sysctl` on nodes that need more; check `dmesg` for `table full` and
`armadad doctor` (`conntrack`), which warns at 80%.

## Volumes

Volumes keep an app's data on the node that runs its single replica
([ADR 0023](adr/0023-persistent-volumes.md); fields in the
[spec reference](spec-reference.md#volumes)). On a node they live in
`/var/lib/armada/volumes/<app>/<name>`.

```bash
armada volume list                                 # app, volume, node, path, size, last backup
armada snapshot list db data                # backups in the volume's bucket (volumes[].backup)
armada snapshot create db data              # back up to the bucket now
armada volume restore db data --snapshot latest    # replace the contents with a backup from the bucket
armada volume backup db data -o db-data.tar.gz     # copy while the app runs
armada volume backup db data -o db-data.tar.gz --stop   # consistent: stops the app meanwhile
armada volume restore db data db-data.tar.gz       # replace the contents; stops the app meanwhile
armada volume delete db data --yes                 # delete the data; only once no spec mounts it
```

A restore needs room: it writes next to the volume first, and refuses a file
that would leave less than 5% of the node's volume file system (at least
1 GiB), or 5% of its inodes, free.

```
APP  VOLUME  NODE   PATH                      USED    LAST BACKUP  BACKUPS        AGE
db   data    node2  /var/lib/postgresql/data  1.2GiB  12m ago      31 (1.9GiB)   14d
```

- **Deploys have downtime.** The old replica stops (after its drain)
  before the new one starts, on the same node. The new replica's images
  are pulled first, while the old one keeps serving (`armada app show`
  lists it as `pulling`, then `pulled`), so the gap is the drain plus the
  start, not the download. If the pull fails, the old replica keeps
  serving and the rollout fails.
- **Live backups may be inconsistent.** Files written during a backup may
  be copied half-written. For databases, use their own dump tool through
  `armada app exec` (for example `armada app exec db -- pg_dump -U postgres app`),
  or `--stop`.
- **Back up regularly, off the node.** `armadad backup` holds where volumes
  are, not their contents. The simplest way is `backup` in the volume's
  spec: the node backs the volume up to a bucket on a schedule, uploading
  only what changed, encrypted, and keeps the backups `keep` names
  ([spec reference](spec-reference.md#volumesbackup)).
  - Keep the key secret's value somewhere outside the cluster too: it is
    the only way to read the backups after losing the cluster.
  - The bucket must accept the node's address. Give the access key only
    the bucket (read, write, list, delete); turning on the bucket's
    versioning or object lock keeps backups even from someone holding
    the key.
  - Alert on `armada_volume_backup_failing` and on
    `armada_volume_backup_last_success_timestamp_seconds` growing old; a
    failure is also a `VolumeBackupFailed` event.
  - A bucket that is full or refuses writes fails new backups and leaves
    the old ones as they are.
  - A backup taken while the app runs fails when the app replaces a file
    or directory just as it is read ("changed while it was read"); the
    next one usually succeeds, and `backup.stop` (or `--stop` for
    archives) avoids it.

  Archives from `armada volume backup` hold the app's data as it is:
  encrypt them like control plane backups. For example, from a machine
  with admin credentials:

  ```bash
  armada volume backup db data -o - | age -r age1yourpublickey... > db-data-$(date +%F).tar.gz.age
  ```

- **Cordoning or draining a node** does not move apps with volumes;
  `armada node delete` refuses a node that holds volumes unless `--force`
  is given.
- **Watch disk use.** There is no quota: alert on
  `armada_volume_used_bytes` against the node's disk.

### NFS volumes

A volume with `nfs` mounts an NFS export
([ADR 0042](adr/0042-nfs-volumes.md), fields in the
[spec reference](spec-reference.md#volumesnfs)).

- **Mounting.** Nodes mount it over NFSv4 (4.2, 4.1, or 4.0) from their
  private addresses, `nosuid,nodev,hard` over TCP, under
  `/var/lib/armada/nfs/<app>/<volume>`; no NFS client package is needed
  beyond the kernel's.
- **Ownership** is the server's: give the export to the user the image
  runs as (with root squash, root in a container is an anonymous user on
  the server).
- **Only cluster-admins** add exports to apps or make them writable;
  deployers may redeploy an app with the exports it has.
- **When the server is away**, processes that read or write the export
  wait until it is back (`hard`) instead of getting errors.
- **Back it up** on the server: Armada's volume backups are for volumes on
  nodes.

### Recovering an app whose node is gone

With `failover: restore` on its volumes, this happens by itself from the
latest backup ([spec reference](spec-reference.md#volumesbackup)); watch for
`VolumeFailedOver` and `VolumeFailoverFailed` events. Such apps stop on a
node that cannot reach the control plane for half the node-lost timeout,
also while the control plane itself is down, and start again once it is
back.

Otherwise, if the node holding an app's volumes is lost for good, the app
stays down until its data is restored somewhere else:

```bash
armada node delete node2 --force                     # if the node is gone for good
armada volume restore db data --snapshot latest --node node3   # from the bucket
armada volume restore db data db-data.tar.gz --node node3       # or from an archive
```

The volume is restored onto `node3` and bound to it, and the app starts
there. This is refused while the old node is still connected, and a restore
from the bucket is refused onto a node the app may not run on (not ready, or
left out by its placement or a restriction), since it is sent the bucket's
credentials and key. Data written after the backup is lost.

## When a node fails

| What fails | What happens |
| --- | --- |
| A node (machine down, network gone) | Requests that hit it are retried on another replica after 2 seconds, and those failures make every other node's HAProxy check it each second, so it is out of rotation within a few seconds while it gets traffic (without traffic, within 30 seconds: other nodes check a node's replicas every 15 seconds, their own every 2). After `--node-lost-timeout` (default 5 minutes) the node is shown as `lost` and its replicas are started on other nodes that their app's placement allows; the old ones are removed once the new ones serve. When the node comes back, its old containers are cleaned up and apps left unevenly spread move replicas back to it, one at a time. See [ADR 0008](adr/0008-self-healing.md) and [ADR 0013](adr/0013-replica-rebalancing.md). |
| HAProxy on a node (crashed or killed) | The agent notices within about 10 seconds and starts a new HAProxy container with the current configuration; that node's public ports are down until it serves again. |
| The node holding an app's volumes | The app stays down: its data is on that node, so it is not started elsewhere. A `VolumeUnavailable` event says so. It comes back with the node, or with a restore onto another node (see [Volumes](#volumes)). With `failover: restore` on its volumes, the leader restores their latest backups on another node after `--node-lost-timeout` and the app starts there (`VolumeFailedOver`); the lost node stopped the app itself after half that time. |
| More than half of the nodes at once | Nothing is rescheduled: the control plane assumes it is the one cut off. Replicas move once enough nodes are reachable again, or with `armada node delete --force`. |
| One of three control plane servers | Another server leads within 1–15 seconds; nothing else changes. Remove the failed server and join a replacement when convenient. |
| The only control plane server, or a majority of them | Apps keep serving: every node's HAProxy and containers keep running. Deploys, scaling, rescheduling, and certificate renewal wait until a majority is back; certificates have weeks of margin. Restore from a backup if the servers are gone. |

Run at least two replicas of anything that must stay up, so a node failure
costs capacity, not availability. Your DNS records point at every node's
public IP; a dead node's IP keeps receiving the share of visitors that DNS
sends it until you remove it or put a health-checked load balancer (from
your provider, or DNS with health checks) in front of the nodes.

## Removing a node

```bash
armada node delete NODE    # on the control plane: moves replicas, revokes the certificate
```

Then, on that node:

```bash
sudo systemctl disable --now armada-agent
sudo armadad runtime reset                  # removes Armada's containers
sudo systemctl disable --now armada-runtime
sudo ip link delete armada0
```

and delete its data directory ([wiping a machine](#wiping-a-machine)).
