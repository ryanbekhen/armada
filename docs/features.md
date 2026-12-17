# Features

Everything Armada does. The [guides](guides/README.md) show each in use, and the [spec reference](spec-reference.md) and [CLI reference](cli/armada.md) list every field and flag.


- **Flags or files.** `armada app deploy` writes a spec from flags or
  takes one from a file; `armada app show -o yaml` exports it, and
  `app deploy --diff` shows what a change would do. Every command is
  `armada NOUN VERB`, the nouns grouped in `armada --help`. Names are easy
  to find: Tab completes apps, replicas, containers, secrets, keys, nodes,
  and the rest from the cluster (`armada completion bash|zsh|fish`),
  `armada replica list` names replicas the short way `--replica` takes
  them, and an error over a wrong name lists the right ones.
  `armada app restart` replaces every replica with the latest secret values.
- **Desired state, reconciled.** The CLI writes what you want; the control
  plane and an agent on every node converge to it and keep it there.
- **Rolling updates and rollback.** Revisions pin the image digest and the
  secret versions. New replicas take traffic only once their probes pass,
  and old ones are drained, not killed.
- **Traffic splitting.** `revisions.mode: multiple` splits requests between
  revisions by weight, with a URL of their own for labelled revisions,
  for canaries and previews.
- **HTTPS by default.** HAProxy on every node, certificates from Let's
  Encrypt (HTTP-01, or DNS-01 with Cloudflare for the root domain and a wildcard), custom
  domains after TXT ownership verification. An app can bring the
  Cloudflare token of its own domains (`ingress.dns`), so they get
  certificates through DNS-01 too, whichever account holds them. On a private network with no
  domain, `cluster update --tls=false` serves apps over plain HTTP on port 80
  under a root domain only your network resolves.
- **Cluster settings in one place.** `armada cluster update` changes
  certificates, the DNS provider, metrics, and timeouts for every server at
  once, and they hold after a failover.
- **Internal services.** `ingress: internal` apps are reachable from any
  container in the cluster at `http://<app>.internal`, never from outside;
  apps of the same space call each other by name alone (`http://<app>`).
  Databases, brokers, and caches take plain TCP with `protocol: tcp`: the
  apps of their space connect to `<app>:<port>`, balanced and
  health checked by each node's proxy, which listens for them only on the
  container bridge. Each node's resolver, `armada-dns`, answers these names
  and forwards the rest; it runs apart from `armadad`, so names keep
  resolving while Armada restarts or upgrades.
- **Client address rules.** `ingress.ipAllow` lets only chosen addresses
  reach an external app, and `ipDeny` keeps some out. Behind a CDN, only
  the address a trusted proxy appended counts, so a client cannot claim
  another one in a header.
- **The client's address in one header.** Every request an app gets from
  outside carries `X-Real-IP`, set by the proxy to the client's address
  (behind a CDN, the visitor's), whatever the request said. Behind a TCP
  load balancer that hides clients, the PROXY protocol from its addresses
  (`cluster update --proxy-protocol`) gives the same.
- **Local-first routing.** Calls between apps go to replicas on the caller's
  node while they are about as busy as the rest, so most never cross the
  network; public requests spread over every replica wherever they arrive.
- **Cluster network.** Each node's containers get their own subnet of one
  private range, routed between nodes over a tunnel on the private
  network, so replicas are reached at their own address and see their
  caller's real one; `--network wireguard` encrypts it, and a running
  cluster switches between the two without stopping traffic. Apps reach
  each other only through their internal names.
- **Mesh clusters.** Machines with only a public address, at one provider
  or several, form a cluster over a WireGuard mesh (`--network mesh`):
  everything between them is encrypted, and only 80, 443, and the
  WireGuard port face the internet, with the join port open only while a
  join token is.
- **Sites.** A cluster spans places with no private network between them,
  such as two data centers or an office and a cloud provider: nodes in a
  site use its private network, nodes in different sites reach each other
  over WireGuard between their public addresses, machines with no private
  network get a mesh address, servers may join from any site, and apps
  stay in a site or spread over sites through the `armada.site` label.
  Machines behind NAT join with no public address; two of them in
  different sites reach each other through a relay the leader picks.
- **Spaces.** Apps, jobs, secrets, domains, and volumes belong to a
  space, so `web` can run in `staging` and in `default` side by side.
  Each space resolves and reaches
  only its own internal names (`ingress.allow` narrows an app to chosen
  callers), and its containers are kept away from the nodes, the private
  network, and the cloud's metadata service.
- **Access control.** People (users) and tools (services) each get a
  certificate under their own name and hold roles: `viewer`, `deployer`,
  or `admin` in a space, `space-creator`, or `cluster-admin`
  (`armada user`, `armada service`, `armada role`). The audit log names them, and one person's access is
  taken back at once.
- **Secrets.** Named sets of keys a space's apps share, encrypted at rest,
  versioned, delivered as env vars or as read-only files on tmpfs;
  `envFrom` turns every key of a secret into variables.
- **One spec, several environments.** `${NAME}` in a spec is filled in
  from `armada app deploy --file web.yaml --vars production.env --var TAG=...`.
- **Logs and exec.** `armada app logs` streams a replica's output, rotated
  and rate limited on the node so no app can flood its disk, and `--since`
  searches each node's bounded log history, replicas that are gone
  included, by time and text; `-f --grep` follows only matching lines,
  from new replicas too; every node can also send all output to Loki
  or an OTLP endpoint, labelled by app, space, replica, revision, and node;
  `armada app exec web` opens a shell in one, with the container's
  own security settings, and every session is audited.
- **Usage.** `armada app top` and `armada node top` show the CPU and
  memory each app, replica, and node uses next to what it reserves, sampled every 10 seconds, and per
  space also its volumes, requests, and egress.
- **Autoscaling.** `scale.rules` keep an app between `scale.min` and
  `scale.max` by requests in progress, CPU, or memory per replica, by the
  length of its queue (a Redis list, a RabbitMQ queue, or any queue a
  command in the app reads), or by a schedule. With
  `scale.min: 0`, an idle app stops its last replica and the next request
  starts it again.
- **Jobs.** `kind: job` runs a container to completion, on demand or on a
  cron schedule with a time zone, with timeouts, retries, and run history.
  A run can be split into indexed tasks that run in parallel, each retried
  on its own.
  A job can also start from a Redis list or RabbitMQ queue: while messages
  wait, runs start, each taking a batch, and nothing runs while it is empty.
- **Volumes.** `volumes` keep an app's data on its node across deploys,
  crashes, and reboots, for databases and uploads; deploys pull the new
  image before the old replica stops. Scheduled backups go to an
  S3-compatible bucket, deduplicated and encrypted, keeping the backups
  `keep` names, and an app whose node is lost comes back on another node
  from its latest backup; `armada volume backup` and `restore` copy a
  volume out and back. A volume can also be an NFS export, shared by any
  number of replicas.
- **Init containers and sidecars.** `initContainers` run to completion
  before an app's container starts (a migration, a seed step); `sidecars`
  run beside it on its localhost (a proxy, a log shipper), with the app's
  volumes and secret files they name and the same security defaults.
- **Events.** `armada cluster events` shows what the cluster did over the last day:
  crashes and restarts, rollouts, lost nodes, replicas moved, certificates;
  `-f` follows new ones.
- **Alerts.** Events that need a person (a lost node, a crash, out of
  memory, a failed rollout, job, certificate, or backup) reach Slack,
  Discord, Telegram, email, or a webhook, with a second notice when the
  problem is resolved; filtered by space and reason, rate limited, and
  tested with `armada alert test`.
- **Metrics.** The leader serves Prometheus metrics (apps, replicas, nodes,
  usage, reconciles) on a private address, only to client certificates that
  `armada metrics credentials` creates; `armada metrics revoke` refuses
  every certificate of a scraper at once.
- **Multiple nodes.** Join with a single-use token; nodes get short-lived
  mTLS certificates that they renew themselves, and servers renew their own. Drain, evacuate, delete.
  Replicas of a lost node are started elsewhere, and apps spread out again,
  one replica at a time, when a node returns or joins.
- **Placement.** Label nodes (by hand or in the join token), keep apps to
  the nodes they require, and spread them evenly over a label's values
  (sites, racks); restricted nodes run only the apps that ask for them. Every node reports its OS, architecture, and container runtime as labels, and apps
  run only on nodes their image is built for. Replicas reserve CPU and
  memory on their node, and no node is overcommitted.
- **Highly available control plane.** One server works; three survive the
  loss of any one. Servers elect a leader, agents and the CLI follow it,
  and certificates are not re-issued on failover.
- **Control plane backups.** The leader backs the control plane up to an
  S3-compatible bucket on a schedule, deduplicated and encrypted with a key
  of yours, keeping the backups `--backup-keep` names; `armadad restore`
  brings one back from the bucket, or from an archive `armadad backup`
  wrote. Old servers that could not be stopped during a restore fence
  themselves as soon as they reach the restored server, so the old
  cluster never runs beside it.
- **Rolling upgrades.** `armada version` and `armadad doctor` say when a
  newer release is out, and `sudo armadad upgrade` installs it, verified,
  on a machine. Upgrade servers, then nodes, one at a time while
  apps keep serving; state migrations wait until every server runs the new
  version, and downgrades onto migrated state are refused.
- **Confined containers.** Dropped capabilities, `no-new-privileges`,
  seccomp, AppArmor or SELinux (each container in its own MCS categories),
  and memory, CPU, and PID limits.


Armada needs Linux machines (cloud instances, VMs, or bare metal) with a
private network between them, and nothing else: `armadad` embeds its own
container runtime (crun and Armada's own supervisor and container network, with no
container daemon, which holds less memory per node)
and its state store (armada-kv, Armada's own; ADR 0057)
([operations guide](operations.md#container-runtimes)).
The `armada` client needs no root and also runs on macOS, and on Windows
inside WSL 2. From outside the private network it reaches the servers
through an SSH host of your choice (`--ssh`, `ssh -W`), with no tunnel to
keep open and no API port facing the public.
