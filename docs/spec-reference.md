# App spec reference

A spec describes one app or job in YAML. `armada app deploy --file` and
`armada app deploy --file` (for jobs, `armada job deploy --file` and
`armada job deploy --file`) take one; `armada app deploy NAME` with flags
writes one for you, and `armada app show NAME -o yaml` prints the spec an
app runs, in this format. Parsing is strict: an unknown field is an error,
and a field that exists in the format but is not implemented in this
version is rejected with a message saying so, never ignored.

```yaml
apiVersion: armada.dev/v1alpha1   # optional; must match if present
kind: app                         # optional; app (default) or job, see "Jobs" below
name: web
image: ghcr.io/acme/web:1.4.2     # tag or @sha256 digest
command: ["/app/server"]          # optional, replaces the image entrypoint
args: ["--port", "8080"]          # optional
env:
  - name: LOG_LEVEL
    value: info
  - name: DATABASE_URL
    secretRef: db/DATABASE_URL    # key DATABASE_URL of the space's secret db
  - name: API_TOKEN
    secretRef: api-token          # no secret named: a key of the secret web, the app's own
envFrom:                          # optional: every key of these secrets as a variable
  - secret: mail
secretFiles:
  - secretRef: tls-client-key
    path: /run/secrets/client.key # read-only file on tmpfs
registry:                         # optional, for private images
  server: ghcr.io
  username: acme-bot
  passwordSecretRef: ghcr-token
ingress:
  type: external                  # external | internal | none
  port: 8080
  domains: [www.example.com]
  routes:
    - path: /api
      stripPrefix: true
probes:
  readiness:
    path: /healthz
scale:
  min: 2
resources:
  memory: 512Mi
  cpu: "0.5"
placement:                        # optional: only nodes with these labels
  require:
    region: sulawesi
revisions:                        # optional: split traffic between revisions
  mode: single                    # single (default) | multiple
volumes:                          # optional: a directory on the node, or an NFS export
  - name: uploads
    path: /app/uploads
    nfs: {server: 10.0.0.20, path: /exports/uploads}   # shared by both replicas
initContainers:                   # optional: run to completion before the app starts
  - name: migrate
    image: ghcr.io/acme/web:1.4.2
    command: ["./migrate"]
sidecars:                         # optional: run beside the app, on its localhost
  - name: log-shipper
    image: ghcr.io/acme/shipper:2
    volumes: [uploads]
```

## Flags

`armada app deploy` sets these fields from flags; on an app that exists
it changes only the fields its flags name and keeps the rest of the spec
the app runs. Everything else is written in a file.

| Flag | Field |
| --- | --- |
| `--image` | `image` |
| `--port`, `--ingress external\|internal\|none` | `ingress.port`, `ingress.type` |
| `--protocol http\|tcp` | `ingress.protocol` |
| `--domain D` (repeatable), `--remove-domain D` | `ingress.domains` |
| `--env K=V`, `--secret-env K=SECRET/KEY` (or `K=KEY` of the app's own secret), `--remove-env K` | `env` |
| `--env-from SECRET` (repeatable; replaces the list), `--env-from-secrets[=false]` (the app's own secret) | `envFrom` |
| `--command`, `--args` (one word per flag, repeated: `--args --port --args 80`) | `command`, `args` |
| `--min N` | `scale.min`: a fixed count without rules, the lower bound with them |
| `--max N`, `--scale-cpu P`, `--scale-memory P`, `--scale-http N` | `scale.max` and one rule (`--max` needs a rule) |
| `--no-autoscale` | removes `scale.rules`, so `scale.min` is a fixed count |
| `--idle-after D` | `scale.idleAfter` (with `min: 0`; a later `--min` above 0 removes it) |
| `--min N --max N` with one of `--scale-cpu P`, `--scale-memory P`, `--scale-http N` | `scale` with one rule |
| `--cpu`, `--memory` | `resources` |
| `--health-path P` | `probes.readiness.path` |
| `--registry-user U --registry-secret S` | `registry` (the server is the image's registry) |

`armada job deploy` takes `--image`, `--command`,
`--args`, `--env`, `--secret-env`, `--remove-env`, `--env-from`, `--env-from-secrets`,
`--cpu`, `--memory`, `--registry-user`, `--registry-secret`, and the job
fields `--schedule`, `--time-zone`, `--timeout`, `--retries`, and
`--concurrency`.

## Variables

A spec can hold `${NAME}` in any value, filled in by `deploy --file` from
`--var NAME=VALUE` or from a file of `NAME=VALUE` lines given with
`--vars`, so one spec serves several environments:

```yaml
# api.yaml
name: api
image: ghcr.io/acme/api:${TAG}
ingress:
  type: external
  port: 3000
  domains: [${DOMAIN}]
scale:
  min: 1
  max: ${API_MAX}
```

```bash
# production.env holds the lines DOMAIN=example.com and API_MAX=4
armada app deploy api --file api.yaml --vars production.env --var TAG=sha-1a2b3c
```

- `--var` wins over `--vars`. A file may hold variables a spec does not
  use, so one file per environment serves every app.
- A variable the spec uses but neither sets is an error, never an empty
  value.
- A value that is one variable alone takes its type (`max: ${API_MAX}` is
  a number); quotes keep it a string.
- A value never changes the spec's structure, and `${NAME}` needs no
  quotes inside `[...]` or `{...}`. Variables are not allowed in keys,
  nor right after a cut escape of a double-quoted string (`"\x6${X}"`).
- Without `--var` or `--vars` the spec is taken as written. With them,
  write `$${` for a literal `${`.
- Values end up in the revision like the rest of the spec: keep secrets in
  [secrets](#envfrom), not in variables.

## Fields

### `name` (required)

Lowercase letters, digits, and single hyphens, starting with a letter, at
most 63 characters. It names the app's URL (`<name>.<root domain>` or
`<name>.internal`), its containers, and its secrets.

The space is not part of the file: the space a command works in
(`armada space use NAME`, or `--space NAME`) holds the app, where its URLs become `<name>--<space>.<root
domain>` (one level under the root domain, so its wildcard certificate
covers it) and `<name>.<space>.internal` (ADR 0026). For an external app
of a space other than `default`, `<name>--<space>` must fit in 63
characters. A `space` field in the file is refused.

### `image` (required)

An OCI image reference with an optional registry host, tag, and
`@sha256:` digest, at most 512 characters. On the first deploy of a
revision, the image is resolved to a digest and every replica of that
revision runs exactly that digest, even if the tag moves later.

Nodes reach registries over HTTPS only, with a certificate the machine
trusts, directly (no proxy from the environment); a registry that
redirects to plain HTTP or to a link-local address is refused.

### `command`, `args`

Lists of strings (at most 256 entries of 4 KiB each). `command` replaces the
image's entrypoint, `args` its default arguments.

### `env`

Up to 512 variables. A name is `[A-Za-z_][A-Za-z0-9_]*` and must not start
with `ARMADA_`; `PORT` is reserved too, Armada sets it to `ingress.port`. Each entry has either `value` (at most 32 KiB) or
`secretRef`, a key of a secret (see [Secret references](#secret-references)).
`HOSTNAME` holds the container's host name unless `env` sets it (a server
that reads it as its listen address, `HOSTNAME=0.0.0.0`, gets that value).

Environment variables are visible to anyone with root on the node (in the
container runtime's metadata). Prefer `secretFiles` for sensitive values.

### Secret references

A secret is a named set of keys in a space, shared by every app and job of
the space ([ADR 0052](adr/0052-flat-commands-and-space-secrets.md)). Every
field that names a secret (`env[].secretRef`, `secretFiles[].secretRef`,
`registry.passwordSecretRef`, `urlSecretRef`, `keySecretRef`,
`tokenSecretRef`) takes one of two forms:

| Form | Names |
| --- | --- |
| `SECRET/KEY` (`db/DATABASE_URL`) | the key `KEY` of the secret `SECRET` of the app's space |
| `KEY` (`database-url`) | the key `KEY` of the secret named after the app or job, its own |

A key is a variable name (`DATABASE_URL`) or lowercase letters, digits, and
hyphens (`database-url`). A secret of another space is never reachable.
The revision pins the version of every key it uses, so a rollback brings
back the values it ran with.

### `envFrom`

`envFrom` turns every key of some secrets into variables, so a secret made
with `armada secret create db --from-env-file db.env` needs no `env` list:

```yaml
envFrom:
  - secret: db
  - secret: mail
```

`envFrom: secrets` does the same for the app's own secret. A key written
like `database-url` becomes `DATABASE_URL`; any other key is used as it is.
Left out:

- variables `env` sets itself (they win), then keys of a secret listed
  earlier;
- keys the spec uses in `secretFiles`, `registry`, backups, or `ingress.dns`;
- names that are reserved (`PORT`, `ARMADA_...`) or not valid variable
  names (a key starting with a digit).

At most 16 secrets. Every listed secret must have a key when you deploy.
The list is taken when you deploy and kept in the revision, like the key
versions: a key set later reaches the app with its next deploy, and a
rollback brings back the variables of that revision.

### `secretFiles`

Each entry mounts the key `secretRef` ([a reference](#secret-references)) read-only at `path`, an absolute
path of letters, digits, `.`, `_`, `-`, and `/`. `/etc/hosts`,
`/etc/hostname`, `/etc/resolv.conf` and anything under `/proc`, `/sys`, or
`/dev` are refused. The node must have its secrets directory on tmpfs (see
`armadad doctor`); otherwise replicas that need secret files fail to start
with a clear message.

### `registry`

Credentials for pulling a private image: `server` (a host name with an
optional port), `username`, and `passwordSecretRef`. The password is always
a secret; there is no inline password field.

### `ingress`

| Field | Meaning |
| --- | --- |
| `type` | `external`: reachable from the internet through HAProxy on every node, over HTTPS. `internal`: reachable only from containers in the cluster at `http://<name>.internal`, and by apps of the same space at `http://<name>` (no port: the proxy knows it); with the cluster network, only containers of the same space resolve the name (ADR 0026). `none` (the default): no traffic is routed to the app. |
| `protocol` | `http` (the default) or `tcp`. A `tcp` app takes plain TCP connections from apps of its space at `<name>:<port>`, or `<name>.internal:<port>` (`<name>.<space>.internal` outside `default`): a database, a broker, a cache. `internal` only; nothing outside the cluster reaches it. Within a space a port belongs to one app (other spaces may use it too), and Armada's own ports are refused: 22, 53, 80, 443, 2379, 2380, 4789, 7443, 7444, 7445, 7446, 7480, 8404, 51820. `allow` works as for HTTP (a refused caller's connection is closed). Not with `routes`, `domains`, `sticky`, `cors`, `ipAllow`/`ipDeny`, `timeout`, `scale.min: 0`, `http` scale rules, or `revisions.mode: multiple`. Needs the cluster network ([ADR 0039](adr/0039-internal-tcp-ingress.md)). |
| `port` | The container port that serves HTTP (or TCP with `protocol: tcp`), 1–65535. Required for `external` and `internal`. |
| `domains` | `external` only. Up to 32 lowercase, fully qualified host names (no IP addresses, wildcards, or trailing dot). Each domain is routed and gets a certificate only after its ownership is verified: publish the TXT record shown by `armada domain list`, then run `armada domain verify <domain>`. With a DNS provider set, a domain one label under the root domain is served with the root domain's wildcard certificate. |
| `dns` | `external` with `domains` only. `{provider: cloudflare, tokenSecretRef: NAME}`: the custom domains get their certificates through DNS-01 with the API token in this app secret instead of HTTP-01, so port 80 of the nodes need not reach the ACME CA ([ADR 0047](adr/0047-dns-for-custom-domains.md)). Give the token access to the domains' DNS records only. The secret is pinned by the revision like any other, never reaches the app (also not through `envFrom`), and is used only for domains whose TXT record verified. `<app>.<root domain>` keeps the cluster's DNS provider. |
| `allow` | Up to 32 names of apps in the same space that may call this app at its internal name, for example `allow: [api, worker]`. The app's own replicas always may. Without `allow`, every app of the space may. Other callers get a 404. Enforced with the cluster network (ADR 0025), for calls through the internal name; not with `type: none`. |
| `ipAllow` | `external` only. Up to 64 rules, each an address or prefix, IPv4 or IPv6 (`203.0.113.7`, `203.0.113.0/24`, `2001:db8::/32`), written bare or as `{range, name, description}` so others know what it is for (name up to 64 characters, description up to 256, both printable text; names unique). Only clients from these reach the app from outside; others get `403` and wake nothing. Not with `ipDeny`. The client is the connection's address, or, behind a trusted proxy, the last address that proxy wrote in `X-Forwarded-For`; any other header is ignored ([ADR 0035](adr/0035-client-address-rules.md)). Internal callers are chosen with `allow`. |
| `sticky` | `true` sends each client back to the replica that answered it first, through a cookie the proxy sets (`armada_<hash>`, `httponly`, `secure`, `SameSite=Lax`); a replica that is gone sends it to another one. Turns local-first routing off for the app ([ADR 0036](adr/0036-sticky-sessions.md)). Not with `type: none`. |
| `cors` | Lets browsers on other origins call the app ([ADR 0037](adr/0037-cors.md)): `allowOrigins` (required; up to 32 origins such as `https://app.example.com` or `http://localhost:3000`, or `["*"]` alone), `allowMethods` (default `GET, HEAD, POST`; from `GET HEAD POST PUT PATCH DELETE OPTIONS`), `allowHeaders`, `exposeHeaders` (header names), `maxAge` (up to `24h`), `allowCredentials` (not with `*`). The proxy answers preflight requests from listed origins with `204` and adds the headers to the app's responses; other origins get none. Not with `type: none`. |
| `ipDeny` | `external` only. Like `ipAllow`, but clients from these get `403` and every other client gets in. A trusted proxy that names no valid client is refused in both. |
| `timeout` | How long a request may wait for the app to send something, 1s to 1h, default `60s`, for an app with slow responses such as long reports. |
| `routes` | Up to 32 path prefixes (`/` or `/a/b`, URL-safe characters, no `.` or `..` segments). Without routes the app gets every path of its hosts. `stripPrefix: true` removes the prefix before the request reaches the app (not allowed for `/`). The longest matching prefix wins. |

Apps with `type: external` are reachable at `https://<name>.<root domain>`
once a root domain is set with `armada cluster update --root-domain`, plus
their verified custom domains. HTTP redirects to HTTPS, unless the cluster
obtains no certificates (`armada cluster update --tls=false`): then apps also
answer over plain HTTP on port 80, and their URLs start with `http://`.
A custom domain may name the app's own host under the root domain; it is
served once. A custom domain that names another app's host under the root
domain stays with that app: the app that lists it does not serve it and
records a `RouteConflict` event until it is removed from `domains`.

Limits on a connection through ingress:

- A request gets `504` when the app sends nothing for `ingress.timeout`, 60
  seconds by default.
- A WebSocket closes after 1 hour with no data in either direction, so
  clients should send a ping at a shorter interval. So does a connection to
  a `protocol: tcp` app: use TCP keepalives or reconnect.
- A deploy of a new app, or a new domain, makes the proxy reload. Open
  connections stay on the previous configuration for at most 1 hour after
  that, then close, so clients should be able to reconnect.
- A replica leaving (a deploy, scaling down, a node drained) gets no new
  requests and stops after `drain`, 10 seconds by default, closing what it
  still holds.
### `drain`

How long a replica that is leaving (a rollout, scale down, a moved replica, a
removed app) keeps serving the requests it already has before it is stopped:
1s to 1h, default `10s`. It takes no new requests in that time. Set it above the
longest request the app serves. A request that gets nothing back for 60 seconds
still ends with `504` whatever `drain` says. Not for jobs.

A replica can stay longer than `drain`, never shorter: while a node is
disconnected (restarting, upgrading, or cut off, but not lost yet), its proxy
still routes by the configuration it had, so a drained replica waits up to a
minute more for it; and after a change of leaders, the new leader counts the
drain again from its own start. Apps with volumes do not wait: their next
replica starts only once this one is gone.

### `probes`

`startup`, `readiness`, and `liveness`, each with:

| Field | Default | Range |
| --- | --- | --- |
| `path` | | starts with `/`, URL-safe characters, optional query |
| `port` | `ingress.port` | 1–65535 |
| `command` | | runs in the container instead of an HTTP check, at most 64 entries of 4 KiB; exit code 0 passes |
| `initialDelay` | `0s` | 0–10m |
| `period` | `10s` | 1s–5m |
| `timeout` | `1s` | at least 1s, not longer than `period` |
| `failureThreshold` | 30 for startup, 3 otherwise | 1–100 |

A probe has either `path` or `command`. A `command` suits an app with no port,
such as a background worker:

```yaml
probes:
  liveness:
    command: ["bun", "src/worker-health.ts"]
    initialDelay: 60s
    period: 60s
    timeout: 15s
```

It runs with the container's own user and security settings, is killed at
`timeout` (a failure), and its output is dropped. Say what a command needs in
`timeout`: the default of 1 second is short for most programs. HAProxy has
no such check, so with a `command` readiness probe it only tests that the port
accepts connections.

Durations are strings such as `"500ms"`, `"10s"`, `"2m"`. The agent probes
the container directly. A replica receives traffic only once it is ready:
its readiness probe passes or, without one, its port accepts TCP
connections, checked every second until it does and about every 10 seconds
after that, every second again once a check fails. A failing startup or liveness probe recreates the container.
During a rolling update, old replicas keep serving until the new ones are
ready; see [ADR 0005](adr/0005-rolling-updates.md).

### `scale`

`min` is the number of replicas to run, 0–100 (default 1; 0 only with
`rules`, see "Scale to zero" below). `max` defaults to
`min` and must not be lower; it only matters with `rules` (see
"Autoscaling" below). Replicas are spread across ready, not drained
nodes that the app's `placement` allows (a rollout spreads the new
revision the same way), and spread out again, one at a time, when a node
joins, returns, or resumes. Changing `min` (`armada app deploy APP --min
N`) is a new revision, rolled out like any other.

#### Autoscaling

With `rules`, Armada keeps the app between `min` and `max`, following the
average load of its ready replicas, the length of its queue, or the clock
([ADR 0020](adr/0020-autoscaling.md),
[ADR 0034](adr/0034-queue-and-schedule-autoscaling.md)):

```yaml
scale:
  min: 2
  max: 10
  rules:
    - type: http
      concurrent: 50
    - type: cpu
      utilization: 70
```

| Rule | Field | Meaning |
| --- | --- | --- |
| `http` | `concurrent` (1–10000) | requests in progress per replica, counted at every node's proxy; needs `ingress.type` external or internal |
| `cpu` | `utilization` (1–100) | percent of `resources.cpu` (default 100m) |
| `memory` | `utilization` (1–100) | percent of `resources.memory` (default 256Mi) |
| `queue` | `command`, `length` (1–1000000000) | a command run in one ready replica every 15 seconds that prints the queue's length; the app needs ⌈length ÷ `length`⌉ replicas; needs `min` of at least 1 |
| `redis` | `urlSecretRef`, `list`, `length` | the length (`LLEN`) of a Redis list, read every 15 seconds from one ready replica's network; the URL (`redis://` or `rediss://`, with its password; a user without a password sends `AUTH user ""`) is in the app's secret; needs `min` of at least 1 |
| `rabbitmq` | `urlSecretRef`, `queue`, `length` | the messages ready in a RabbitMQ queue (AMQP 0-9-1), read the same way; the URL is `amqp://` or `amqps://` and names its host; a user without a password logs in with an empty password (never `guest`); `auth_mechanism` may be `PLAIN`, `AMQPLAIN`, or `EXTERNAL`; needs `min` of at least 1 |
| `schedule` | `schedule`, `timeZone`, `duration` (1m–168h), `replicas` (1–`max`) | at least `replicas` from each fire of `schedule` (five cron fields, as for jobs) for `duration` |

```yaml
scale:
  min: 1
  max: 8
  rules:
    - type: queue
      command: ["bun", "queue-length.ts"]   # prints e.g. 340
      length: 100
    - type: redis
      urlSecretRef: redis-url      # the secret holds redis://:password@redis-01:6379/0
      list: mail:outbox
      length: 50
    - type: rabbitmq
      urlSecretRef: amqp-url       # amqp://user:password@mq:5672/vhost
      queue: emails
      length: 20
    - type: schedule
      schedule: "0 8 * * 1-5"
      timeZone: Asia/Jakarta
      duration: 10h
      replicas: 3
```

- **Queue commands.** The command runs like a command probe: in the app's
  own container, with its own settings. It has 10 seconds and must print a
  whole number (at most 64 bytes). Anything else, or a non-zero exit, is
  ignored, and the app holds without a reading. Keep it cheap, since it runs
  every 15 seconds. Armada never connects to the queue itself.
- **Redis and RabbitMQ.** The agent connects from inside a ready replica's
  network, so the broker must be reachable from the app, by the name or
  address the URL gives. The URL's secret is pinned with the revision like
  any other, and is never logged. RabbitMQ counts ready messages, not the
  ones consumers hold.
- **Schedules.** A fire inside an open window keeps it open. After the
  window closes the count falls through the usual 5 minutes. An app with
  only schedule rules goes back to `min`. While a window is open, an app
  with `min: 0` does not scale to zero.

- **Several rules.** The rule that asks for the most replicas wins.
- **Bounds.** `max` must be greater than `min`. Each type may appear
  once, except `schedule`, which may appear up to 8 times. Each queue-type
  rule asks for its own count, and the largest wins.
- **How the count changes.** It is evaluated every 15 seconds:
  - **Up:** it rises at once, at most doubling per step.
  - **Down:** it falls only after the load has stayed lower for 5 minutes.
  - **Hold:** changes within 10% of the target are ignored, and the count
    is frozen during a rollout.
- **Updates.** An update keeps the current count within the new bounds.
  To keep more running, raise `min` (`armada app deploy APP --min N`); to
  stop autoscaling, `armada app deploy APP --no-autoscale` removes the
  rules and runs `min`.
- **What to watch.** `armada app show` shows each rule's current value
  against its target, and `armada app events APP` shows `ScaledUp` and
  `ScaledDown` with the reason.

#### Scale to zero

With `min: 0`, an app stops its last replica after `idleAfter` without
requests, and the next request starts it again
([ADR 0021](adr/0021-scale-to-zero.md)):

```yaml
ingress:
  type: internal
  port: 8080
scale:
  min: 0
  max: 5
  idleAfter: 30m      # default 15m, 1m to 24h; or --idle-after 30m
  rules:
    - type: http
      concurrent: 20
```

- **Requirements.** `min: 0` needs `rules` and ingress (external or
  internal). `idleAfter` is only valid with `min: 0`.
- **First deploy.** Creating the app starts one replica.
- **Waking up.** While the app is at zero, a request waits up to 60
  seconds while Armada starts a replica, then gets its answer as usual. If
  no replica is ready by then, it gets `503` with `Retry-After`. The wait is
  a whole cold start (placement, image pull, start, readiness probe), so
  small images and quick probes help.
- **What counts as a request.** Only HTTP requests through Armada's proxy
  count and wake the app.

### `resources`

| Field | Default | Range |
| --- | --- | --- |
| `memory` | `256Mi` | 16Mi–64Gi; suffixes `Ki`, `Mi`, `Gi`, `K`, `M`, `G` |
| `cpu` | 100m reserved, no limit | 10m–64; `"250m"` or cores such as `"0.5"` |

Each value is both what a replica reserves on its node and its limit.
Without `cpu`, a replica reserves 100m and may use any idle CPU. A node only
takes a replica that fits in what its other replicas leave free, after
Armada keeps 100m of CPU and 128Mi of memory for itself (another 100m on
control plane servers). On a busy node, containers share CPU in proportion
to what they reserve. When no node has room, `armada app show` says which
resource is short.

A process that goes over `memory` is killed by the kernel. When that ends the
container, `armada app show` and `armada app events` say it ran out of memory and the
replica restarts; when another process of the container dies, such as an nginx
worker, the container keeps running and `armada app events` records `OutOfMemory`.

Every container also gets a PID limit of 1024, `no-new-privileges`, and a
reduced capability set, and never runs privileged, on the host network, or
with access to the container runtime's socket.

### `placement`

Keeps the app on nodes with given labels (set with `armada node label`, or
by the join token; see [operations](operations.md#node-labels-and-placement)).

```yaml
placement:
  require:
    region: sulawesi          # the node must have region=sulawesi
    kind: [raspi, small]      # and kind=raspi or kind=small
    armada.arch: arm64        # labels Armada sets: armada.os, armada.arch, armada.site
```

A node runs the app only if it has every key with one of the listed values
(and the `spreadBy` key, below).
If no node qualifies, or the qualifying nodes are full, the replicas are not
placed anywhere else: `armada app show` says why, a rollout fails and leaves
the old revision serving. Placement belongs to the revision, so changing it
rolls the app out onto the new set of nodes. A **restricted** node runs only
apps whose `require` names one of its own labels (`armada.*` labels do not
count).

`spreadBy` names one label key and spreads the replicas evenly over its
values, then over the nodes within each value:

```yaml
placement:
  require:
    region: [java, sulawesi]  # optional fence: never elsewhere
  spreadBy: region            # even over the regions it may use
```

Four replicas on three `java` nodes and one `sulawesi` node run two in each
region. Only nodes with the label get replicas. The spread is soft: when no
node of a value has room, or its nodes are down, replicas go to the other
values (`armada app show` says so) and move back once there is room. Use
`require` for values an app must never leave. Label names mean nothing to
Armada: `region`, `rack`, or `city` are whatever your nodes are labelled
with.

Keys are lowercase letters, digits, `.`, `-`, `_`, and `/` (up to 63
characters); values the same without `/`. Up to 16 keys, each with up to 16
values. A placement needs `require`, `spreadBy`, or both.

In a cluster that mixes architectures, Armada keeps each app on nodes its
image is built for: the first node to pull the image reports its
platforms (`armada revision list` shows them), and from then on only nodes
with a matching `armada.os`/`armada.arch` get replicas. A replica that
landed on another node before that fails fast and is replaced.

### `revisions`

By default (`mode: single`) a deploy rolls the app out to the new revision
([ADR 0005](adr/0005-rolling-updates.md)). With `mode: multiple`, the app
splits its requests between revisions ([ADR 0022](adr/0022-traffic-splitting.md)):

```yaml
ingress:
  type: external
  port: 8080
revisions:
  mode: multiple
  traffic:
    - revision: web--r3   # an existing revision (armada revision list web)
      weight: 90
    - revision: latest    # the revision this deploy creates
      weight: 10
      label: canary       # https://canary--web.<root domain>
```

- **Requirements.** Multiple mode needs ingress (external or internal).
  It cannot be combined with `scale.min: 0`.
- **`traffic`.** 1 to 10 targets.
  - `revision` is a revision of the app (`web--r3`) or `latest`, each at
    most once.
  - `weight` is percent, 0 to 100, and the weights add up to 100.
- **Labels.** `label` serves the revision alone at `<label>--<app>.internal`,
  and for external apps at `https://<label>--<app>.<root domain>` (not on
  custom domains).
  - A label is lowercase letters, digits, and single hyphens, and
    `<label>--<app>` fits in 63 characters.
  - Weight 0 needs a label: the revision runs and is reached only through
    it.
- **What a deploy does.** No rollout: the traffic applies at once, and
  each revision takes requests as its replicas become ready. Changing only
  `traffic` creates no new revision.
- **Replicas.** Each revision runs `max(1, round(replicas × weight ÷ 100))`
  replicas, where `replicas` is `scale.min` or the autoscaler's count.
- **Changing weights.** `armada app traffic web web--r3=50 web--r4=50` (or
  `r3=50 r4=50`) changes the weights until the next update. A revision left
  out stops serving. `armada app rollback` refuses apps in multiple mode.
- **Leaving multiple mode.** Deploy with `mode: single` (or no
  `revisions`) for a rolling update. Every revision in the traffic serves
  until the new one is ready.
- **Shared settings.** Routes, domains, and the health check path come from
  the newest revision. Each request is balanced by revision weight; with
  `ingress.sticky`, a client then stays on its revision's replica.

### `volumes`

Directories that keep their contents across restarts, deploys, and
reboots ([ADR 0023](adr/0023-persistent-volumes.md)).

```yaml
name: db
image: postgres:17
env:
  - name: POSTGRES_PASSWORD
    secretRef: postgres-password
volumes:
  - name: data
    path: /var/lib/postgresql/data
    owner: "999:999"
```

| Field | Meaning |
| --- | --- |
| `name` | A name like an app's, unique within the app. |
| `path` | Where the volume appears in the container. It follows the same rules as a secret file's path, and volumes may not overlap each other or a secret file. |
| `owner` | Optional `uid:gid` of the volume's directory, applied whenever a replica starts (its contents are left alone). Without it a new directory belongs to root, with mode 0700; an image that runs as another user (postgres runs as 999, nginx's workers as 101) needs its owner. |
| `backup` | Optional: back the volume up to an S3-compatible bucket on a schedule (below). |
| `failover` | Optional `restore`: when the volume's node is lost, restore the latest backup on another node and move the app there. Needs `backup`, and must be set on every volume of the app on its node or none. |
| `nfs` | Optional: mount an export of an NFS server instead of a directory on the node (below). |

- An app has at most 8 volumes.
- **One replica.** An app with volumes on its node runs exactly one replica. `scale`
  may only say `min: 1` and `max: 1`, without `rules`; scale to zero,
  `revisions.mode: multiple`, and jobs with volumes are rejected.
- **Bound to a node.** The first replica is placed on a node that can mount
  volumes, and its volumes are created there. From then on the app always
  runs on that node. It is not moved off a drained node, and it stays down
  while that node is lost: see "Volumes" in the
  [operations guide](operations.md#volumes) for recovery.
- **Deploys stop the old replica before starting the new one.** The app is
  down for the old replica's drain plus the new one's start. The new
  replica's images are pulled before the old replica stops; if that fails,
  the old one keeps serving.
- **Kept until removed.** A volume stays when the app is redeployed without
  it or deleted, until `armada volume delete`. Its size is shown by
  `armada volume list`; there is no quota.

#### `volumes[].nfs`

An NFS export
([ADR 0042](adr/0042-nfs-volumes.md)): the data stays on the server, so the
app is bound to no node and may run any number of replicas, with rolling
updates.

```yaml
volumes:
  - name: uploads
    path: /app/uploads
    nfs:
      server: 10.0.0.20
      path: /exports/uploads
      readOnly: false
```

| Field | Meaning |
| --- | --- |
| `server` | The server's IP address, in a private range (10/8, 172.16/12, 192.168/16, 100.64/10, fc00::/7). |
| `path` | The exported directory, absolute. |
| `readOnly` | Mount it read-only. |

- The server must export the path over NFSv4 to the nodes' private
  addresses; files keep the server's owners and permissions, and
  containers act with their own user and group IDs.
- Apps are placed only on nodes whose kernel has an NFSv4 client
  (`armadad doctor`, check `nfs`).
- `owner`, `backup`, and `failover` do not apply: the server owns the data.
- Adding an export to an app, or making one writable, needs cluster-admin.
- NFS volumes are not listed by `armada volume list`.

#### `volumes[].backup`

Backups to a bucket on a schedule
([ADR 0041](adr/0041-volume-backups.md)). Each backup uploads only content
the bucket does not hold yet, encrypted with a key of the app's.

```yaml
volumes:
  - name: data
    path: /var/lib/postgresql/data
    backup:
      every: 1h
      keep: {hourly: 24, daily: 7, weekly: 4}
      urlSecretRef: backup-url
      keySecretRef: backup-key
```

| Field | Meaning |
| --- | --- |
| `every` | Time between backups, from `5m` to `168h`. Or: |
| `schedule`, `timeZone` | When to back up, as a [job's schedule](#jobs). |
| `keep` | A number keeps that many of the latest backups. Or a mapping: `last` (the latest N), `hourly`, `daily`, `weekly`, `monthly` (the newest backup of each of the latest N hours, days, ISO weeks, months, in `timeZone`, else UTC). Each at most 1000; a backup any of them keeps stays. |
| `urlSecretRef` | Secret of the app with the bucket: `https://ACCESS_KEY:SECRET_KEY@host[:port]/bucket[/prefix][?region=R]` (path-style; `http://` only for a private IP address). A bucket on a private IP address needs cluster-admin to deploy, roll back to, or set; loopback and link-local addresses are refused. |
| `keySecretRef` | Secret of the app with the encryption key: any value of at least 32 bytes, for example `openssl rand -base64 48`. **Keep a copy outside the cluster**: without it the backups cannot be read. |
| `stop` | `true` stops the app's container while the volume is read, for a consistent copy. |

- The first backup runs once the volume's node has reported it, within
  about a minute; a failed one is tried again after 5 minutes (or `every`,
  when shorter).
- With `failover: restore` the app comes back on another node by itself
  when its node is lost, from the latest backup: writes since then are
  lost. The app is stopped on a node that cannot reach the control plane
  for half the node-lost timeout, so two copies are never written at once;
  this also happens while the control plane is down
  ([ADR 0041](adr/0041-volume-backups.md#failover)).
- Both secrets stay out of the app's environment, `envFrom` included.
- The volume's repository is `<prefix>/<app>/<volume>/` in the bucket
  (`<app>.<space>` outside the default space).

### `initContainers`, `sidecars`

More containers in each replica
([ADR 0038](adr/0038-init-containers-and-sidecars.md)). Init containers run
one after the other, each to its end, before anything else starts; sidecars
start next and run beside the app's own container for the replica's life.
All of a replica's containers share its network namespace: they reach each
other on `127.0.0.1` and have the replica's address, host name, and DNS.

```yaml
name: web
image: ghcr.io/acme/web:1.4
ingress:
  type: external
  port: 8080
volumes:
  - name: data
    path: /data
secretFiles:
  - secretRef: shipper-token
    path: /run/secrets/token
initContainers:
  - name: migrate
    image: ghcr.io/acme/web:1.4
    command: ["./migrate"]
    env:
      - name: DATABASE_URL
        secretRef: database-url
    resources:
      memory: 256Mi
sidecars:
  - name: log-shipper
    image: ghcr.io/acme/shipper:2
    args: ["--dir", "/data/logs"]
    volumes: [data]
    secretFiles: [/run/secrets/token]
    resources:
      cpu: 100m
      memory: 64Mi
```

| Field | Meaning |
| --- | --- |
| `name` | Required. Lowercase letters, digits, and single hyphens, at most 30 characters, unique among the app's init containers and sidecars, and not `app` (the app's own container). |
| `image` | Required, like the app's `image`. |
| `command`, `args` | Like the app's. |
| `env` | The container's own variables, with `secretRef` allowed. The app's `env` and `envFrom` do not apply, and `PORT` is not set; Armada sets `ARMADA_APP`, `ARMADA_REVISION`, `ARMADA_REPLICA`, `ARMADA_JOB_RUN` for jobs, and `ARMADA_CONTAINER` (the container's name). |
| `resources` | Like the app's, but without `memory` a container gets 64Mi, and without `cpu` it reserves 10m (no limit). |
| `volumes` | Names of the app's volumes to mount, at the app's paths. |
| `secretFiles` | Paths of the app's secret files to mount. |

- At most 4 init containers and 4 sidecars. They have no probes and no
  ports: the app's probes decide whether the replica is ready.
- **Images** are pulled as written, with `registry` credentials when the
  image is from the same registry, anonymously otherwise. Unlike the app's
  image they are not pinned to a digest after the first pull; write
  `image@sha256:...` where every replica must run the same thing.
- **A failed init container** (an exit code other than 0) keeps the replica
  from starting. Its containers are kept, stopped, so `armada app logs APP
  --container NAME` shows what happened, and the replica is started again,
  from the first init container, with the same growing delay as a crash.
  `armada app show` gives the init container's name and exit code.
- **A sidecar that exits** restarts the replica, all of its containers, like
  the app's own container exiting does. When a replica stops (a rollout,
  scale down, drain, or volume backup), the app's container stops first and
  its sidecars after it.
- **What a replica reserves** on its node is its container plus its
  sidecars, or its largest init container if that is more, for CPU and
  memory each. Each container keeps its own limits.
- **Logs and exec:** `armada app logs APP --container NAME` and
  `armada job logs JOB --container NAME` read one of them, and
  `armada app exec APP --container NAME -- CMD` runs a command in a running
  sidecar.
- Replicas with init containers or sidecars only run on nodes whose agent
  supports them (this version and later).

## Jobs

A spec of `kind: job` describes work that runs to completion
([ADR 0019](adr/0019-jobs.md)). Each run starts one container; it starts
with `armada job start JOB`, on a schedule, or while a queue holds messages
([`trigger`](#trigger)).

```yaml
kind: job
name: db-backup
image: ghcr.io/acme/backup:1.4
command: ["/backup.sh"]
env:
  - name: DB_PASSWORD
    secretRef: db-password
schedule: "0 3 * * *"        # optional
timeZone: Asia/Jakarta        # optional
timeout: 30m
retries: 2
concurrency: forbid
history: 5
resources:
  memory: 512Mi
```

| Field | Default | Meaning |
| --- | --- | --- |
| `schedule` | none (manual runs only) | Five cron fields: minute, hour, day of month, month, day of week (`*/15 * * * *`, `0 3 * * 1-5`). Descriptors such as `@daily` and `CRON_TZ=` are rejected. |
| `timeZone` | `UTC` | IANA zone of the schedule, such as `Asia/Jakarta`; needs `schedule`. |
| `timeout` | `1h` | How long one attempt may take from placement (pulling the image included), `1s` to `24h`; then it is stopped and counts as failed. |
| `retries` | `0` | Further attempts after a failed one (non-zero exit, start failure, lost node, timeout), 0 to 10, after 10s, 20s, 40s, and so on up to 5 minutes. |
| `concurrency` | `forbid` | What happens when a run is due while another is active: `forbid` skips the new one (and `armada job start` refuses); `replace` cancels the active run. |
| `history` | `5` | Finished runs kept, 1 to 50. The container of a finished run is kept 24 hours for `armada job logs`; its address is freed when it stops. |
| `tasks` | `1` | Split each run into this many tasks, 1 to 100: one container each, told its index in `ARMADA_JOB_TASK` (0 to `tasks` − 1) and the count in `ARMADA_JOB_TASKS`, so each can take its share of the work. Each task has its own attempts and `retries`; the run succeeds when every task did, and fails as soon as one task has no retries left (the others are stopped). Not with `trigger`. |
| `parallelism` | `tasks` | How many tasks of a run run at once, 1 to `tasks`; the next starts when one ends. |

- `env`, `secretFiles`, `registry`, `resources`, and `placement` mean the
  same as for apps. `ingress`, `probes`, `scale`, `revisions`, and
  `volumes` are rejected, and these job fields are rejected on apps.
- `initContainers` run before each attempt; one that fails ends the attempt
  with its exit code. `sidecars` run beside the job's container: the
  attempt ends when the job's container exits, a sidecar that exits earlier
  is not restarted, and the rest are stopped when the attempt ends.
- A job and an app cannot share a name.
- `armada job deploy` changes the job at once: runs that start afterwards use the new
  spec, and a run in progress keeps its own.
- If the control plane is down when a run is due, the run starts when it is
  back, as long as that is within an hour; otherwise it is skipped.
- The container gets `ARMADA_JOB_RUN` (the run number) besides
  `ARMADA_APP`, `ARMADA_REVISION`, and `ARMADA_REPLICA`, and, with
  `tasks`, `ARMADA_JOB_TASK` and `ARMADA_JOB_TASKS`.
- Runs are at least once: in rare failures (a node cut off mid-run, an
  agent restarting at the moment the container exits) a run can be
  attempted again, so make jobs safe to repeat.

### `trigger`

A job can start from a queue instead of a schedule
([ADR 0040](adr/0040-queue-triggered-jobs.md)): while a Redis list or a
RabbitMQ queue holds messages, runs start, each handling a batch, up to a
limit. Nothing runs, and no container exists, while the queue is empty.

```yaml
kind: job
name: mailer
image: ghcr.io/acme/mailer:3
trigger:
  queue:
    type: redis                 # or rabbitmq
    urlSecretRef: redis-url     # redis://:password@redis-01:6379/0
    list: mail:outbox           # for rabbitmq: queue: emails
    perRun: 50
  pollingInterval: 30s
  parallelism: 5
```

| Field | Default | Meaning |
| --- | --- | --- |
| `trigger.queue.type` | required | `redis` reads `LLEN` of `list`; `rabbitmq` reads the messages ready in `queue` (declared passively over AMQP 0-9-1). |
| `trigger.queue.urlSecretRef` | required | The job's secret holding the broker's URL with its password: `redis://`, `rediss://` (TLS), `amqp://`, or `amqps://`. Deploys pin its version. |
| `trigger.queue.list` / `queue` | required | The Redis list or the RabbitMQ queue, at most 1024 or 255 bytes of printable UTF-8. |
| `trigger.queue.perRun` | required | Messages one run handles, 1 to 1000000000: the job wants ⌈length ÷ `perRun`⌉ runs. |
| `trigger.pollingInterval` | `30s` | How often the queue is read, `10s` to `10m`. |
| `trigger.parallelism` | `1` | The most runs at once, 1 to 50, manual runs included. |

- Each reading starts ⌈length ÷ `perRun`⌉ runs at most `parallelism`, less
  the runs already active. A run should take up to `perRun` messages and
  exit; the next reading starts more if messages are left.
- `schedule` and `concurrency` are rejected with a trigger, and `armada
  job run` refuses while `parallelism` runs are active.
- The queue is read by one node's agent from a network sandbox: an address
  of that node's subnet that belongs to the job, with no container. It
  reaches exactly what the job's containers would, so the broker must be
  reachable from the job's space. Triggers need a cluster network
  (`armadad init --network`); without one the deploy is refused.
- A run's trigger is `queue` in `armada run list`.
