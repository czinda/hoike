# Operating hoike

A runbook for the people who install, watch and recover a hoike deployment.
It assumes no Rust. Everything here is a command you run, a file you look at,
a metric you alert on, or a number you plan capacity with.

Companion documents:

- `deploy/README.md` — the shipped units, RPM spec, compose example and
  Prometheus/Grafana assets, with install commands.
- `README.md` — CLI reference, every configuration key, the admin route table.
- `hoike-design.md` — the target architecture, including parts not yet built.

Everything below was exercised against the binaries in this tree. Where a
number is measured, the measurement conditions are stated; where something is
untested, it says so.

---

## 1. The one number: the signer outage budget

If you remember one thing, remember this. A hoike edge serves pre-signed
responses. It keeps answering correctly while those responses are still inside
their validity window, whether or not the signer is alive. So:

```
signer outage budget  =  validity_secs  −  batch_interval
```

With the defaults (`validity_secs = 86400`, `batch_interval = 3600`) the budget
is **82 800 seconds — 23 hours**. That is how long the signer, the CA database,
the directory server and the operator can all be unavailable before relying
parties start seeing expired responses.

**That formula assumes the window starts when hoike signs, which is true for a
directory source and not for a CRL source.** A response's `thisUpdate` is the
source's own snapshot time, and `nextUpdate` is counted from it:

| Source | `thisUpdate` is | What refills the budget |
|---|---|---|
| Directory (`dogtag-sync`) | The moment the signer read the mirror — effectively the generation time. | Every signing pass. The formula above applies. |
| CRL | The CRL's own `thisUpdate`. | **A newer CRL from the CA.** Re-signing an unchanged CRL every `batch_interval` advances the epoch and `producedAt` but produces the same `thisUpdate` and the same `nextUpdate`. |

So for a CRL source the budget at any instant is:

```
signer outage budget  =  validity_secs  −  (age of the newest CRL the signer has read)
```

and the number to design around is the CA's CRL publication interval, not
`batch_interval`. `validity_secs` has to be comfortably longer than that
interval. A CA that publishes a CRL every 24 hours, signed with the default
`validity_secs = 86400`, leaves responses expiring at about the moment the
next CRL arrives — a budget of zero. Once the newest CRL is older than
`validity_secs`, the signer refuses to produce at all (`generated response
would already be expired`); a running node logs `signer_generation_failed`
and keeps serving what it has until that expires, and a signer or combined
node *started* in that state exits (§14).

A CRL source configured by `url` adds nothing to this arithmetic and removes
one failure: the signer fetches the CRL itself and keeps the last one it
accepted, so the CRL host being down costs nothing until that CRL's
`nextUpdate`. The budget is still set by the age of the newest CRL the signer
holds — watch `hoike_crl_next_update_seconds` and the `HoikeCrlExpiringSoon`
alert.

The `url` may be an `ldap://` or `ldaps://` URL when the CA publishes its CRL
to a directory (build with `dogtag-sync`; the README gives the settings). The
same holds: the directory being down costs nothing until the cached CRL's
`nextUpdate`. Three things are particular to a directory:

- Give the signer a read-only bind, or none. The password is read from the
  environment variable named by `ldap_bind_password_env` at each fetch; put it
  in the unit's `EnvironmentFile`, mode 0600, next to the other secrets. A bind
  is refused over cleartext `ldap://`.
- Pin the directory's CA with `ca_cert`. Without it the platform's trust
  store decides, which a private directory CA is usually not in.
- `hoike check` prints the directory, the entry, the transport and whether
  the password variable is set; `hoike check --online` binds, reads and
  verifies the CRL and writes nothing. An entry the bind may not read looks
  the same as one that is not there: the error says so.

Three further corrections apply in practice:

| Factor | Effect |
|---|---|
| `jitter_secs` (default 7200) | A per-certificate offset (deterministic, from a hash of the serial), *added* to `nextUpdate` so a fleet does not expire in lockstep. It only ever extends the window, so the budget above is the floor, not the average — unless the source's `nextUpdate` (next row) cuts it off. Confirm with `ahu inspect`: `next_update_max − next_update_min` is `jitter_secs`, or less when capped. |
| The source's own `nextUpdate` | No response outlives the source it came from. A CRL issued with a 6-hour `nextUpdate` caps your budget at 6 hours regardless of `validity_secs`. A directory snapshot is treated as good for 24 hours from the moment it was read, so with a `dogtag-sync` source `validity_secs` above 86400 has no effect, and at the default 86400 the jitter is capped away: every response in a generation carries the same `nextUpdate`. Lower `validity_secs` if you want the spread. |
| `max_age_fraction` (default 0.5) | Downstream HTTP caches are told to hold a response for half its validity. It does not change the budget, but it does mean a client may serve a cached response for up to that long after you publish a correction. |

Widening the budget means raising `validity_secs`, which lengthens the window
during which a freshly revoked certificate can still be answered `good` by a
response that was signed before the revocation. `urgent_revocation = true`
(the default) is the mitigation: the signer produces an off-cycle bundle as
soon as it sees a new revocation rather than waiting for the next
`batch_interval`. Pick `validity_secs` for your outage tolerance and rely on
urgent production for revocation latency; do not try to make `validity_secs`
small enough to serve as a revocation deadline.

Write the computed budget for your deployment into your own runbook and alert
on `hoike_bundle_next_update_seconds` crossing a fraction of it
(`HoikeBundleExpiringSoon` ships with a 4-hour threshold — retune it).

### Recovery objectives

Two numbers per failure. **RTO** here is how long you have before relying
parties see expired responses, not how long a repair takes: that part is
yours. **RPO** is how stale the revocation data being served can get, since
hoike holds no data of its own that can be lost — the source of record is
the CA.

`B` below is the signer outage budget above (23 hours at the defaults).

| Failure | Service to relying parties | RTO (time to act) | RPO (staleness of what is served) |
|---|---|---|---|
| One edge of several | Unaffected, if the load balancer uses `/readyz` (§6). | None for the service. | None: the other edges serve the current generation. |
| Every edge | Down. | Zero. An edge restarts from its bundle file and state directory; restore those per §8, or start a fresh edge and `hoike import` the current bundle. | None once an edge is back with the current bundle. |
| Signer, no standby | Edges keep answering from the last generation. | `B`, counted from the last generation. | Grows from zero: every revocation since the last generation is unserved until a signer returns. |
| Signer, standby without lease | As above until you activate the standby (§5, "Signer failover"). | `B`, and the failover is manual. | As above, until activation. |
| Signer, with `[signer.lease]` | As above until the standby takes the lease. | `B`; the takeover needs no operator and happens after the lease's `ttl_secs` (default 60). | About `ttl_secs` plus one signing pass. |
| Revocation source (CA database, directory, CRL host) | Edges keep answering from the generations they hold. | At most `B`. For a CRL source, the newest CRL's `nextUpdate` if that is sooner (see the table above). | Grows from zero for as long as the source is unreachable. |
| Lease database | A signer that cannot renew stops signing; edges keep answering. | `B`. | Grows from zero until the database returns or you run a signer without the lease. |
| State directory of a signer | The signer cannot start without it. | `B`. Restore the paired backup (§8), or bring the node level with `hoike import` of the last published bundle. | None from the restore itself; the outage counts as a signer outage. |

Three things these numbers rest on:

- **Staleness is bounded by `B`, not by the outage.** After `B` the edges are
  not serving stale answers, they are serving expired ones, and `/readyz`
  takes them out.
- **With the signer up, the RPO is one pass.** A revocation reaches the next
  generation within `batch_interval`, or at once with `urgent_revocation`
  on, plus the time to distribute it. `hoike_revocation_propagation_seconds`
  (§6) is the measured figure.
- **None of these has been measured on a production fleet.** They are
  derived from the settings. Rehearse the ones you depend on.

---

## 2. Topologies

| Profile | `server.mode` | Holds keys | Revocation source | Management plane | Use when |
|---|---|---|---|---|---|
| Combined | `combined` | yes | yes | usually | One host, small CA, lab, or the simplest production start. |
| Signer | `signer` | yes | yes | yes | Separate signing tier: one (or a standby pair) per CA, firewalled away from relying parties. |
| Edge | `edge` | **no** | no | optional | Horizontally scaled serving. Add and remove instances freely; they hold no secrets. |
| Enclave | `edge` | no | no | **no** | Air-gapped serving. Bundles arrive by hand; no admin listener, no metrics listener, no gossip, no forwarding. |

The signer/edge split is the reason this software exists: the edge tier is
keyless, so an edge host compromise yields no signing capability. Keep it that
way — an edge needs `bundle_dir` (read-only is fine) and its own state
directory, nothing else.

`deploy/systemd/` ships a hardened unit per profile and `deploy/README.md`
gives the install commands and the measured `systemd-analyze security`
exposure scores. The container image (`ghcr.io/czinda/hoike`) runs as
`nonroot:nonroot`, **uid 65532**: every volume the responder writes, the state
directory above all, must be writable by that uid or the first write fails with
`Permission denied (os error 13)`. Only port 2560 is exposed; publish the admin
and metrics listeners yourself, on a private interface.

How a bundle gets from signer to edge is your choice: a shared read-only
volume, `rsync`, an artifact store, a USB stick — or, since this release,
hoike itself over gossip (§5, "Pulling bundles over gossip"). That is off by
default, and a node's first bundle always arrives by one of the other means.

---

## 3. What lives where

### Bundle directory

```
<storage.bundle_dir>/<ca.label>.ahu
```

That filename is a convention the server depends on, not a hint. Each
configured `[[ca]]` block makes the server look for exactly
`bundle_dir/<label>.ahu` unless that CA block overrides the path. Publishing
`demo-ca-2026-12-16.ahu` into the bundle directory does nothing; the signer
writes, and the edge reads, `demo-ca.ahu`. Keep your dated archive somewhere
else and publish by atomic rename onto the conventional name.

### State directory

`storage.state_db` names a *directory*:

```
<storage.state_db>/
├── state.json              anti-rollback descriptor
├── .writer.lock            OS advisory exclusive lock (never delete)
├── generations/
│   └── <64-hex>.ahu        immutable committed snapshot; name = SHA-256 of the bundle bytes
└── mirror/                 signer only, 389 DS feeds only
    └── <label>.sqlite3     SQL issuance mirror (default SQLite backend)
```

`state.json` holds three maps:

- `high_water_marks` — the highest epoch admitted per `producer:issuer_key_hash`
  scope. This is the anti-rollback memory.
- `manifest_digests` — the last manifest digest per scope, which is what makes
  a fork detectable.
- `active_bundles` — label → path of the committed snapshot currently being
  served.

The snapshot paths in `active_bundles` are resolved from `storage.state_db`, so
a relative `state_db` yields paths relative to the working directory. Keep
`state_db` absolute in production — `/var/lib/hoike/state` is both the built-in
default and what the shipped units and RPM template use — and restore backups
to the same path.

Give the state directory a path of its own. `hoike init-state` refuses a
directory that contains anything other than `.writer.lock`, because every other
entry is potential recovery material:

```
refusing to initialize state in /var/lib/hoike: directory already contains
'bundles' — restore state and recovery material together instead of
re-initializing
```

So `state_db = "/var/lib/hoike"` with `bundle_dir = "/var/lib/hoike/bundles"`
cannot be initialised at all. Nest neither inside the other.

Obsolete snapshots are deleted when a new generation commits, so
`generations/` normally holds one file per active CA. Expect the state
directory to be roughly the size of your bundles.

**One writer per state directory.** `serve`, `init-state`, `import` and
`sign --config` each hold an exclusive `flock` on `.writer.lock` for their
whole lifetime. A second
writer fails immediately and says so:

```
Writer lock:  FAIL — state directory lock error: another writer process holds
the state directory lock /var/lib/hoike/state/.writer.lock — one writer per
state directory; stop the other process before restarting
```

Two caveats. The lock is advisory and kernel-held, so the file's *presence* is
not the lock — never "clean up" `.writer.lock`, because removing a live inode
lets a second writer create a fresh unlocked one and bypass exclusion. And
`flock` bounds writers **on one host only**: it gives you nothing against two
hosts mounting the same state directory over NFS. Do not share a state
directory between hosts. Each edge gets its own.

### Configuration

`/etc/hoike/hoike.toml` in the shipped layout, `--config` elsewhere. The
shipped RPM template deliberately does not start: it has no CA scope, so
`hoike check` fails until you add one.

---

## 4. Bringing a CA online

1. **Initialise state.** State is never created implicitly:

   ```bash
   hoike init-state --config /etc/hoike/hoike.toml
   ```

   Starting `serve` against an uninitialised directory fails with
   *"State is never created implicitly; run `hoike init-state`"*. This is
   deliberate: an implicitly created state directory would be an implicitly
   reset anti-rollback high-water mark.

2. **Provision trust.** For a signer: `issuer_cert` (independently obtained —
   never taken from the CRL), the signing key (`signing_key.type = "file"` with
   a `path`, or `"pkcs11"`), and a seal key/certificate pair distinct from the
   signing key (`seal_key`, or `seal_signing_key` for a key on a token, with
   `seal_cert`). For an edge: `seal_signer_pins` (exact signer certificates) or
   `seal_trust_anchors`, plus `seal_authorizations` if you want to restrict
   which producer may claim which CA scope. With no configured trust there is
   no authenticated admission — do not treat certificates embedded in a bundle
   as trust anchors.

3. **Check the configuration.**

   ```bash
   hoike check --config /etc/hoike/hoike.toml
   ```

   It validates config, reports the effective trusted-channel posture, loads
   each configured bundle and reports its seal trust — without touching state.

4. **Produce or install the first bundle.** Signer:

   ```bash
   hoike sign --ca demo-ca --crl /var/lib/pki/demo.crl --issuer /etc/pki/demo-ca.der \
     --signing-key /etc/hoike/ocsp-key.p8 \
     --seal-key /etc/hoike/seal-key.p8 --seal-cert /etc/hoike/seal-cert.pem \
     -o /var/lib/hoike/bundles/demo-ca.ahu
   ```

   Enclave edge (offline, server stopped):

   ```bash
   hoike import --bundle /media/transfer/demo-ca.ahu --ca demo-ca --config /etc/hoike/hoike.toml
   ```

5. **Start and verify.**

   ```bash
   systemctl start hoike-signer      # or hoike-edge / hoike-combined
   hoike query --url http://127.0.0.1:2560 --cert /etc/pki/leaf.pem --issuer /etc/pki/demo-ca.pem
   ```

### Two things that surprise operators on day one

**`hoike check` fails until a generation exists.** The bundle stage reports
`FAIL — configuration error: reading bundle bundles/demo-ca.ahu: ... No such
file or directory` and the command exits 1. That is correct — there is nothing
to serve — but it means `hoike check` is not usable as a liveness probe on a
cold volume without a start period. The shipped compose example gates its edges
on a signer healthcheck with `start_period: 30s` and `retries: 6` for exactly
this reason.

**A CRL-backed signer with no good-serial list can only answer `revoked` or
`unauthorized`.** A CRL enumerates revocations, not issuances: it cannot tell
hoike that serial `01` was ever issued. There is no `good_serials`
configuration key — only the `--good-serials` CLI flag, taking a file of hex
serials. Without it, a `partial`-completeness scope answers `unauthorized`
(RFC 9919 §3.2.3) for every serial that is not on the CRL, including every
valid certificate you have issued. Either supply `--good-serials`, or use a
source that knows about issuance (the 389 DS feeds, which populate the SQL
issuance mirror). Operators who see `unauthorized` for a certificate they know
is good should check this first.

A serial is a number, and `hoike sign` reads it as one: `0A`, `000A`, `0x0a`
and `00:0a` are the same serial, in the CRL and in `--good-serials` alike. A
serial that is in both is signed once, as revoked, and the run says so:

```
Note: 1 serial(s) in good.txt are revoked in the CRL; they are signed as revoked.
```

A line in `--good-serials` that is not a hexadecimal serial of at most 20
octets stops the run and names the line; nothing is written. Blank lines and
lines starting with `#` are skipped.

```
Invalid serial in good.txt line 3: '0AZZ' — 'Z' is not a hexadecimal digit
```

Releases through 0.3.2 skipped such a line with a warning, and wrote a bundle
with a duplicate entry key when a revoked serial was repeated with different
zero-padding; readers refuse that bundle at load
(`bundle error: duplicate entry key at index N: <hex>`).

---

## 5. Steady state

**Signer / combined.** Every `batch_interval` seconds the signer reads the
revocation source, derives the next epoch, produces `<label>.ahu`, commits a
snapshot and hot-reloads its own router. With `urgent_revocation = true` a
newly seen revocation triggers an off-cycle pass for that scope alone. "Newly
seen" is measured against what the node's generations state: after a
scheduled pass, the revocations that pass signed; after a restart, the
revocations in the generation the node holds. So a certificate revoked while
a scheduled pass was running, while one failed, or while the signer was down
gets its off-cycle pass at the next poll (releases through 0.4.0 compared
with the source as read after the pass or at startup, and such a certificate
waited for the next scheduled pass). With
`urgent_revocation = "delta"` that pass signs only the newly revoked
certificates and writes `<label>.delta.ahu` beside the bundle (see "Delta
generations" below). With `incremental_signing = true` a scheduled or
on-demand pass keeps the responses of the current generation that still say
what the source says and have at least half of their validity left, and signs
only the rest; the generation it publishes is a whole bundle either way, with
at least half of `validity_secs` ahead of it rather than nearly all (README,
"Incremental signing"). Each
pass logs `signer_generation` on the `audit` target with the CA label, epoch,
entry count, certificates `signed` and `kept`, and `bundle_id`, and records
`hoike_signer_generation_duration_seconds` and
`hoike_signer_certificates_total{ca,how}`. A pass that fails logs
`signer_generation_failed` with its `trigger` (`startup`, `scheduled`,
`urgent`, `on_demand`, `on_demand_all`; `command` for a pass run by `hoike
sign --config`, which has no metrics) and counts in
`hoike_signer_generation_failures_total{trigger}`; the node keeps serving the
generation it has, and the loop tries again at the next `batch_interval`.

You can also produce on demand through the admin plane:
`POST /api/admin/sign/{label}` or `POST /api/admin/sign/all`. Both share the
background loop's signer mutex, so epoch derivation never races.

**Edge.** Serving-only modes poll the bundle directory every **15 seconds** and
hot-reload. The interval is `HOIKE_RELOAD_INTERVAL_SECS` in the service
environment (any positive integer; invalid or zero falls back to 15). A poll
loads a bundle only when its file changed — size, modification time, device
or inode; bundles are published by rename, so a new generation is always
seen. A load reads and verifies the whole bundle, seal included: about 100 ms
of CPU at 25 MB. Releases through 0.3.2 did that on every poll. A failed reload logs a warning, increments
`hoike_bundle_load_failures_total`, and **keeps serving the previous
generation**; it never degrades to serving nothing.

For an immediate pickup instead of waiting out the poll, call
`POST /api/admin/bundles/reload` (minimum role Operator).

**A serial the bundle does not hold.** A request for a serial with no entry
is answered from the generation the node is serving at that moment, not from
the configuration alone:

| Scope of the serving generation | Request | Answer |
|---|---|---|
| No loaded scope for that issuer | any | unsigned `unauthorized` |
| `partial` | any | unsigned `unauthorized` |
| `authoritative-complete` | no nonce | unsigned `unauthorized` |
| `authoritative-complete`, inside its window | nonce, `nonce_policy = "live"` on a node with the key | signed `unknown`, nonce echoed |
| `authoritative-complete`, inside its window | nonce, `nonce_policy = "forward"` | forwarded to `forward_to` |
| `authoritative-complete`, before `thisUpdate` or at/after `nextUpdate` | nonce | unsigned `tryLater` |

A scope counts as `authoritative-complete` only when the CA's configured
`completeness` **and** the admitted bundle's manifest both say so. A
generation the signer downgraded to `partial` (the
`HoikeCompletenessDowngraded` alert) is treated as partial on every node that
admits it — signer, combined and edge — until a complete generation replaces
it, by reload or after a restart. A complete bundle under a CA configured
`partial` stays partial. `GET /api/admin/status` shows both values per bundle:
`completeness` is the one in force, `configured_completeness` is what the
configuration asks for.

A signed `unknown` carries `thisUpdate` = now and a `nextUpdate` that never
passes the generation's own `nextUpdate` (or the responder certificate's
`notAfter`). If the live signer fails, the answer is `internalError`.

**SHA-1 and SHA-256 CertIDs with or without the NULL.** Some clients encode
the digest algorithm in a CertID with a NULL parameter and some leave the
parameter out; both name the same certificate. hoike answers both from the
same entry — pre-signed and live — for SHA-1 and the SHA-2 family. Nothing in
a bundle changes: entries are stored and signed under the NULL form, and a
response carries the CertID as it was signed. A parameter that is neither
absent nor NULL matches nothing.

### Pulling bundles over gossip

Instead of moving files, nodes can fetch each generation from one another.
It needs authenticated gossip (README, rollout sequence) and two settings.

On every node that should hand out bundles — the signer, and normally every
edge, so the signer's link does not serve the whole fleet:

```toml
[server]
publish_bundles = true

[gossip]
advertise_bundle_url = "https://ocsp-1.example"   # this node, as peers reach it
```

On every node that should fetch:

```toml
[gossip.pull]
enabled = true
allowed_hosts = ["signer-1.example", "ocsp-1.example", "ocsp-2.example"]
max_bundle_bytes = 268435456
```

What happens: the signer announces each generation with its URL; a node that
holds an older generation for that CA waits up to `jitter_secs`, fetches the
bundle, checks it is the announced manifest, and installs it exactly as
`hoike import` would. It then announces it too. Every node with gossip on
repeats its announcements every `reannounce_secs` (default 300), and every
node that pulls re-reads what it has heard every `anti_entropy_secs`
(default 300) — that is how a node that was down catches up. An urgent
revocation notice skips the waits.

**Delta generations.** A signer with `urgent_revocation = "delta"` answers a
new revocation by signing just those certificates and keeping the rest of the
generation it holds. It writes two files: the new full bundle, `<label>.ahu`,
and `<label>.delta.ahu`, the difference from the generation before. Nodes do
not serve the delta. A node that holds the previous generation rebuilds the
signer's bundle from it — the same bytes, or the attempt fails — and installs
that through ordinary admission. Nothing changes in an edge's configuration.

- With pull on, the announcement says when the announcing node has a delta
  and from which generation. A node holding that generation fetches the delta
  (`/.well-known/ahu/delta/<digest>`) and fetches the full bundle if that does
  not work out; every other node fetches the full bundle. `allowed_hosts` and
  `max_bundle_bytes` apply to both.
- Without pull, copy either file. `<label>.delta.ahu` in the bundle directory
  is picked up by the reload poll; `hoike import --bundle <label>.delta.ahu`
  installs it on a stopped node. If the node does not hold the delta's base
  the file is ignored (`hoike import` says so and exits non-zero): copy the
  full bundle. A running node looks at an ignored file again when the
  generation it holds changes, so a delta that arrived before its base is
  applied once the base has; and a delta whose installation failed on the
  node's own disk is tried again at the next poll. A node configured without `[[ca]]` blocks does not apply
  delta files — it has no label to look for one under — and passes over
  them when it chooses its bundle: copy it the full bundle. (0.4.0 chose
  the delta as the newest bundle there and refused it, so nothing in the
  directory was loaded while the delta lay in it.)
- A delta generation ends when the generation it was built on ends. It buys
  revocation latency, not validity: the scheduled pass must still run. If the
  current generation has under five minutes left, or the signer holds none it
  produced itself, or the responder certificate changed, the urgent pass signs
  a whole generation instead and says so in the log.
- `signer_generation` audit events carry `form`, `bundle_bytes` and
  `delta_bytes`. On receiving nodes, `hoike_bundle_delta_total{ca,result}` and
  the `bundle_delta_applied` / `bundle_delta_rejected` events say what was
  done with each delta. `rejected` is the only result that points at a fault —
  a delta that does not reproduce the bundle it names, or whose bundle
  admission refused — and the node then takes the full bundle as usual.
- The signer checks for new revocations every 300 seconds
  (`HOIKE_URGENT_POLL_SECS` changes that; the source is read in full each
  time).

Things to know before turning it on:

- **The first bundle is still yours to deliver.** A node with no bundle does
  not start. `hoike import` it once; pull keeps it current afterwards.
- **`allowed_hosts` is the security boundary of the fetch.** List exactly the
  `host` or `host:port` of each peer's `advertise_bundle_url`. An entry
  without a port is the scheme's own port (443, or 80 with `insecure`) and no
  other; case, a trailing dot, an internationalised name and the brackets of
  an IPv6 address may be written either way. `hoike check` warns about an
  entry that is not a host or host:port. An announcement
  naming any other host, another path, or `http://` (without `insecure`) is
  not requested at all (`result="refused_url"`). Do not widen it to a
  wildcard proxy or a load balancer that reaches other services.
- **The seal is the authentication; TLS protects the transfer.** A pulled
  bundle passes the same seal, scope, rollback and continuity checks as a
  file. Use `https` with `ca_cert` for a private CA. `insecure = true`
  allows cleartext `http://` and is for a closed network.
- **Give the pulling node a writable `bundle_dir`.** The installation is
  committed to the state directory first and then written to
  `<bundle_dir>/<label>.ahu`; on a read-only bundle volume the node still
  serves the new generation — from the snapshot in the state directory,
  logging `bundle_install_publication_warning` and
  `bundle_served_from_snapshot` — and after a restart recovers it from
  there. Until the file is written, each directory poll reports the stale
  file as a rollback (`hoike_bundle_load_failures_total`) and changes
  nothing. (0.4.0 committed the generation and went on serving the one
  before until a restart.)
- **Stop the file delivery, or leave it — not half of it.** The directory
  poll keeps running. A file job that delivers an *older* bundle after a
  newer one was pulled is refused as a rollback and pages
  `HoikeBundleRollbackRejected`.
- **An active signer never pulls.** A standby signer does, so it stays level
  for failover without a delivery job.
- **Memory.** One download at a time, held in memory: budget
  `max_bundle_bytes` on top of the serving footprint, and the same per
  concurrent transfer (at most 8) on a node that publishes. A transfer keeps
  its slot until the client has taken the whole body or five minutes have
  passed, whichever is first; a ninth request meanwhile is answered 503 with
  `Retry-After` (`hoike_bundle_publish_total{result="busy"}`). The route is
  unauthenticated, so eight clients that do not read can hold every slot for
  those five minutes: keep it off an untrusted network, or put a proxy with
  per-client limits in front of it.

`hoike check` prints `Publish:` and `Pull:` lines for the effective posture.
Watch `hoike_bundle_pull_total{result}`; the audit events
`bundle_pull_started`, `bundle_pull_installed`, `bundle_pull_rejected` and
`bundle_pull_fork` name the peer and URL. Pull has run between processes on
one host only (`docs/delivery-plans/C5-gossip-pull-on-announce.md`).

### A standby signer

Without a signer lease (next but one section) there is no election: one
signer per CA is active because you made it so, and a second signer host is
safe to keep running only as a **standby**:

```toml
[signer]
standby = true                  # sign nothing until activated
on_foreign_signer = "stall"     # or "alert" (default); "stall" needs gossip
other_signers = ["signer-2"]    # with "stall": the gossip.node_name of every other signer host
chain_generations = true        # see "Chained generations" below
sign_threads = 8                # threads that sign in a pass (default 1); see docs/performance.md
```

A standby runs the full preflight — keys, token, responder certificate, seal
pair — so a broken standby is found at start, not at failover. It then signs
nothing: not at startup, not on schedule, not on a new revocation, and
`POST /api/admin/sign/*` answers `409`. It serves OCSP from the bundle it was
given and re-reads its bundle directory every `HOIKE_RELOAD_INTERVAL_SECS`
(15 by default), exactly as an edge does, so **delivering each generation to
the standby's bundle directory keeps its state level with the fleet**. That is
what makes its first epoch after activation the right one.

A standby needs a bundle to start from. With an empty bundle directory it
exits and says so; install the active signer's current bundle first:

```bash
hoike import --bundle /srv/transfer/issuing.ahu --ca issuing --config /etc/hoike/hoike.toml
```

`hoike check` prints the role (`Start: STANDBY`), whether a second signer can
be detected, and whether generations are chained. `GET /api/admin/signer`
(Viewer) reports `state` (`active`, `standby`, `stalled`, or `no_lease` on a
node with a signer lease it does not hold), every foreign
generation seen, and `behind_fleet` — announcements for this node's CAs that
are ahead of what it holds.

### Signer failover

Use this when the active signer host is lost, or to move signing on purpose,
and the signers have no lease. It is manual: the outage budget in §1 is the
time you have. With `[signer.lease]` the next section replaces steps 1 to 4.

1. **Prove the old signer is stopped.** This is the step nothing checks for
   you. Disable its unit and confirm the process is gone; if the host is
   unreachable, fence it — power it off, or revoke its HSM partition or key
   access — before going on. A signer that is merely partitioned from you is
   still signing.
2. **Bring the standby level.** If it has been running and receiving bundles,
   it already is: `GET /api/admin/bundles` shows the epoch the fleet serves.
   If it was not running, or missed deliveries, install the last published
   bundle with `hoike import` as above, or restore the paired state backup
   (§8). Its next epoch is its own high-water mark plus one, so a standby
   that is behind would sign an epoch the fleet has already seen — and every
   edge would refuse it (`reason="rollback"`).
3. **Activate.**

   ```bash
   curl -sS -X POST -H "Authorization: Bearer $TOKEN" \
     https://standby.example:2561/api/admin/signer/activate
   ```

   Administrator role; audit event `signer_activated` with the operator's
   name. Activation re-reads the bundle directory first, then refuses with
   `409` and a `behind_fleet` list if another node has announced a generation
   this node does not hold. Bring the node level and retry. `{"force": true}`
   overrides the refusal: use it only when the other signer's last generation
   never reached the edges and is to be superseded.
4. **Sign.** `POST /api/admin/sign/all` signs now; otherwise the next
   scheduled pass does.
5. **Verify.** The response's `epoch` is one above the last one the fleet
   served; `hoike_bundle_epoch` advances on the edges once the bundle is
   delivered; `GET /api/admin/gossip` shows no node `epochs_behind`.
6. **Make it permanent.** Set `standby = false` in the new signer's
   configuration, or the next restart puts it back in standby.

**Fail-back.** The old host's state stopped at the generation it last signed.
Before it runs again, set `standby = true` in its configuration and deliver
the current bundle to it. Started as an active signer it would sign the epoch
after its own stale high-water mark, and the fleet would refuse that too.

**If a second signer runs anyway.** A signer that receives another node's
generation announcement for one of its own CAs — ahead of its own, or at the
same epoch with a different manifest — logs it at error, writes the audit
event `foreign_signer_seen`, and counts it in
`hoike_signer_foreign_generation_total{ca}` (alert `HoikeForeignSignerSeen`).
With `on_foreign_signer = "stall"` it also stops signing (`signer_stalled`,
alert `HoikeSignerStalled`) and stays stopped until an administrator
activates it — across restarts too: the stall is recorded in
`<state_db>/signer-stalled.json`, a node that starts with that record signs
nothing at start (`signer_stalled`, `trigger="startup"`), and `hoike sign
--config` refuses. Activation removes the record. (0.4.0 kept the stall in
memory, so a restart ended it and the node signed at once.) A stall that
lands while a pass is signing stops that pass as well: the CA it is on is
signed but not written (`signer_generation_discarded`), and the CAs it has
not reached are not signed. **List the other signer hosts in `other_signers` whenever you
use `"stall"`.** Every node announces the generations it holds, edges
included, and a signer cannot tell from an announcement whether a signer made
it. With the list empty, an announcement from *any* node that names one of
this signer's CAs at a later epoch — or under a producer this signer has no
generation from — stalls it: one compromised edge identity can stop signing,
and with `gossip.auth_mode = "permissive"` so can anything that reaches the
gossip port. With the list set, only those nodes stall this one; what any
other node announces is still logged, audited (`action="alert"`) and counted,
and signing continues. The list is only as good as the names in it, so pair
it with `auth_mode = "required"`, which ties a node name to its key.
Detection needs gossip between the two signers; without gossip
the first sign of a second signer is an edge refusing a bundle
(`reason="fork"` or `"rollback"`, §7). Live-nonce responses are not affected
by a stall: they are signed per request and fork nothing.

### Signer lease

With a lease, two or more signer hosts for a CA are all configured as active
and a shared database decides which one signs. Failover needs nobody: when
the holder stops renewing, another signer takes the lease within `ttl_secs`
and signs at once. It is off unless configured, and it needs a build with the
database's feature (`--features mirror-postgres` or `mirror-mariadb`; a
default build refuses to start with `[signer.lease]`).

```toml
[signer]
chain_generations = true          # recommended with a lease; see below

[signer.lease]
backend = "postgres"              # or "mariadb"; sqlite is refused
dsn_env = "HOIKE_LEASE_DSN"       # the NAME of the variable holding the DSN
tls_ca  = "/etc/hoike/lease-ca.pem"
holder  = "signer-1"              # unique per host; default: gossip.node_name
ttl_secs = 60                     # 15 to 3600
margin_secs = 15                  # 1 to ttl_secs / 3
```

The DSN follows the SQL mirror's rules (README, "SQL issuance mirror"):
`sslmode=verify-full` / `ssl-mode=VERIFY_IDENTITY` with `tls_ca`; cleartext
only by an explicit `disable` / `DISABLED`. The database need not be the
mirror's. hoike creates one table, `signer_lease`, with one row per CA; the
account needs `CREATE TABLE` once and `SELECT`, `INSERT`, `UPDATE` on it.
"Once" is literal from this release on: each new connection still tries to
create the table, and when that is refused it goes on if the table is there.
(0.4.0 failed every connection for an account whose right to create had
been withdrawn, so no signer got the lease.) The table can equally be
created by a DBA beforehand from the statement in
`crates/hoike-sign/src/mirror/lease.rs`.

**What it guarantees.** The database, not the signer, numbers the
generations. A pass asks it for the next epoch, signs, and then asks it to
clear that one bundle for publication; the database says yes only to the
current holder, for the last epoch it handed out. A signer that was paused,
partitioned or slow past its lease gets a no, and **throws the signed bundle
away** — it is never written, installed or announced
(`signer_lease_discarded` audit event). So one epoch has at most one
published generation whatever the signers do, and that is the check every
edge already makes. Nothing changes on an edge, in the bundle format or in
gossip.

**What a node does.**

- It renews every `ttl_secs / 3` and stops relying on the lease
  `margin_secs` before its own deadline, measured on its monotonic clock from
  before the request that granted it. Wall-clock steps on a signer do not
  matter; the database's clock is the only one that judges expiry.
  Renewal goes on while a pass signs, the pass at start included, so a
  pass may be as long as it needs to be; what `ttl_secs` has to cover is the
  path to the database, not the size of a CA.
- Without the lease it behaves like a standby: state `no_lease`, `409` on
  `POST /api/admin/sign/*`, follows its bundle directory, pulls announced
  generations if `[gossip.pull]` is on, and does not count the holder's
  announcements as a second signer. **Deliver generations to every signer**
  (shared transfer, or pull-on-announce) exactly as for a standby: a signer
  that starts with no bundle and no lease exits and says so.
- When it gains the lease it signs a whole generation immediately. Its first
  generation as holder is never a delta.
- A node with several CAs holds the lease for all of them or none.

**Timing.** An unplanned takeover takes up to `ttl_secs` plus one renewal
interval (80 s with the defaults). Raise `ttl_secs` if the path to the
database is slow enough that renewals are missed (`HoikeSignerLeaseFlapping`);
lower it only if 80 s matters against `validity_secs`, which it rarely does.

**Planned handover.**

```bash
curl -sS -X POST -H "Authorization: Bearer $TOKEN" \
  https://signer-1.example:2561/api/admin/signer/release
```

Administrator role; audit event `signer_lease_released`. The node finishes
any pass in progress, gives the lease up and becomes a standby, so another
signer takes over within one renewal interval instead of a whole TTL. It
competes again after `POST /api/admin/signer/activate` (or a restart, unless
`signer.standby = true`). `activate` on a node in `no_lease` answers `409`:
a lease is not granted by an operator, it is released by the holder.
`signer.standby = true` still means "do not compete".
If the database could not be told, the answer and the audit record carry
`store_error`: this node has stopped signing, but the lease stays its own in
the database until it expires, so the other signer takes over after up to a
TTL, not a renewal interval.

**Every signer needs a `holder` name of its own.** The name is all the
database knows a signer by. Two hosts with the same one — a cloned
configuration, a restored image, two hosts whose `gossip.node_name` is the
same — are one holder to it: both hold the lease, and both sign. The
database still numbers their generations apart, and refuses to clear one
that is not the last number it gave out or a second bundle under a number
it has cleared, so one of each colliding pair is discarded
(`signer_lease_discarded`, and that host then reports the lease lost). They
do not fork the fleet, but they take turns failing; nothing detects the
shared name itself. Check it when adding a signer.

**Every signer of a lease must be configured with the same CAs.** A node
holds the lease for all of its CAs or for none, and hands back what it took
when it cannot have the rest. Two signers whose `[[ca]]` sets overlap but
differ can each be refused by the other for good — one holds CA A, the
other wants A and B and gives B back each round — or trade the lease back
and forth. `hoike check --online` on each signer prints the row per CA;
the holder must be the same in all of them.

**The database is now a signing dependency.** While no signer can reach it,
no signer signs (`HoikeSignerLeaseStoreUnreachable`); serving is unaffected
and responses stay valid for `validity_secs`, so the outage budget in §1
applies to the database too. Run it the way that budget demands. Two
properties are required of it:

1. *It must not lose acknowledged writes on failover.* Use synchronous
   replication (PostgreSQL `synchronous_commit = on` with a synchronous
   standby; Galera or semi-synchronous replication for MariaDB). An
   asynchronous replica promoted after a crash can hand out an epoch a
   second time.
2. *Its clock must not jump.* Lease expiry is the database server's clock.

A database that takes a call and does not answer is treated as unreachable:
a signer gives a call up after at most 16 s (less with a `ttl_secs` under
30) and reports `signer_lease_store_error`, then tries a fresh connection
at the next renewal.

**After restoring the lease database from a backup**, its epoch counter may
be behind the fleet. The holder's own state keeps it above anything it
published or was given, so **bring every signer level with the fleet before
it can take the lease** (deliver or `hoike import` the current bundle, as for
a standby). A signer that was not level repeats epochs: every edge refuses
them (`reason="rollback"`, and with chained generations one further
generation as `reason="fork"`), loudly, until its numbering is clear of what
the fleet holds — an outage of signing progress, not a fork. `hoike check
--online` prints each CA's row (holder, term, epoch); compare `epoch` with
`hoike_bundle_epoch` on the edges before starting signers after a restore.

**The same holds the first time the lease is enabled, and after the lease
table is emptied**: the counter starts at zero, and the only thing that keeps
the first holder above the fleet is that node's own mark. Start the signer
that is level with the fleet first, alone, and let it publish one generation
before any other signer can ask. `hoike check --online` warns for each CA
whose counter is behind the epoch the node itself holds, and for a CA with
no counter on a node that holds no generation of it (that node would start
at epoch 1). A holder's first generation on a store that has cleared none is
audited as `signer_lease_first_generation`, with the epoch and the node's
own mark. Nothing refuses it: the node cannot tell a CA that is new from a
fleet it has not heard from.

**Chained generations with a lease.** With `chain_generations = true` the
new holder's first generation names the last one the database cleared, even
if that generation never reached the new holder. Recommended: it makes the
sequence auditable end to end (`ahu inspect`).

**Looking at it.** `hoike check` prints the lease settings and the channel
to the database; `--online` adds the rows. `GET /api/admin/signer` has a
`lease` object: `held`, this node's `holder` name, `store_error` when the
last renewal failed, and each CA's row. Metrics:
`hoike_signer_lease_held` (0/1), `hoike_signer_lease_renew_failures_total`,
`hoike_signer_lease_unpublished_epochs_total`,
and `hoike_signer_state{state="no_lease"}`. Audit events:
`signer_lease_acquired`, `signer_lease_lost`, `signer_lease_unavailable`,
`signer_lease_released`, `signer_lease_discarded`,
`signer_generation_discarded`, `signer_lease_first_generation`.

**Epochs that are used and not published.** The database hands out an epoch
before a pass signs. A pass that then fails, or is discarded, leaves that
number unused: the next generation skips it. That is harmless one at a time,
and edges accept a jump of up to 10,000. A signer that fails every pass for
long enough — an HSM that is down, a source that is down — uses that
distance up while the fleet stays on its last generation, and the first
generation it does publish is then refused everywhere as an implausible
jump. `hoike_signer_lease_unpublished_epochs_total` counts them per signer
(it lags by one pass and restarts at zero with the process). No alert rule
ships for it yet; a starting point is
`increase(hoike_signer_lease_unpublished_epochs_total[6h]) > 50`, and
`HoikeSignerPassFailing` already fires on the failing passes
themselves. Compare the row's `epoch` and `confirmed` in `hoike check
--online` for how far apart they are.

**What it does not do.** It does not stop a host you have lost control of
from *serving*, and it does not protect against two signers pointed at
different lease databases, or one configured without `[signer.lease]` at
all — `on_foreign_signer` detection (above) still covers those, and stays
on. What it treats as a second signer is narrower for the holder: every
node announces what it holds, and a holder that took over without the last
holder's last generation — or whose predecessor publishes one late — hears
of epochs its own lease numbered. Until one of its own generations has been
cleared it reports none of them; after that it reports an epoch past the one
it last had cleared, or that epoch under another manifest. (0.4.0 stalled
on any of them, which with `"stall"` stopped the new holder in its first
pass.) **A stalled holder keeps the lease**: it goes on renewing, so no
other signer takes over until it is activated or released — the stall is
meant for the CA, not for one host. It has run against single PostgreSQL and MariaDB servers, not against
managed or clustered databases (`docs/qualification/sql-mirrors.md`).

### Chained generations

With `signer.chain_generations = true` every generation carries the digest of
the manifest it follows (`ahu inspect` prints `prev_manifest_digest`). An edge
then refuses a generation at the next epoch that was built on a different
predecessor — the signature of two signers — in addition to the same-epoch
check it always made. A full generation further ahead is admitted on its epoch
and seal: an edge that missed a pass is not locked out.

That admission is not a check of descent: nothing the edge holds says whether
a generation two or more epochs ahead was built, some generations back, on
the one it holds. Each one is logged as `bundle_chain_skipped` on the `audit`
target (producer, `held_epoch`, `epoch`, the number `skipped`) and counted in
`hoike_bundle_chain_skipped_total{producer}`. An edge that receives every
generation never counts one; a steady rate means the edge is fed less often
than the signer signs — a pull or poll interval longer than the shortest
interval between passes, urgent ones included — and for that edge the chain
detects a second signer only when it happens to receive the generation
directly after the one it holds.

**Upgrade every edge before switching this on.** Readers from 0.3.2 and
earlier apply the link strictly: after one missed generation they refuse
every later chained one with `reason="fork"`, and stay that way until their
state is restored. The setting is off by default for that reason.

**Every bundle has an identity.** Since this release each produced bundle
carries a UUIDv7 `bundle_id`, visible in `ahu inspect`, in the
`signer_generation` / `bundle_install` audit events, in
`GET /api/admin/bundles`, and in the web UI's bundle table. Quote it when
correlating a signer pass with what an edge is serving — it is more precise
than an epoch number, which only orders generations within a scope.

---

## 6. Monitoring

`deploy/prometheus/hoike.rules.yml` ships 30 alerts with promtool unit tests
(`deploy/prometheus/tests/`), and `deploy/grafana/hoike-dashboard.json` is a
reference dashboard. The `for:` durations and thresholds are calibrated for a
24-hour validity window with a 1-hour batch interval; retune them to your own
numbers before deploying.

Metrics require a build with the `metrics` feature and a configured
`server.metrics_listen`. Configuring `metrics_listen` without the feature is
refused at startup rather than silently ignored.

### How long a revocation takes to arrive

The signer writes the latest revocation time among a generation's entries
into its manifest. Each node exports two gauges from it, per CA:

| Metric | Meaning |
|---|---|
| `hoike_bundle_newest_revocation_timestamp_seconds` | The latest revocation time in the generation being served. |
| `hoike_revocation_propagation_seconds` | Seconds from that time to this node starting to serve the generation, for the last generation that brought a later revocation. |

The slowest node in the fleet, and an alert on it:

```promql
max by (ca) (hoike_revocation_propagation_seconds)
max by (ca) (hoike_revocation_propagation_seconds) > 2 * 3600
```

Set the threshold from your own `batch_interval` and distribution method;
no alert for it ships in `hoike.rules.yml`. `/api/admin/bundles` carries the
same two numbers as `newest_revocation` and `revocation_lag_secs`.

What the number is and is not:

- It starts at the CA's revocation time, so it includes the time the CA took
  to publish (a CRL's issuing interval, for a CRL source) and any clock
  difference between the CA and the node.
- It is absent until a node, since it started, has received a generation
  with a later revocation time than the one it held. The generation a node
  starts with is not measured.
- A revocation whose time is earlier than one already served is not
  measured, and neither is a certificate coming off hold.
- A generation signed by an earlier release carries no time. The gauge keeps
  its last value.

### Which nodes are behind, from one place

Every node with gossip on announces the generations it holds every
`gossip.reannounce_secs` (default 300), whether or not it publishes its
bundles. A node that hears them exports, for each other node:

| Metric | Meaning |
|---|---|
| `hoike_fleet_node_epochs_behind{node}` | How many epochs the node is behind the newest generation announced by anyone, for its worst CA. |
| `hoike_fleet_node_last_heard_seconds{node}` | Seconds since the node last announced. |

Scrape one node that hears the whole fleet, a signer usually, and the two
alerts `HoikeFleetNodeBehind` and `HoikeFleetNodeSilent` cover every edge
without relying on the edge's own alerts reaching you.
`/api/admin/gossip` lists the same per node under `nodes`.

What this is and is not:

- It is what each node *says* it holds, signed by that node's gossip key. It
  is not a probe of what the node answers.
- A node with gossip off, or one that never reached the node scraped, has no
  series at all. Compare the node names against your inventory.
- The node scraped does not appear in its own view.
- A node silent for an hour leaves the table; its last-heard age keeps
  counting until the node scraped restarts, and the alert stops after a day.
- In a fleet mixing this release with earlier ones, an earlier edge
  announces only if it publishes its bundles.

Each announcement carries the time its node made it. A node keeps the latest
from each other node for each CA, relays it once, and drops a copy, an
earlier one, one dated more than an hour back or more than five minutes
ahead. Two consequences:

- A node's last-heard age is the age of something that node said, not of an
  echo passed around by others, so a node that has stopped shows as silent.
- Node clocks have to agree to within the hour, which OCSP needs anyway. A
  node whose clock is further off is not heard: it shows as silent.

Earlier releases did neither: a node on an old epoch was often not heard,
because a newer announcement from any node displaced it, and every copy
heard was relayed again.

### Health probes

`server.health_listen` (for example `"0.0.0.0:2563"`) opens a plain-HTTP
listener with two routes. It needs no build feature. The same routes are on
`metrics_listen`. They are never on the OCSP port, where every path is an
OCSP request.

| Route | 200 means | Otherwise |
|---|---|---|
| `GET /healthz` | The process is serving HTTP. | No answer. |
| `GET /readyz` | Every configured CA has a bundle loaded and the clock is inside its validity window. | 503, with the reason per CA. |

A node past its bundle's `nextUpdate` keeps answering OCSP, with responses
clients reject as stale. `/readyz` is what lets a load balancer route around
it. The body names each CA:

```json
{"ready":false,"cas":[{"ca":"issuing-ca","state":"expired","valid_until":1797800000}]}
```

`state` is `ready`, `expired`, `not_yet_valid` (clock skew, or a post-dated
generation) or `no_bundle`. Readiness says nothing about whether the bundle
is the *newest* one: a node serving a valid generation that the fleet has
moved past is ready. Watch `epochs_behind` on the gossip view for that.

Kubernetes:

```yaml
livenessProbe:
  httpGet: { path: /healthz, port: 2563 }
  periodSeconds: 10
readinessProbe:
  httpGet: { path: /readyz, port: 2563 }
  periodSeconds: 10
  failureThreshold: 2
```

Do not point a liveness probe at `/readyz`: restarting a node does not give
it a fresh bundle, and a fleet whose signer is down would restart in a loop.

| Alert | Severity | What it means | First action |
|---|---|---|---|
| `HoikeResponderDown` | critical | The scrape target is gone. | Check the unit; relying parties are now failing open or closed depending on their policy. |
| `HoikeBundleExpired` | critical | `next_update_seconds <= 0`. Responses are past `nextUpdate`. | Treat as an outage. Publish a fresh generation; see §7. |
| `HoikeBundleRollbackRejected` | critical | An older or implausibly advanced epoch was offered and refused. | Never "fix" by resetting state. See §7 (`rollback`). |
| `HoikeBundleForkRejected` | critical | A bundle's `prev_manifest_digest` does not match what this host last admitted — two divergent signing chains for one scope. | Stop publishing from the second signer before anything else. See §7 (`fork`). |
| `HoikeBundleExpiringSoon` | warning | Under 4 hours of window left. | The signer has been down for most of its budget. Fix the signer or publish manually. |
| `HoikeBundleStale` | warning | The served bundle is older than 48 hours. | A bundle that is old but still valid; the signer stopped. |
| `HoikeEpochNotAdvancing` | warning | `hoike_bundle_epoch` flat for an hour. | Signer loop alive but producing nothing — check the revocation source. |
| `HoikeBundleLoadFailing` | warning | Load failures for a reason other than rollback/fork. | See §7. |
| `HoikeRoutingCollision` | warning | One CertID matched more than one loaded scope. | Two bundles claim the same CA. Resolve which is authoritative; the responder answers from the first match and logs `routing_collision` with the chosen label. |
| `HoikeCompletenessDowngraded` | warning | A generation that claimed `authoritative-complete` was downgraded to `partial`, usually a missed `reconcile_secs` bound on the timestamp feed. | Fix the reconciliation cadence; until a complete generation is admitted, every node serving this one answers `unauthorized` on a miss and signs or forwards no `unknown` (§5). |
| `HoikeInternalErrors` | warning | `status="internalError"` responses: a live signature failed, or a forward was refused before it was sent (a cleartext `forward_to` without the insecure override). | Logs; this is a bug, exhausted resources or a forwarding misconfiguration, not a client problem. |
| `HoikeUnauthorizedSurge` | warning | A rising share of `unauthorized`. | Usually the good-serials trap in §4, a CertID the bundle does not cover, or a client querying the wrong responder. |
| `HoikeRequestLatencyHigh` | warning | p99 above threshold. | Check bundle size and reload interval before blaming the network. |
| `HoikeSignerGenerationSlow` | warning | Signing passes taking too long. | Source size, HSM latency, or contention with on-demand signing. |
| `HoikeCrlFetchFailing` | warning | Every fetch of a CA's CRL (source configured by `url`) failed or was refused for 30 minutes. Signing continues from the cached CRL. | Check the CRL host. `rejected` and `replayed` results mean it is serving a CRL that does not verify or is older than the one held: read the `crl_fetch_rejected` / `crl_fetch_replayed` audit events. A `replayed` result names what decided it (`cRLNumber` when both CRLs carry one, else `thisUpdate`); a CA whose CRL numbers started again under the same key needs the files in `state_db/crl-cache/` removed, while a cache left by another key is discarded by itself (`crl_cache_discarded`). `hoike check --online` reproduces the fetch. |
| `HoikeCrlExpiringSoon` | critical | The cached CRL has under two hours to `nextUpdate` and no newer one has arrived. | Restore the CRL host or the CA's CRL publication before it expires; after that every pass for the CA fails. Tune the threshold to the CA's CRL overlap. |
| `HoikeSignerPassFailing` | warning | A signing pass failed in the last hour, or the node started on a failed first pass and no pass has succeeded since. The node is serving its last generation. | Read the `signer_generation_failed` audit event; usually the revocation source. `hoike check` on the signer rules out its own material. |
| `HoikeForeignSignerSeen` | critical | A signer received another node's generation for a CA it signs, ahead of or forked from its own. Two signers are producing. | Stop one of them before anything else. `foreign_signer_seen` audit events and `GET /api/admin/signer` name both nodes. §5 (Signer failover). |
| `HoikeSignerStalled` | critical | A signer with `on_foreign_signer = "stall"` stopped signing after such a sighting. | Decide which signer is the active one, stop the other, then `POST /api/admin/signer/activate` on the one that stays. |
| `HoikeNoActiveSigner` | warning | Every scraped signer has been in standby, stalled or without the lease for 15 minutes. | If the active signer is down, fail over (§5). |
| `HoikeSignerLeaseStoreUnreachable` | critical | A signer's lease renewals have been failing for minutes. No signer signs while the lease database is unreachable. | The database first. `signer_lease_unavailable` audit event and `lease.store_error` in `GET /api/admin/signer` give the error. §5 (Signer lease). |
| `HoikeSignerLeaseNotHeld` | critical | Signers with a lease are running and none has held it for 5 minutes. | Every node is a standby (released or `signer.standby`) — activate one — or none reaches the database. §5 (Signer lease). |
| `HoikeSignerLeaseFlapping` | warning | A signer gained or lost the lease more than four times in 30 minutes. | Renewals are arriving late: database latency, a starved signer process, or `ttl_secs` too short. |
| `HoikeBundlePullFailing` | warning | Every pull of an announced generation for a CA failed for 30 minutes. The node serves what it holds. | `bundle_pull_rejected` audit events name the peer, URL and reason: `refused_url` is an `allowed_hosts` mismatch, `too_large` is `max_bundle_bytes`, `rejected` is a wrong or inadmissible bundle (§7), `error` is the transfer. |
| `HoikeBundlePullFork` | critical | A peer announced this node's epoch under a different manifest. Nothing was fetched. | Two signers produced the same epoch. Stop one; §5 (Signer failover). |
| `HoikeGossipMembersDown` / `HoikeGossipNoPeers` | warning / info | Fleet membership shrank or is empty. | No serving dependency. With pull-on-announce, a node outside the mesh stops receiving generations: check `hoike_bundle_epoch` on it. |
| `HoikeSha1CertIdsPersist` | info | Clients still sending SHA-1 CertIDs after 24 hours. | Plan the client migration before narrowing `certid_compat` from `dual`. |

**Request status on a forwarding node.** `hoike_requests_total{status}` says
what the client was sent. `forwarded` means the upstream's answer was relayed.
When the node answers in the upstream's place the label is the answer it gave:
`tryLater` (upstream unreachable, a non-2xx reply, the wrong media type or an
oversized body) or `internalError` (a forward refused locally). Before this
release all three were counted as `forwarded`, so a dashboard that divides
`forwarded` by all requests will show a lower, and now correct, ratio during
an upstream outage. `hoike_nonce_requests_total{outcome="forwarded"}` counts
forward attempts, whatever came back.

**Nonce work is bounded per CA.** A request with a nonce asks for a signature
on this node (`nonce_policy = "live"`, and any miss in an
authoritative-complete scope) or for a request to the signer
(`forward_to`), and the OCSP listener takes such requests from anyone. One
CA has at most 64 of them under way at a time — waiting for the responder
key, signing, or forwarded and unanswered. A request beyond that is answered
`tryLater` at once and counted as
`hoike_nonce_requests_total{outcome="shed"}` and
`hoike_requests_total{status="tryLater"}`; requests without a nonce are not
affected. A steady `shed` rate means clients send nonces faster than the key
or the signer answers: look at the signer first, and at who is asking.

The `audit` tracing target is always compiled in, feature flags or not, and
carries the operationally significant events: `bundle_admission`,
`bundle_load_failed`, `bundle_install`, `bundle_install_committed`,
`bundle_install_publication_warning`, `bundle_served_from_snapshot`,
`bundle_chain_skipped`,
`signer_generation`,
`signer_generation_failed`, `signer_standby`, `signer_activated`,
`foreign_signer_seen`, `signer_stalled`, `bundle_pull_started`,
`bundle_pull_installed`, `bundle_pull_rejected`, `bundle_pull_fork`,
`bundle_delta_materialized`, `bundle_delta_applied`, `bundle_delta_rejected`,
`routing_collision`,
`completeness_downgraded`, `request_rejected`, `serials_query`,
`operator_login`, `operator_login_failed`, `operator_logout`, `bundle_reload`,
`key_rotation`,
`audit_log_opened` and `audit_checkpoint` (in the audit file only). Route it to a longer-retention sink
than ordinary diagnostics.

Two of these a client of the OCSP listener causes at will: `request_rejected`
(a request for a serial no bundle holds) and `routing_collision`. Each is
recorded at most once every 10 seconds, and the record carries
`unrecorded_since_last`, the number passed over since the record before it.
Every request is counted, whatever is recorded:
`hoike_requests_total{status="unauthorized"}` and
`hoike_routing_collisions_total`. The audit trail is the record of what was
done to the node; its size and pace are not something a client sets.

### The audit file

```toml
[audit]
path = "/var/log/hoike/audit.jsonl"
```

With this, every audit event is also appended to a file of its own, one JSON
record per line, whatever `RUST_LOG` says. The shipped units create
`/var/log/hoike`. A node that cannot open the file does not start. Each
start writes an `audit_log_opened` record, whose `command` is `serve`.

`hoike sign --config` writes the same file: a pass opens it, records its
start (`command` is `sign`), the installation and the `signer_generation`,
signs a checkpoint if there is a key, and exits. On a signing host that is
never left running, that is the whole record of what it signed. A pass that
cannot open the file does not sign. `hoike import` does not write the file:
its `bundle_install` records are in the command's own log output only.

```json
{"event":"bundle_install","fields":{"ca":"issuing-ca","epoch":7,"message":"..."},"prev":"9f2c…","seq":42,"time_unix_ms":1797800000000}
```

`prev` is the SHA-256 of the line before, and `seq` counts up by one, across
restarts and rotations. So:

```bash
hoike audit verify /var/log/hoike/audit.jsonl
```

reports the line after any record that was changed, removed or inserted, and
exits 1. It ends with the last record's number and digest:

```
records:  1841 (sequence 1 to 1841)
head:     1841:5b0e…c41a
result:   the chain holds
```

Files with no record in them at all are a fault (`empty:`, exit 1): that is
what an emptied audit file looks like, and there is nothing in it to hold.

**Nor does it protect the start of the set you give it.** A file whose first
records were removed reads like a rotated file given alone, and verifies
with the note that records before its first were not checked. When the
files you give are the whole record, say so:

```bash
hoike audit verify --from-start audit.jsonl.1 audit.jsonl
```

That fails unless the first record is the first of its chain.

**The chain does not protect the end of the file.** Someone who can write
the file can cut records off the end, or write the whole file again with a
new chain, and `verify` alone will pass it. What shows that is a head kept
where they cannot reach. Copy the `head:` line off the host on a schedule,
and check a later capture against it:

```bash
hoike audit verify --expect-head 1841:5b0e…c41a /var/log/hoike/audit.jsonl
```

That fails if record 1841, exactly as it was, is no longer in the file.
The two sections below are the two ways hoike does this for you: it signs
for the records, and it sends them off the host.

Operating it:

- **Rotation.** Rename the file (logrotate `create`, not `copytruncate`). The
  node notices on its next record and starts a new file at the same path,
  whose first record names the last one of the old file. Verify a rotated
  set oldest first: `hoike audit verify audit.jsonl.1 audit.jsonl`. A newer
  file alone verifies with a note that it starts mid-chain.
  `copytruncate` breaks the chain.
  A node that is not running when the file is renamed — a restart in
  `postrotate`, a `hoike sign --config` host — finds no file at its next
  start. It starts one there and numbers on from the head it kept
  (`resume = "new_file"`), so the set still verifies oldest first and `seq`
  still counts up across the restart. The same is what a start finds after
  the audit file was removed: the new file names a record that is not in
  it, and never reads as a chain from sequence 1.
- **A write that fails** (disk full, directory gone) loses that record from
  the file. The node keeps serving, says so on stderr, and counts it in
  `hoike_audit_log_write_failures_total`; the event is still on the
  diagnostic stream. Alert on that counter if the file is your record.
  A write that got part of a line down before it failed leaves that part
  as a line of its own, which `verify` reports once, like a record cut
  short by a crash; the records after it are whole and chained to it.
  `hoike_audit_log_records_total` counts what was written.
- **Durability.** A record is handed to the operating system when the event
  happens and is not forced to disk, so a power loss can lose the last few.
  A record cut short by a crash stays in the file; the next start writes
  past it and `verify` reports that one line.
- **Between runs.** A start takes the chain up from the last line of the
  file, and that line is whatever was left there. So the node keeps the
  number and digest of the last record it wrote in
  `<state_db>/audit-head` (mode 0600; the state directory is the node's
  alone, the audit file is read and rotated by others), and each start holds
  the file to it. The `audit_log_opened` record carries the outcome as
  `resume`: `new` (an empty file, nothing kept), `continues`, `new_file`
  (an empty file and a head kept: see Rotation), `no_head` (records and
  nothing kept: the first start of a version that keeps a head, or a new
  state directory), or `mismatch`, with `expected_head` and
  `found_head`. A `mismatch` is also said on stderr, and `verify` reports it
  as a fault at that record: the end of the file was cut, changed or added
  to while the node was stopped. A power loss does that too — neither file
  is forced to disk — so after one, expect one such record. Whoever can
  write the state directory can write the head: this holds against the
  file's other writers, not against the `hoike` user.
- **One writer.** The file belongs to one node. `hoike serve` and `hoike
  sign --config` open it only once they hold the state directory's lock, so
  one that is refused the lock — a second server started by mistake, a pass
  run while the server is up — writes nothing. Two nodes given the same
  path, or any other process appending to it, produce two chains
  interleaved, which `verify` reports as broken.

### Signed checkpoints

```toml
[audit]
path = "/var/log/hoike/audit.jsonl"
checkpoint_key = "/etc/hoike/audit-checkpoint.key"
# checkpoint_secs = 300
```

```bash
openssl genpkey -algorithm ed25519 -out /etc/hoike/audit-checkpoint.key
```

```bash
openssl pkey -in /etc/hoike/audit-checkpoint.key -pubout -out audit-checkpoint.pub.pem
```

With a key, the node writes an `audit_checkpoint` record: an Ed25519
signature over that record's sequence number and its `prev`, and so over
every record before it. It writes one at each start, which signs for
whatever the last run left unsigned, and then at most `checkpoint_secs`
after any record that has none over it. A quiet node writes none.

Keep the public half off the host and verify with it:

```bash
hoike audit verify --checkpoint-key audit-checkpoint.pub.pem /var/log/hoike/audit.jsonl
```

```
records:  1841 (sequence 1 to 1841)
head:     1841:5b0e…c41a
signed:   through sequence 1839; 2 later record(s) have no signature over them yet
result:   the chain holds
```

With `--checkpoint-key`, every checkpoint must be signed by that key and
there must be at least one; a file written again by someone without the key
fails for as long as the node that holds the key has not started on it. A
start signs for the file as it finds it, so what stands between a rewritten
file and a signature is the head the node keeps ("Between runs" above): a
start that finds another end than the one it left says `resume = "mismatch"`
in the record it then signs, and `verify` reports that. Give the option more than once after replacing a key. Without the
option, checkpoints are counted and not judged.

What this does and does not give you:

- The key is a file the node reads. **Someone who can run as the `hoike`
  user, or as root, can read it and sign a rewritten file.** The signature
  holds against someone who can write the audit file and cannot read the
  key: log tooling, a backup that was altered, a copy handled off the host.
  Mode 0400, owned by `hoike`. A key file that its group or everyone can
  read or write is warned about by `hoike check` and at every start, and is
  still used. There is no HSM-held checkpoint key.
- Records after the last checkpoint are not signed for, and a file cut back
  to an earlier checkpoint still verifies. `signed: through` tells you how
  far the signatures reach; an off-host head, or the collector below, is
  what shows a cut.
- The key must be a key of its own. hoike refuses the gossip identity key
  here; the OCSP and seal keys are other algorithms and do not load.
- A node stopped by a signal writes no last checkpoint. The next start
  signs for those records — as it finds them. They are the node's own if
  that start's `audit_log_opened` says `resume = "continues"`.

`hoike_audit_log_checkpoints_total` counts them. `hoike check` prints the
public key the node will sign with.

### Sending the audit records off the host

```toml
[audit]
path = "/var/log/hoike/audit.jsonl"
journal = true
```

With this, each record written to the file is also handed to journald, the
same line, under the identifier `hoike-audit`:

```bash
journalctl -t hoike-audit -o cat
```

From there the supported path is systemd's own forwarder,
`systemd-journal-upload`, to a `systemd-journal-remote` collector over
HTTPS (package `systemd-journal-remote` on both ends):

```ini
# /etc/systemd/journal-upload.conf on the node
[Upload]
URL=https://audit-collector.example.net:19532
ServerKeyFile=/etc/ssl/private/journal-upload.pem
ServerCertificateFile=/etc/ssl/certs/journal-upload.pem
TrustedCertificateFile=/etc/ssl/ca/audit-collector-ca.pem
```

It forwards the node's whole journal; there is no filter. On the collector,
take one node's records out and check them as you would the file:

```bash
journalctl -D /var/log/journal/remote -t hoike-audit _HOSTNAME=edge-01 -o cat > edge-01.audit.jsonl
```

```bash
hoike audit verify --checkpoint-key audit-checkpoint.pub.pem edge-01.audit.jsonl
```

One chain per node: where a host runs more than one node, add
`_SYSTEMD_UNIT=` to the match. This is the anchor for an edge: the
collector's copy is out of reach of the node, so a node file that was cut
or written again no longer matches it. Check a node file against the head
the collector's copy ends at with `--expect-head`.

What happens when something on the way is down:

| What is down | What happens |
|---|---|
| The collector | hoike does not know and does not wait. journald keeps the entries on the node; `systemd-journal-upload` keeps its position and sends from there when the collector answers again. Nothing is lost unless journald discards the entries first: size `SystemMaxUse=` and retention for your longest outage. |
| journald on the node | The record is in the file and not in the journal. hoike keeps serving, says so on stderr, and counts it in `hoike_audit_log_journal_failures_total`. The collector's copy then has a gap, which `verify` reports there as a break. |
| journald is there and not reading (stopped, hung, restarting behind a socket systemd holds) | Once its socket's queue is full, the record is in the file and not in the journal, and is counted in `hoike_audit_log_journal_failures_total`, as above. hoike does not wait for journald. |
| journald at start | A node with `journal = true` and no journald socket does not start. `hoike check` reports it. |
| journald's rate limit is reached | journald drops entries without telling hoike (default 10 000 per 30 s per unit). Events a client causes are paced (above), so this takes an unusual burst of the others. The collector's copy has a gap; the node's file does not. Raise `LogRateLimitBurst=` in the unit if the collector's copy must be whole under load. |

A gap at the collector is not a loss: the node's file has every record, and
the two can be compared.

What is tested: `scripts/audit-journal-lab.sh`, which CI runs (job "Audit
records off the host"), sends a node's records through journald and
`systemd-journal-upload` to a collector, takes the collector away while the
node goes on writing, brings it back, and checks that the collector's copy
is the node's file line for line, that its checkpoints verify and that it
ends at the node's head. The collector there is on loopback over plain
HTTP, and the node is one that starts and stops. The TLS configuration
above, a journald that discards entries, and collectors other than
`systemd-journal-remote` are not tested.

---

## 7. Failure triage by load-failure reason

`hoike_bundle_load_failures_total{ca,reason}` buckets every admission failure
into one of six reasons. Each means something different and three of them must
never be "fixed" by clearing state.

### `reason="rollback"`

An older epoch, or an epoch jumping more than 10 000 generations ahead, was
offered for a scope this host has already admitted.

```
epoch rollback: scope <producer>:<key-hash-prefix> epoch 4 <= high-water 7
epoch jump too large: scope … epoch 100 jumps 99 from high-water 1 (max allowed: 10000)
```

This is the anti-rollback mechanism working. Causes, in order of likelihood:

1. An old bundle was republished — a stale `rsync` source, a restored backup of
   `bundle_dir` without the matching state, a replayed USB stick. **Publish the
   current generation.** Nothing is wrong with the responder.
2. The state directory was restored from a *newer* backup than the bundle
   directory. Restore both from the same point (§8).
3. The signer's epoch counter went backwards — it lost its own state, or two
   signers are producing for one scope. That is a fork in disguise; go to
   `fork`.

Do not delete `state.json`. Resetting the high-water mark is exactly the attack
the mark exists to stop, and it discards the only record of what this host has
already served.

### `reason="fork"`

```
fork detected: prev_manifest_digest mismatch for scope <scope>
```

Two divergent chains of generations exist for one CA scope. In practice: a
second signer was brought up for a CA that already had one, or a signer was
restored from a backup and resumed producing from an earlier point while the
original kept going.

With chained generations (§5) this is also what an edge reports when the next
epoch names a predecessor other than the generation the edge holds.

Stop one of the two producers before you touch anything else. Decide which
chain is authoritative (the one the fleet has actually been serving — compare
`hoike_bundle_epoch` and the `bundle_id` values in `GET /api/admin/bundles`
across hosts), retire the other signer's state and keys, and republish from
the surviving chain. Only then does the edge admit new generations again.

### `reason="bundle"`

The file is not an admissible bundle: structural failure, digest mismatch,
seal that does not authenticate against configured trust, a producer not
authorised for the scope it claims, a duplicate entry key, or a compressed
bundle (decompression is unimplemented and admission refuses those).

The error names the path and the specific fault. Reproduce with:

```bash
ahu verify /var/lib/hoike/bundles/demo-ca.ahu --config /etc/hoike/hoike.toml
hoike check --config /etc/hoike/hoike.toml
```

`ahu verify` without `--config` checks structure only and says so
(`Structure valid; authenticity not checked.`) — that is not an authentication
result, so do not use it as one.

### `reason="state"`

The state store or its lock failed. Most often: another writer holds
`.writer.lock` (stop it), the directory is not writable by the service user
(the shipped units run as `hoike` with `StateDirectory=hoike`, mode 0700), or
the state file is corrupt.

One state error deserves its own treatment. If you see:

```
durability uncertain after replacing <path>: <reason>. The replacement may or
may not survive a crash — stop writers, inspect the persisted descriptor, and
reopen state before continuing; do not assume the previous generation was
preserved
```

do exactly that: stop the writer, look at `state.json` and `generations/` on
disk, and restart. Do not assume either the old or the new generation survived.

### `reason="io"`

Disk, permissions, a missing bundle, a full filesystem. Check `df`, the mount,
and the unit's `ReadWritePaths`. An edge with a read-only `bundle_dir` is
normal; a read-only *state* directory is not.

### `reason="other"`

Anything unclassified. Read the log line; the error text is specific even when
the bucket is not.

---

## 8. Backup and restore

**The rule: the state file and its committed snapshots are one backup unit.**
`state.json` references snapshots in `generations/` by path and digest. A
backup of one without the other is not restorable — restore a newer
`state.json` against older snapshots and the referenced file is missing;
restore an older `state.json` and you have rolled back your own high-water
mark.

### What to back up

| Path | Why |
|---|---|
| `/var/lib/hoike/state/` (whole directory, `generations/` **and** `mirror/` included) | Anti-rollback marks plus the exact bytes being served. The unit of recovery. On a signer using a 389 DS feed this also holds the SQL issuance mirror (`mirror/<label>.sqlite3` on the default SQLite backend) — the signer's single copy of truth about which serials were issued. Losing it costs a full reconciliation pass, not correctness. |
| `/etc/hoike/` | Configuration, trust material, seal pins. |
| Signing and seal keys (signer only) | Unless they live in an HSM, in which case back up the HSM per its own procedure. Never back these up to the same medium as the bundles. |
| `/var/lib/hoike/bundles/` | Optional. Re-derivable on a signer; on an enclave edge it is your only copy. |

### How to take it

Stop the writer, or snapshot the filesystem atomically. The state directory is
updated by atomic rename, so a volume snapshot is consistent, but a `tar` of a
live directory can catch `state.json` and `generations/` mid-transition.

```bash
systemctl stop hoike-edge
tar -C /var/lib/hoike -czf hoike-state-$(date -u +%Y%m%dT%H%M%SZ).tar.gz state
systemctl start hoike-edge
```

The `.writer.lock` file in the archive is harmless — it is an empty file and
the lock is kernel-held, not stored.

### How to restore

```bash
systemctl stop hoike-edge
rm -rf /var/lib/hoike/state
tar -C /var/lib/hoike -xzf hoike-state-20261216T120000Z.tar.gz
chown -R hoike:hoike /var/lib/hoike/state
systemctl start hoike-edge
```

Restore to the **same absolute path** the backup was taken from:
`active_bundles` holds resolved paths. Then publish a generation at least as
new as the restored high-water mark — an edge restored from a week-old backup
will reject nothing, but it is serving week-old responses until you do.

Do **not** run `hoike init-state` as part of a recovery. It refuses a
non-empty state directory precisely so that it cannot be used this way, and
its own output says so: *"Existing state is never reset; to recover, restore
marks and snapshots together."*

---

## 9. Upgrade

hoike has no online schema migration to perform: the state file and the bundle
format are read by the new binary directly. The procedure is therefore
ordinary, with one ordering rule.

**Upgrade edges before signers.** A new signer may produce a bundle an older
edge cannot admit; the reverse is not true within a format version.

Per host:

```bash
hoike check --config /etc/hoike/hoike.toml     # with the OLD binary: baseline
dnf upgrade hoike                              # or your deployment mechanism
hoike check --config /etc/hoike/hoike.toml     # with the NEW binary, before restart
systemctl restart hoike-edge
```

The shipped RPM deliberately does **not** restart the service on upgrade. You
choose the moment. Roll one edge at a time and confirm it is answering before
moving on:

```bash
hoike query --url http://127.0.0.1:2560 --cert /etc/pki/leaf.pem --issuer /etc/pki/demo-ca.pem
```

**Removed settings.** `issuer_name_hash` and `issuer_key_hash` on a `[[ca]]`
block are refused from this release on: `hoike check` and `hoike serve` stop
with a line that names them. They were parsed and never used — a CA has always
been routed by the scopes in its admitted bundle's manifest. Delete both lines;
nothing about routing changes. To restrict which producer and seal signer may
supply a CA's scope, use `[[storage.seal_authorizations]]` (§4), which is
enforced at admission. Run the new binary's `hoike check` before the restart,
as above, and this shows up there rather than at startup.

An upgrade does not invalidate anything already published. If you have to back
out, reinstall the previous package and restart — the state directory is
compatible in both directions within a format version, and no generation is
rewritten by the upgrade itself. The exception is the 0.2.0 release: its
binaries predate the committed-snapshot state layout and are not qualified to
read state that 0.3.0 has written, so take a backup of the state directory
(§8) before a 0.2.0 → 0.3.0 upgrade and back out by restoring it.

Check `CHANGELOG.md` for the release you are moving to before upgrading a
signer; a feature-set or configuration change is called out there.

**0.3.0 → 0.3.1 and back.** 0.3.1 adds the `[crypto]` section, the
non-P-256 `sig_alg` values, and the PKCS#11 `key_id` and `session_pool_size`
settings (§11). None is required: a 0.3.0 configuration runs unchanged, under
the `compatibility` policy. The settings are one-way, though. A 0.3.0 binary
rejects a configuration file that contains a `[crypto]` section, so remove it
(and any 0.3.1-only setting) before backing out. Bundles are not affected in
either direction: a 0.3.0 edge serves a bundle a 0.3.1 signer produced, since
an edge does not verify the OCSP signatures it serves.

**0.3.1 → 0.3.2 and back.** 0.3.2 adds ML-DSA and RSA seal keys and the
`seal_alg` setting (§11). A 0.3.1 configuration with a P-256 seal runs
unchanged under the `compatibility` and `enterprise` policies. Under
`high-assurance`, `cnsa-1.0`, `pqc-only` or `cnsa-2.0` it does not: the policy
now covers the seal key and refuses P-256, so provision a conforming seal key
first (§11, "Changing the seal key or algorithm"). Backing out has two
one-way parts. A 0.3.1 binary rejects a configuration that contains
`seal_alg`, and it cannot load an ML-DSA or RSA seal key. And a 0.3.1 edge
does not admit a bundle sealed with ML-DSA or RSA: once a signer has moved
its seal off P-256, every edge that receives its bundles stays on 0.3.2 or
later, or the signer goes back to its P-256 seal key first (the old pin must
still be configured on the edges).

**0.3.2 → 0.4.0 and back.** Four things a 0.3.2 node accepted stop a 0.4.0
node, each with an error that names the fix, and the new binary's `hoike
check` reports all of them before the restart: a `server.mode` that is not
exactly `edge`, `signer` or `combined`; `issuer_name_hash` or
`issuer_key_hash` under `[[ca]]` (delete the lines — they were never read);
`key_rotation.check_interval_hours = 0`; and, for `hoike sign`, a line in
`--good-serials` that is not a serial. A combined node whose first signing
pass fails now keeps serving the generation on disk, so a supervisor that
relied on the exit must watch `hoike_signer_generation_failures_total`
instead. A signer with a `dogtag-sync` source re-reads the whole directory
once on its first sync, which replaces the revocation times and reasons
earlier releases stored wrongly. Everything else that is new — `[signer]`,
`[signer.lease]`, `[audit]`, `[gossip.pull]`, `server.publish_bundles`,
`server.health_listen`, `server.multi_certid`, a CRL `url`,
`incremental_signing`, `urgent_revocation = "delta"` — is off until it is
configured, and a 0.3.2 binary rejects a configuration that contains any of
it, so remove those settings before backing out. Bundles written with them
off are read by 0.3.2 edges as before. Three are one-way for the fleet:
with `chain_generations = true` an edge on 0.3.2 refuses every chained
generation after one it missed, so upgrade every edge first (§5, "Chained
generations"); an edge on 0.3.2 applies no delta and pulls no bundle, so it
needs each full bundle delivered as a file; and an audit file's chain is
only extended by 0.4.0, so records written after a back-out are not in it.

### The two migrations that are not automatic

**Dogtag mirror checkpoints.** A signer using a 389 DS feed keeps its issuance
state in the SQL mirror (`state_db/mirror/<label>.sqlite3` for the default
SQLite backend). A legacy JSON checkpoint is imported on the first open of a
binding, and an interrupted import simply re-runs on the next open — nothing
to do. A legacy *cookie-only* checkpoint file cannot be imported and requires
reconstruction: the feed establishes its cursor with one full-poll
reconciliation on first start after the upgrade. Expect one slow first pass and
do not interpret it as a bootstrap.

**Gossip message authentication.** `gossip.auth_mode` defaults to `"required"`.
Turning a previously unauthenticated fleet on is a staged rollout, in this
order: provision an `identity_key` and the `peer_identities` map on every node →
set `auth_mode = "permissive"` fleet-wide (unsigned legacy broadcasts still
accepted, forged signed frames already rejected) → let every node start signing
→ switch to `"required"`. Skipping to `"required"` before every peer is
provisioned partitions the fleet's broadcast plane. While a node is
permissive it takes an unsigned broadcast under any node name, so anything
that can reach the gossip port can speak for a node that does not sign yet:
do not stay in this mode longer than the rollout takes. Once a node has heard
a peer's signed broadcast it drops unsigned ones under that peer's name until
it restarts — so a peer that is switched *back* to not signing goes unheard by
the nodes that heard it sign, until they restart. `hoike check` reports the
effective mode and whether unsigned frames are accepted.

---

## 10. Rollback of a bad generation

This is the awkward one, and the honest answer is: **you cannot un-publish a
generation that edges have already admitted.** The anti-rollback store exists
to make that impossible, and it does not have an operator override. Plan
accordingly.

What you can do, in order of preference:

1. **Roll forward.** Produce a corrected generation with a higher epoch. This
   is almost always the right answer, and with `urgent_revocation` it is also
   the fast one. The bad generation is replaced on the next edge poll (15 s by
   default) or immediately via `POST /api/admin/bundles/reload`.

2. **Stop the edges** if the bad generation is actively harmful (wrong
   revocation status for a widely used certificate) and you cannot produce a
   corrected one quickly. An edge that is down fails relying parties in a way
   their own policy decides; an edge serving a wrong `good` does not. This is a
   judgement call and it is yours.

3. **Rebuild the state directory from backup** only when the generation was
   admitted by mistake and you control every consumer. This is a recovery, not
   a rollback: stop the writer, restore the paired state and snapshots from
   before the bad generation (§8), and publish a corrected generation with an
   epoch *above* the bad one. The restored host will then accept it. Any edge
   you did not restore still holds the higher high-water mark and will reject
   anything at or below it.

Do not attempt rollback by editing `state.json`, deleting
`high_water_marks` entries, or republishing an older file. The first two
destroy the integrity property you deployed this software for; the third is
what `reason="rollback"` is for.

---

## 11. Key and certificate rotation

The OCSP signing key and the seal key have different lifetimes and must be
distinct keys — hoike enforces this and refuses a half-configured seal pair.

**Monitoring.** When `responder_cert` is configured, the signer checks its
validity once before startup and again before every generation pass. A CA
with a `[ca.X.key_rotation]` block is also checked every
`check_interval_hours` (default 1, minimum 1) between passes, so a
`batch_interval` of a day does not mean a daily check. It warns
`renew_before_days` (default 7, and applied even with no `[ca.X.key_rotation]`
block) before expiry, and if `[ca.X.key_rotation].rotation_command` is set it
is run as `sh -c <command>` — with **no arguments**, so the command must know
which CA and certificate it renews — then the certificate is re-read. It runs
when the certificate is inside the renewal window *or already expired*. hoike **monitors and invokes**; it does not itself
obtain a new certificate. What your command does is your integration.

`hoike check` prints the cadence that results, per CA:

```
Expiry check: every 21600 s (key_rotation.check_interval_hours = 6), and at each signing pass
```

Without a `[ca.X.key_rotation]` block there is no timer and the check runs at
each signing pass only. A check between passes renews the certificate and
reloads the live signer; it does not produce a generation. In releases through
0.3.2 `check_interval_hours` was parsed and ignored, and the cadence was
`batch_interval` whatever it said.

Rotation is also reachable on demand: `POST /api/admin/rotate/{label}`, and
`GET /api/admin/rotation` reports the current posture.

**Rotating the OCSP signing key.** Install the new key and the new responder
certificate, then produce a generation. Responses in previously published
bundles remain valid until their `nextUpdate` — they were signed by the old
key, and relying parties validate them against the responder certificate
embedded in the response (RFC 9919 §3.2.2 delegated signing), not against
whatever key you have now. Keep the old responder certificate's validity
overlapping the outage budget (§1) so nothing in flight breaks.

**Rotating the seal key.** The seal authenticates bundles to your own edges,
not to relying parties. Add the new seal certificate to each edge's
`seal_signer_pins` **before** the signer starts using the new key, confirm with
`hoike check` on each edge that both pins load, then switch the signer. Remove
the old pin only after no edge is serving a bundle sealed with it. Reversing
that order fails admission on every edge at once with `reason="bundle"`.
Changing the seal *algorithm* is the same rotation with one step in front;
see the next section.

**Expired responder certificate.** After the renewal check, the signer
re-reads the certificate and refuses to proceed if it is outside its validity
window — `responder certificate is not currently valid after renewal check` —
rather than emitting responses nobody will trust. The symptom is a signer that
logs `OCSP signing certificate has EXPIRED` and then fails each pass, an epoch
that stops advancing (`HoikeEpochNotAdvancing`), and the budget from §1
draining. This guard applies only where `responder_cert` is configured.

### Changing the seal key or algorithm

Seal keys other than ECDSA P-256 arrive in 0.3.2; earlier artifacts do not
have them. The seal key may be ECDSA P-256, ML-DSA-44/65/87 or RSA (README,
"Seal keys and algorithms"). Moving between them — P-256 to ML-DSA-87 for a
post-quantum mandate, P-256 to RSA for a classical-only one — is a seal-key
rotation. Nothing about it reaches a relying party: they never see the seal.
What it can do is stop every edge admitting bundles at once, so the order
matters.

0. **Upgrade every edge first.** An edge on 0.3.1 or earlier verifies P-256
   seals only. It refuses an ML-DSA or RSA seal with `seal verification
   failed` (`reason="bundle"`), keeps serving the generation it has, and runs
   down the outage budget from §1. Confirm the version on every edge before
   going further; there is no setting that makes an old edge accept a new
   algorithm.
1. **Provision the new seal key and certificate** on the signer, without
   configuring them yet. `openssl genpkey -algorithm ML-DSA-87` (OpenSSL 3.5
   or later) or `-algorithm RSA -pkeyopt rsa_keygen_bits:3072` both write a
   file hoike loads. The certificate needs the `digitalSignature` key usage;
   with `seal_trust_anchors` it must be issued directly by a configured
   anchor — the anchor may be of a different algorithm than the signer, so
   the existing seal CA can issue it.
2. **Make every edge trust both signers.** With pins: add the new
   certificate to `seal_signer_pins` beside the old one and restart each
   edge; `hoike check` on the edge must still report `Seal: authenticated`
   for the bundle it is serving. With anchors and a signer issued by the same
   CA, there is nothing to change on the edges. If you use
   `seal_authorizations`, add an entry for the new signer's certificate
   fingerprint for each producer/CA scope — an authorization names a
   certificate, and the new one is a different certificate.
3. **Switch the signer.** Set `seal_key` (or `[ca.seal_signing_key]` for a
   key on a PKCS#11 token, removing `seal_key`), `seal_cert` (and `seal_alg` for an
   RSA key that should not use the `rsa-pss-sha256` default), run
   `hoike check` — it loads the key, makes a seal, verifies it against the
   certificate, applies `[crypto] policy`, and prints the algorithm — then
   restart the signer. The next generation is sealed with the new key at the
   next epoch and chains to the previous one; the algorithm of an earlier
   generation's seal plays no part in the rollback or fork checks.
4. **Confirm on every edge** that the new generation was admitted:
   `hoike check` prints `Seal: authenticated (ml-dsa-87, signer SHA-256: …)`,
   and `hoike_bundle_epoch` advanced.
5. **Remove the old pin** (and the old authorization) once every edge is
   serving a generation sealed with the new key. Not before: an edge that
   restarts while its committed generation is still the old seal, with only
   the new pin configured, fails to load it. After the old pin is gone the
   old key can no longer install anything on that edge, and a replay of an
   old-seal generation is refused as a rollback regardless of trust.

To go back, run the same sequence in the other direction; while both pins
are in place either signer's next generation is admitted.

**Policy.** `[crypto] policy` on the signer now governs the seal key and
refuses a non-conforming one before anything is signed: `cnsa-2.0` needs an
ML-DSA-87 seal, `pqc-only` any ML-DSA seal, `cnsa-1.0` an RSA seal of at
least 3072 bits with `seal_alg = "rsa-pss-sha384"` (or `rsa-pkcs1-sha384`),
`high-assurance` RSA-4096 with SHA-384/512 or ML-DSA. A signer that ran one
of those profiles with a P-256 seal on 0.3.1 stops signing after the upgrade
until its seal is migrated — do steps 0 to 2 on the old version, then upgrade
the signer and switch the seal in one restart. The policy remains a
signer-side control: an edge verifies whatever seal algorithm its trusted
signer used.

**Sizes.** An ML-DSA-87 seal with its certificate is about 12 KB against
about 0.6 KB for P-256 and 1.7 KB for RSA-3072 — once per bundle, not per
response, so it does not matter to bundle size. Verification cost on the
edge is one signature per load in every case.

### Signature algorithm and cryptographic policy (0.3.1)

The README's "Signature algorithms and cryptographic policy" section is the
reference for which `sig_alg` values, key types and policy profiles exist.
This is what changing them does to a running deployment.

**Where each setting acts.** `sig_alg` (per CA) selects the OCSP response
signature, and the signing key's type must match it exactly. `[crypto] policy`
is a **signer-side** control: it is checked on every signing pass — for the
signing key and, since 0.3.2, the seal key — and when a
live-nonce key is loaded. It is not applied to bundles a node admits or
serves, or to CRL verification. Setting a strict policy on an
edge changes nothing — an edge with `policy = "cnsa-2.0"` goes on serving an
ECDSA bundle. Set it on signer and combined nodes.

**Changing a CA's algorithm.** This is a signing-key rotation with one more
line of configuration: install the new key and the responder certificate that
certifies it, set `sig_alg`, restart the signer. The next generation is
produced at the next epoch with the new algorithm and is admitted like any
other; responses already published stay valid until their `nextUpdate`.
hoike cannot tell you whether your relying parties verify the new algorithm.
Confirm with the clients you actually run before switching a production CA,
and read the signature algorithm off a served response afterwards:

```bash
openssl ocsp -issuer ca.pem -cert leaf.pem -url http://127.0.0.1:2560 -resp_text | grep 'Signature Algorithm'
```

The demo key signs ECDSA P-256 and ML-DSA only; every other algorithm needs a
file or PKCS#11 key.

**Tightening the policy.** A policy the CA's current key or algorithm violates
stops that node at startup, before it signs or serves anything:

```
Signing material preflight failed for internal-ca: CA 'internal-ca': sig_alg ecdsa-p384: cryptographic policy 'cnsa-2.0' forbids sha384 in ecdsa-with-sha384 signatures
```

The process exits 1, on a combined node too: a configuration the signer cannot
use is refused, not served around. So move the key and algorithm first,
confirm a generation under the new algorithm, and tighten the policy last.

`hoike check` is the dry run. On a signer or combined node it loads each CA's
signing material through the code the first pass uses and exits 1 with the
message the node would stop with:

```
  ── Signing Material (internal-ca) ──
    Policy:    compatibility
    sig_alg:   ecdsa-p384 — allowed
    Key:       file /etc/hoike/ocsp.p8 — loaded (software provider)
    CertID:    sha256 — allowed
    Responder cert: none configured
    Live nonce: off
    Status:    OK
```

```
  ── Signing Material (internal-ca) ──
    Status:    FAIL — CA 'internal-ca': signing key: key/algorithm mismatch: key is ec-p384 but sig_alg is ecdsa-p256 (which needs a ec-p256 key)
```

It covers the policy against `sig_alg` and `certid_compat`, the signing key
(file, PKCS#11 or demo), that `responder_cert` certifies that key, the seal
pair, the separation of seal and signing keys, and the live-nonce signer. It
runs for file, PKCS#11 and demo keys alike. It does not read the revocation
source, so it cannot tell you the source is reachable or fresh; that is what
the first pass finds. Run it as the service user, so the key files are read
with the permissions the node will have. On an edge the section is absent: an
edge holds no signing key. Releases through 0.3.2 did not load a file signing
key in `hoike check` at all, and a policy violation or key mismatch showed
only at the restart.

**When the first pass fails.** After the preflight, `hoike serve` runs one
signing pass before it loads bundles. What happens when that pass fails
depends on the mode:

| Mode | First pass fails |
|---|---|
| `signer` | Exits 1 with `Initial signer pass failed: …`. |
| `combined` | Prints the same line, then `Continuing in combined mode: serving the generation already on disk`, and serves it. The loop retries at the next `batch_interval`; `POST /api/admin/sign/all` retries sooner. |
| `combined`, no loadable generation | Exits 1 at the bundle load. |

With the signing material already checked, what fails here is the revocation
source: unreachable, or older than `validity_secs`. A combined node used to
exit there, which turned a source outage at restart into an OCSP outage with
a valid generation on disk. It now reports the failure three ways — stderr,
the `signer_generation_failed` audit event with `trigger="startup"`, and
`hoike_signer_generation_failures_total{trigger="startup"}` — and the
`HoikeSignerPassFailing` alert holds until a later pass succeeds. The
generation on disk is only served while its window is open: the freshness
alerts in §6 say how long that is.

**Turning off SHA-1 CertIDs.** `allow_sha1_certid = false` (implied by the
`cnsa-1.0` and `cnsa-2.0` profiles) forbids `certid_compat = "dual"` and
`"sha1"`; the signer refuses to start and names the fix (`hoike check` reports
the same line):

```
Signing material preflight failed for internal-ca: CA 'internal-ca': certid_compat = "dual": cryptographic policy 'enterprise (customized)' forbids SHA-1 CertIDs (use certid_compat = "sha256")
```

With `certid_compat = "sha256"` the bundle carries SHA-256 CertIDs only, and a
client that asks with a SHA-1 CertID is answered `unauthorized`. That is still
what many clients send by default — `openssl ocsp` does unless given
`-sha256`. Before switching, read `hoike_certid_hash_alg_total` on the edges
to see what your relying parties actually send; if SHA-1 requests are a
meaningful share, this change is an outage for them. The `alg` label is the
digest's OID for SHA-1 (`1.3.14.3.2.26`), SHA-224, SHA-256, SHA-384 and
SHA-512, and `other` for any other OID a request names: the label never
takes a value from a request, so what clients send cannot add series.

**PKCS#11 keys.** `hoike check` and `hoike serve` open the token for every
signing CA, log in, make one self-test signature per key, and print the
token, key type and chosen mechanism; a token that cannot serve the
configuration fails there rather than at the first pass. Run `hoike check`
with the PIN available (`pin_env`) and expect it to touch the HSM. Sessions
are pooled (`session_pool_size`, default 4). A lost session or stale key
handle is reopened and retried once and recorded as
`pkcs11_session_recovered` in the audit log: an occasional one after HSM
maintenance is expected, a steady stream means the token or its network path
is unhealthy. `pkcs11_provider_opened` and `pkcs11_key_loaded` mark each open.
Live nonce signing for one CA is serialised, so the HSM's signing latency
bounds that CA's nonce throughput. Hardware ML-DSA and vendor HSMs are not
exercised by this repository's tests (§15).

---

## 12. Capacity

Measured on this project's CI-class container — 4 vCPU Intel Xeon @ 2.30 GHz,
16 GB RAM, release build, software P-256 key, dual CertID (both SHA-256 and
SHA-1), single-response entries. **These are sizing anchors, not a
qualification benchmark**: no sustained, multi-host or HSM-backed performance
testing has been done.

| Quantity | Measurement |
|---|---|
| Bundle size | 50 000 certificates → **24.75 MB**, i.e. **≈495 bytes per certificate** under `certid_compat = "dual"` (two index entries each; ≈248 bytes per entry). Halve it with `certid_compat = "sha256"` once no client sends SHA-1 CertIDs. |
| Signing time | 50 000 certificates in **3.0 s** wall clock with a software key. An HSM adds one signature's latency per response and will dominate; measure yours. |
| Startup / load | 24.75 MB, 100 000 entries: **≈120 ms** from `loading bundle` to listening, seal verification included. |
| Reload cost | Loading a bundle reads and verifies the whole of it: **≈100 ms** at this size. The 15-second poll does this only when the bundle's file changed; releases through 0.3.2 did it on every poll. |
| Memory | **≈62 MB RSS** at rest serving the 100 000-entry bundle (≈2.5× bundle size, since the current serving path loads bundles into memory rather than mmap'ing them). Under load it grew to ≈193 MB after 71 000 requests at 8 concurrent connections — allocator arenas and the transient second copy during reload, not characterised further. **Size for ~3× bundle size plus headroom.** |
| Throughput | **≈7 100 requests/s** sustained over 10 s, 8 keep-alive connections, 4 vCPU, p50 **0.99 ms**, p99 **3.24 ms**, against the 100 000-entry bundle. |
| Disk | Roughly 2× bundle size per host: one copy in `bundle_dir`, one committed snapshot in `state/generations/`. |

Scaling notes:

- The edge is CPU-light and stateless apart from its own anti-rollback store.
  Scale horizontally behind a load balancer; nothing needs to be shared.
- `MmapBundle` (zero-copy reads) exists in the `ahu` crate but is **not** the
  deployed serving path. Memory scales with bundle size today.
- `archive_cutoff_secs` bounds bundle growth by dropping entries for
  certificates that expired long ago, but it needs per-certificate `notAfter`,
  which only the 389 DS source supplies. It is a no-op for CRL sources.

---

## 13. Air-gapped (enclave) operation

Exercised end to end by `scripts/enclave-smoke.sh`, which runs in CI on both
pipelines. The flow:

1. The signer side produces a sealed bundle. It never talks to the edge.
2. Exactly two files cross the gap: the `.ahu` bundle and the seal signer
   certificate the edge pins it against. No keys, no DSN, no network.
3. The edge installs it offline with the server stopped:

   ```bash
   hoike import --bundle /media/transfer/demo-ca.ahu --ca demo-ca \
     --config /etc/hoike/hoike.toml
   ```

   `import` holds the writer lock, so it fails cleanly if `serve` is running
   and tells you to stop it. Success prints that the CMS seal authenticated
   against the configured trust policy and commits the snapshot.
4. `hoike check` on the enclave edge reports `Seal: authenticated` and, for the
   trusted-channel section, `None configured — the OCSP data plane on
   server.listen is the only channel, and it is plaintext by design (responses
   carry their own signatures and CMS seal)`. That is the expected posture for
   an enclave, not a finding.

Replaying an older bundle across the gap — the classic sneakernet failure — is
refused with `reason="rollback"`. That is the mechanism working; see §7.

**Carrying only what changed.** After the first bundle, a later generation
can cross as a delta. The same script exercises this with a second signing
host and a second edge.

1. Run the signer as a configuration, one pass at a time, with
   `incremental_signing = true` on the CA and the same signing key from pass
   to pass:

   ```bash
   hoike sign --config /etc/hoike/signer.toml --ca demo-ca \
     --delta-out /media/transfer/demo-ca.delta.ahu
   ```

   The pass signs what changed and its share of renewals, keeps the rest,
   installs the generation as `hoike import` would and writes the delta from
   the generation the node held before. The signer's configuration must pin
   its own seal certificate, since it admits what it signs; a generation it
   refuses is a failed pass, and nothing of it is in the bundle directory.
   The pass replaces the `--delta-out` file — it will not start if the file
   there is anything but a delta — so after a pass the file is that pass's
   delta or is not there. The first pass has nothing to build on and says
   so: carry `bundle_dir/<label>.ahu` that once. With `[audit]` each pass is
   in the signer's audit file (§6, "The audit file"). A key on a token takes
   its PIN from `pin_env`, as on a running signer: the pass does not prompt.
2. Carry the delta. It holds no key and needs none to build: `ahu delta OLD
   NEW -o FILE` makes the same file from two bundles, on any host that has
   both.
3. On the edge, with the server stopped, `hoike import --bundle
   /media/transfer/demo-ca.delta.ahu --ca demo-ca --config …`. The edge
   rebuilds the signer's bundle byte for byte and admits it under its own
   seal. The delta is not trusted and not served.

A delta applies to exactly one generation. If the edge holds another — it
missed a transfer, or was restored — the import fails, says so, and changes
nothing: carry the full bundle. Applied twice, the second import is a no-op.
Keep each full bundle on the signer side until the next has crossed.

The delta is small only when the pass kept most responses, and the pass says
how many it kept. A response is kept while it still states what the source
states and has at least half of a new response's validity ahead of it. So
every response is signed again once in half its validity, and over that time
the deltas add up to about one bundle however the passes are spaced. For a
signer run by hand that means:

- `validity_secs` well over twice the longest gap you will leave between
  passes: the longer it is against the gap, the smaller each delta. With a
  CRL source it is counted from the CRL's `thisUpdate`, so the CRL's age when
  you sign comes off it, and the CRL's `nextUpdate` has to be as far out: a
  response does not outlive the CRL it was signed from. The default, a day
  of validity, keeps nothing across passes more than half a day apart.
- `batch_interval` set to the gap you usually leave. It sizes each pass's
  share of renewals — certificates × `batch_interval` ÷ half the validity —
  and that share is in every delta, whether or not anything was revoked.
  Left at an hour with passes a day apart, the deltas are small until the
  responses of one pass come due together, and that delta is most of the
  bundle.

A pass that reports `0 kept` signed the whole CA: its delta is larger than
the bundle, the pass says so, and the bundle is what to carry. Besides a gap
that was too long, that happens when the signing key, responder certificate
or algorithm changed, when less than two batch intervals of validity are left
to sign for, and when the source gives the certificates another status or
revocation time than before.

An enclave configuration has no admin listener, no metrics listener, no
revocation source, no `forward_to` and no gossip. If you need any of those,
you are not running an enclave.

---

## 14. Operational sharp edges

Collected from the sections above, for the person reading this at 3 a.m.:

- `bundle_dir/<label>.ahu` is the only filename the server looks for. Dated
  filenames are not picked up.
- State is never created implicitly. `hoike init-state`, once, deliberately.
- `hoike check` exits 1 until a generation exists — not a liveness probe on a
  cold volume.
- No `good_serials` config key exists; only `--good-serials` on the CLI. A
  CRL-only signer answers `unauthorized` for good certificates.
- An unreadable line in `--good-serials` stops `hoike sign`; it is not skipped.
  A serial that is also revoked is signed as revoked, however it is padded.
- `issuer_name_hash` / `issuer_key_hash` under `[[ca]]` are refused. Routing
  comes from the admitted manifest; restriction is
  `[[storage.seal_authorizations]]`.
- A scope is authoritative only while the generation being served says so and
  is inside its window. A downgraded generation gets `unauthorized` on a miss;
  an expired or not-yet-valid one gets `tryLater` for a nonce request (§5).
- `server.mode` is `edge`, `signer` or `combined`, exact lowercase. Anything
  else, `Signer` included, is refused by `hoike check` and `hoike serve`.
  Releases through 0.3.2 ran a mistyped mode as a node that never signed.
- With a CRL source, a response's validity counts from the CRL's `thisUpdate`,
  not from when hoike signed it. Re-signing does not extend it; a newer CRL
  does. `validity_secs` must exceed the CA's CRL publication interval (§1).
- A **signer** whose initial signing pass fails exits. A **combined** node
  reports the failure and serves the generation already on disk, until that
  generation's window closes (§11). A CRL older than `validity_secs` does
  this. A failed pass on a node that is already running is logged
  (`signer_generation_failed`) and counted, and it keeps serving.
- Signing material the node cannot use — a `[crypto]` policy the key violates,
  a key that does not match `sig_alg`, an unreadable key file — stops a signer
  and a combined node at startup. `hoike check` loads the same material and
  fails first (§11). It does not read the revocation source.
- `key_rotation.check_interval_hours` is a timer only for a CA with a
  `[ca.X.key_rotation]` block; `0` is refused.
- `[crypto]` policy is signer-side. It does not filter what an edge admits or
  serves.
- `certid_compat = "sha256"` answers `unauthorized` to SHA-1 CertID requests,
  which is what OpenSSL, NSS, Go and Java send by default
  (`docs/interop-matrix.md`).
- `rsa-pss-*` responses are not verifiable by Go's `x/crypto/ocsp` or Python
  `cryptography`. Use `rsa-pkcs1-sha256` or ECDSA where those clients exist.
- `.writer.lock` must never be deleted, and bounds writers on one host only.
  Never share a state directory between hosts.
- `state.json` and `generations/` are one backup unit, restored to the same
  absolute path.
- There is no rollback override. Roll forward.
- Add a new seal pin to every edge before the signer starts using it — and
  upgrade every edge before sealing with ML-DSA or RSA.
- The edge poll re-verifies the entire bundle every 15 s; at large bundle sizes
  that is measurable CPU.
- Gossip carries no serving dependency: a node cut off from the mesh keeps
  serving what it holds. With pull-on-announce on, it also stops receiving
  new generations until it rejoins — the expiry alerts still cover that.
- Pull-on-announce never delivers a node's first bundle, and a pulling node
  wants a writable `bundle_dir` (§5).
- The container image runs as uid 65532. Mounted state volumes must be
  writable by it; the bundle volume may stay read-only.

---

## 15. Not covered here

- **HSM qualification.** Feature-enabled tests exercise the code paths; they
  do not establish qualification against real HSMs.
- **Power loss on real storage.** Installation is tested against process
  death at every step and against every state a power cut could leave under
  a strict durability model (`docs/qualification/durability.md`). No test
  uses a real block layer, and none can detect a drive or controller that
  acknowledges a flush it did not perform — put the state directory on
  storage with power-loss protection. The SQL mirror and the signer's own
  write path are not covered.
- **A Dogtag CA's own directory.** The change feeds run against 389 DS 2.5
  and 3.1 on records the tests write in Dogtag's form
  (`docs/qualification/389ds.md`). No run has used a directory populated by a
  Dogtag CA, or more than 2,500 records.
- **SQL mirror TLS beyond the tested servers.** The PostgreSQL and MariaDB
  mirror connections verify the server against `mirror_tls_ca` (README, "SQL
  backend TLS posture"; `docs/qualification/sql-mirrors.md` for what was run).
  Managed and clustered databases, servers limited to TLS 1.1 or older, and
  certificate revocation checking are not covered, and the MariaDB client
  also trusts the public web roots.
- **RHEL package qualification.** Red Hat Enterprise Linux is supported from
  RHEL 10; RHEL 9 is not a supported platform. `deploy/rpm/hoike.spec` is a
  reference spec; `deploy/README.md` records that it has not yet been built or
  installed on a RHEL 10 host.
- **General PKIX path building.** Seal admission supports exact certificate
  pins or a bounded direct-issued CA profile, not arbitrary intermediate
  chains or policy processing.
- **Delta bundle installation.** A delta written by a hoike signer names
  the bundle it produces and installs as that bundle. For any other delta the
  default `ahu apply` output is an unsigned intermediate: authenticate the
  inputs and re-seal with a real authorised seal before installing one.
- **Delta generations.** A running signer writes one for an urgent
  revocation only; `hoike sign --config --delta-out` and `ahu delta` build
  one by hand between any two generations. One generation back, and an
  urgent one lives no longer than the generation it was built on. Run
  between processes on one host with small bundles; no measurement at scale.
