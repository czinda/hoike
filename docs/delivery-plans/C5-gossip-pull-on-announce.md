# C5 — gossip announces a generation and nothing fetches it

- **Tracking:** [czinda/hoike#21](https://github.com/czinda/hoike/issues/21)
- **Class:** design promise not built · **Phase:** 4.2 · **Size:** L (3–4 weeks)
- **Decision needed:** yes — build or retire; decide together with [C1](C1-delta-generations.md) (open decision 1)
- **Verified at:** `d7dd932`

## What exists

- `GenerationAnnouncement { producer_id, issuer_key_hash, epoch,
  manifest_digest, bundle_url: Option<String>, origin_node }`
  (`hoike-gossip/src/broadcast.rs:10-24`), Ed25519-signed and verified on
  receive, folded into the generation table (`node.rs:352-390`).
- The sender always sets `bundle_url: None` — "until a bundle retrieval route
  actually exists" (`hoike-server/src/lib.rs:27-50`).
- The receiver logs and records; the code comment says pull is future work
  (`hoike-cli/src/main.rs:443-445`). An urgent-revocation notice is logged only
  (`:457`).
- **No HTTP route serves bundle bytes.** The admin API returns metadata
  (`admin/status.rs:87`); the OCSP router is a catch-all (`lib.rs:121`).
- Installing bytes exists for the offline path only:
  `hoike_core::install_bundle(config, label, bytes, guard)` (`install.rs:61`),
  which needs the `StateDirectoryLock` a running responder holds privately
  (`router.rs:81`). The running node only knows `reload()` — re-read every
  configured path from disk (`router.rs:356`).
- Admission is complete and keyless: seal pins or anchors, authorizations,
  serving profile, rollback, continuity (`admission.rs:27-193`).

So today an edge gets a new bundle when something outside hoike writes
`bundle_dir/<label>.ahu` and the 15-second reload poll notices. Design §6.3
(`hoike-design.md:416-455`) calls automatic convergence the reason gossip is
there at all.

## Build or retire

Retiring is defensible: file distribution (rsync, object storage, an OCI
artifact, a config-management push) is well understood, already works, and is
the *only* path an enclave can use. Building is what makes "horizontally
scalable edge tier" operationally true rather than architecturally true.

**Recommendation: build, in the pull-only form below.** It adds no trust — a
fetched bundle goes through the same admission as a file — and it needs no new
listener if it rides the existing HTTP port.

## Invariants (from design §6.3 — these are the review checklist)

1. A node acts on gossip only by fetching and **admitting** a sealed bundle.
   Gossip never carries status, and there is no fast path around admission.
2. Epoch rules apply identically to a pulled bundle and a file.
3. The edge stays keyless.
4. With gossip disabled (enclave), nothing changes and nothing is fetched.

## Plan

**Task 1 — a bundle retrieval route.** `GET /.well-known/ahu/<label>.ahu`
(and `catalog.json`, per `ahu-format-spec.md:466-515`; media type
`application/vnd.hoike.ahu`) on the OCSP listener, registered as a literal
prefix ahead of the catch-all, or on a dedicated `server.bundle_listen`.
Serves the **committed snapshot** (`state_db/generations/<sha256>.ahu`), never
a file mid-write. Unauthenticated by design — a bundle is public, signed data
— but: off by default (`server.publish_bundles = true` to enable), `ETag` =
manifest digest, `Range` support for resume, a concurrency limit, and a rate
limit, because a bundle can be large and this is an amplification surface.
Also `GET /.well-known/ahu/by-digest/<sha256>` so a fetch is content-addressed.

**Task 2 — announce a URL.** New config `gossip.advertise_bundle_url`
(the base URL peers should use; required to enable publishing). Signers *and
edges that hold the generation* announce — that is what makes it anti-entropy
rather than hub-and-spoke. `bundle_url` is already in the signed frame and
bounded to 1024 bytes.

**Task 3 — install-from-bytes on a running node.** Refactor so
`ResponderState` exposes `install(label, bytes) -> Result<InstallOutcome>`
using its own `writer_guard`, sharing the body of `install_bundle`. This is the
one piece of real refactoring, and it also benefits the admin API.

**Task 4 — the puller** (`hoike-server/src/pull.rs`), fed by the existing
`msg_rx` consumer:

- Trigger: an announcement for a scope this node serves with `epoch >` its
  committed epoch (or equal epoch and a different digest → *do not fetch*; log
  a fork and count it).
- Candidate URLs: the announcement's `bundle_url`, then other members that the
  generation table shows at that epoch.
- **URL policy:** by default the URL's host must belong to a current gossip
  member or match `gossip.pull_allowed_hosts`; `https` unless
  `pull_insecure = true`; no redirects; no link-local or loopback targets
  unless allow-listed. An announcement is signed by a peer, but a compromised
  peer must not be able to point the fleet at an arbitrary internal URL.
- **Bounds:** `max_bundle_bytes` (required config, no default guess), streamed
  to a temp file under `state_db`, connect and total timeouts, one in-flight
  fetch per scope, per-peer failure backoff, and random jitter so a fleet does
  not stampede the signer.
- **Verify before install:** SHA-256 of the manifest must equal the announced
  `manifest_digest` (cheap rejection), then Task 3's install — full admission.
- Outcome metrics: `hoike_bundle_pull_total{ca,result}`,
  `hoike_bundle_pull_bytes_total`, `hoike_bundle_pull_duration_seconds`; audit
  events `bundle_pull_started|installed|rejected` naming the peer and digest.

**Task 5 — anti-entropy.** Announcements are best-effort. Every N minutes
(jittered) a node compares its committed epochs with the generation table and
pulls anything it is behind on. This is also the catch-up path for a node that
was down.

**Task 6 — urgent revocation.** The `UrgentRevocation` notice triggers an
immediate pull attempt (no jitter beyond a small floor). Replace the "would
pull delta" log. With [C1](C1-delta-generations.md) built, the URL may name a
delta.

**Task 7 — the keep-the-file-path promise.** File drop and `hoike import`
keep working unchanged, and both can be combined with pull. The enclave CI job
asserts that with gossip disabled no outbound connection is attempted.

**Task 8 — tests.** A three-node integration test (signer + two edges, real
gossip on loopback): generation converges without any file copy; an edge
started late catches up by anti-entropy; an announcement with a wrong digest is
rejected and the peer backed off; a replayed older bundle is refused by the
epoch rule; an oversized body is cut off; a URL outside the membership is not
fetched; the signer is killed mid-transfer and the edge resumes from another
edge. Plus a fuzz target on the catalog parser if `catalog.json` is consumed.

**Task 9 — docs.** Design §6.3 status note; runbook topology section
(`docs/operations.md:105`, `:849`); README limitation `:786`; `deploy/compose`
switched to pull so the example exercises it.

## Progress (2026-12-19)

Decision 1 is "build". **The first cut is built**; what the plan asked for
and what exists differ as follows.

- Task 1 (route): `hoike-server/src/publish.rs`, by label and by manifest
  digest, `server.publish_bundles`, concurrency cap of 8, ETag and single
  ranges. **Not built:** `catalog.json`; a per-client rate limit.
- Task 2 (URL): `gossip.advertise_bundle_url`; every node that publishes
  announces, so a fetch can come from any of them.
- Tasks 3–5 (puller, triggers, anti-entropy): `hoike-server/src/pull.rs`.
  One worker, `jitter_secs`, back-off 30 s → 10 min per announcing peer and host, redirects and
  proxies off, mandatory `allowed_hosts`. Anti-entropy is the announcing
  side repeating itself (`gossip.reannounce_secs`) plus the puller re-reading
  the generation table (`anti_entropy_secs`), in place of a catalog
  exchange. Candidates are the URLs announced, not URLs derived from
  membership. An urgent revocation notice triggers an immediate pass over
  what has been announced. The download is in memory, not a temporary file
  in the state path, so it adds no durable write of its own; installation
  is `install_into`, with its existing crash points.
- Task 6 (signer side): an active signer never pulls; a standby does.
- Task 7 (metrics): four metrics, four audit events, two alert rules with
  promtool tests.
- Task 8 (tests): `hoike-server/tests/bundle_pull.rs` (12: route, honest
  pull, wrong bytes, unpinned seal, replay, oversize with and without a
  Content-Length, URL policy, redirect, fork, signer/standby, back-off,
  urgent, announced URL) and `hoike-cli/tests/bundle_pull.rs` (four
  processes: convergence with no file copied, a late node catching up from
  another edge after the signer is gone, a node with pull off staying put).
  **Not built:** a fuzz target (there is no catalog parser); a process-level
  urgent-revocation run.
- Task 9 (docs): README, runbook §5 and §6, design §6.3, status table.
  **Not done:** `deploy/compose` still uses the shared volume — it cannot be
  run here, and an untested example would claim more than is known.

Open before this is called qualified: a fetch over TLS with `ca_cert`, a
run across real hosts, the first-bundle bootstrap, and the compose example.

## Dependencies and ordering

- Independent of [C4](C4-signer-election.md), but C4's Phase A item 3 (foreign
  signer detection) and this share the announcement consumer — land that first.
- Gossip payloads are signed, not encrypted, and SWIM liveness is
  unauthenticated. Pull makes membership more load-bearing (it feeds the URL
  policy). Either keep `pull_allowed_hosts` mandatory until SWIM authentication
  exists, or do that work first. **Recommendation: mandatory allow-list in the
  first release.**

## Retire plan

`hoike-design.md` §6.3: state that distribution is an operator concern and
gossip is a fleet *view*; remove the convergence narrative. Remove
`bundle_url` from the documentation (keep the field for wire compatibility).
Ship a reviewed distribution example in `deploy/` (rsync-over-SSH unit and an
object-storage variant). README and site: "by decision".

## Exit criterion

Build: on the three-node test and the compose example, a new generation and an
urgent revocation reach every edge with no file copied by anything but hoike,
and every rejection path is covered by a test. Retire: no document implies the
fleet converges on its own.
