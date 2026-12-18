# C10 — multi-CertID requests are answered for the first CertID only, silently

- **Tracking:** [czinda/hoike#23](https://github.com/czinda/hoike/issues/23)
- **Class:** design promise not built (disclosed) · **Severity:** low · **Size:** S (1–2 days) for the recommended exit; M–L to build fully
- **Decision needed:** a light one — confirm the profile-only exit below
- **Verified at:** `d7dd932`

## Progress (2026-12-18)

Decided: the profile-only exit. Built: the counter, the rate-limited log,
`server.multi_certid = "first" | "reject"`, conformance tests for both modes
and for mixed issuers, and the documentation. `reject` also refuses requests
that the forward policy would have sent upstream; `first` forwards them
untouched as before. Exit criterion met.

## What exists

`parse_ocsp_request` collects every `Request` into `cert_ids`
(`hoike-core/src/request.rs:36-113`). `process_request_inner` takes
`parsed.cert_ids.first()` and uses only that
(`hoike-server/src/handlers.rs:113-122`). The rest are dropped with no log, no
metric and no signal to the client. Under the forward policy the *original*
bytes go upstream (`:233`, `:312`), so the upstream sees all CertIDs.
Disclosed in `README.md:836` and `SECURITY.md:43`. No test sends more than one.

## Why "build it" is the wrong default

RFC 9919 (the high-volume profile hoike implements, like RFC 5019 before it)
says a client **MUST** send exactly one `Request`, and a pre-signed responder
*cannot* answer an arbitrary set: the response is one signed object, and
combining stored responses needs a signature. Full support is therefore only
possible on a node with a key (`nonce_policy = "live"`), which contradicts the
keyless edge.

What is actually wrong today is not the limitation — it is the **silence**. A
client that sends two CertIDs gets a valid `successful` response covering one,
and nothing anywhere records that it happened.

## Plan (recommended exit: enforce and expose the profile)

1. **Count it.** `hoike_requests_multi_certid_total{ca}` and a rate-limited
   `info` log with the count of CertIDs. This is the piece that tells an
   operator whether any real client does this.
2. **Make the behaviour a choice.** `server.multi_certid = "first" | "reject"`
   (default `first` — unchanged behaviour). `reject` answers `malformedRequest`
   (the static 5-byte response), which is what the RFC 9919 profile language
   supports and is a clear signal to a non-conforming client.
3. **Do not forward what we would not answer.** Under the forward policy,
   decide explicitly: forward multi-CertID requests untouched (the upstream may
   be a full RFC 6960 responder — keep this, it is the useful case) and
   document it.
4. **Tests.** Conformance tests for a two-CertID request in each mode: `first`
   returns a response whose single `SingleResponse` matches the first CertID;
   `reject` returns `malformedRequest` with no caching headers; the counter
   increments; mixed-issuer requests (CertIDs for two different CAs) route by
   the first.
5. **Docs.** State the profile in the README protocol section and the config
   reference; move C10 on the Delivery Status page from "design promise not
   built" to "by design (RFC 9919 single-request profile)".

## If full support is wanted later (not recommended now)

Only on live-signing nodes: look up every CertID, require all to resolve in one
CA scope, and sign one `BasicOCSPResponse` with N `SingleResponse`s
(`live.rs:74` takes one `cert_id_der` today; the builder already supports
several). Cap N (≤ 8), refuse mixed scopes, and never cache. Edges and
pre-signed answers keep the `first`/`reject` choice. With
[C6](C6-response-batching.md) batching, an edge could *opportunistically*
satisfy a multi-CertID request when all requested CertIDs happen to share a
bucket — not worth the complexity.

## Exit criterion

A multi-CertID request is visible in metrics, its handling is a documented
setting, and conformance tests pin both modes.
