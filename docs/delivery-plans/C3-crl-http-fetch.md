# C3 — the CRL source cannot fetch a URL

- **Tracking:** [czinda/hoike#19](https://github.com/czinda/hoike/issues/19)
- **Class:** design promise not built · **Phase:** 4.5 · **Size:** M (1 week)
- **Decision needed:** **yes — open decision 4** (build a fetcher, or document that the operator supplies it). Recommendation: **build.**
- **Verified at:** `d7dd932`

## Progress (2026-12-18)

Decision 4: **build**. Built: tasks 1, 2, 4, 5 and 6, `hoike check` with
`--online` (task 3), `hoike sign --crl-url`, and the documentation except the
compose example. The exit criterion is met in tests against an in-process
HTTP server (`crates/hoike-sign/tests/crl_fetch.rs`).

Differences from the design above: the client is an unconditional dependency
(it was already linked for `hoike query`), not a feature; every snapshot
attempts a conditional GET, at most once in ten seconds, instead of a refresh
point; there is no `http_proxy` setting — proxy environment variables are
ignored and that is all. Open: a fetch over TLS in a test (`ca_cert` is
unit-level only), a real CA's CRL host, the compose example, and putting the
cache writes under the crash-point and power-loss suites.

`SourceConfig::Crl { path, issuer_cert }` (`hoike-core/src/config.rs:466`).
`orchestrate::resolve_source` does `std::fs::read(path)` on every pass
(`hoike-sign/src/orchestrate.rs:293`), and on every urgent-revocation poll
(≤ 300 s, via `revoked_serials_for_scope`, `:476`). The design's own example is
`source = { type = "crl", url = "http://crl.pki.example/iot.crl" }`
(`hoike-design.md:496`).

Everything *after* the bytes arrive is already strict and needs no change:
`CrlSource::authenticate` (`crl.rs:32-140`: issuer match, `cRLSign`, extension
allowlist rejecting delta and indirect CRLs, signature through the crypto
provider) and freshness (`source.rs:80`, `validate_at`).

That is what makes this small and safe: **the fetched bytes are untrusted input
to a verifier that already exists.** Plain `http://` is acceptable for a CRL —
it is signed, and RFC 5280 CRL distribution points are normally HTTP.

## Why build

It is the most common deployment shape; today every CRL-sourced site writes its
own cron job, and a job that silently stops is a signer that fails its pass
when the file's `nextUpdate` lapses. A built-in fetcher can keep the last good
CRL, report fetch age, and alert.

## Design

```toml
[ca.iot.source]
type        = "crl"
url         = "http://crl.pki.example/iot.crl"   # exactly one of url | path
issuer_cert = "/etc/hoike/iot-ca.pem"
# optional
fetch_timeout_secs = 30
max_bytes          = 268435456      # 256 MiB default cap
ca_cert            = "/etc/hoike/crl-host-ca.pem"   # https only; pins the TLS trust
```

- **Client:** blocking `ureq` 3 in `hoike-sign` behind a `crl-fetch` feature
  that is part of the release feature set (rustls + aws-lc; no OpenSSL, per
  `deny.toml`). The signer is synchronous and called under the sources mutex,
  so a blocking client with hard timeouts is the right fit.
- **Cache:** `state_db/crl-cache/<label>.crl` plus a small JSON sidecar (ETag,
  Last-Modified, fetched-at, SHA-256). Written with `storage::write_atomic`.
- **Conditional GET:** `If-None-Match` / `If-Modified-Since`; a `304` reuses
  the cache. This matters because the urgent poll runs every five minutes.
- **Fetch policy:** fetch when the cache is absent, when the urgent poll fires,
  or when the cached CRL is past a refresh point (default: half its
  `thisUpdate..nextUpdate` window, never less often than `batch_interval`).
- **Failure policy:** a failed fetch falls back to the cached CRL **if it is
  still fresh**; a stale cache fails the pass exactly as a stale file does
  today. A fetched CRL that fails authentication is discarded, never cached,
  and counted.
- **Monotonicity:** refuse a fetched CRL whose `thisUpdate` (or `cRLNumber`,
  when present) is older than the cached one — a replayed old CRL must not
  un-revoke anything. Audit-log the refusal.
- **Hardening:** size cap enforced while streaming, connect and total
  timeouts, at most 3 redirects and never https → http, no proxy from the
  environment unless `http_proxy` is set in config, PEM or DER accepted (as
  the file path already does). The URL is operator configuration, not request
  input, so SSRF is not in scope — say so in the config reference.
- **One-shot CLI:** `hoike sign --crl-url URL` using the same code, no cache.

## Tasks

1. Config: `url` alongside `path` (exactly one), validation in
   `CaConfig::validate_source`; reject `url` in builds without the feature with
   a clear message, like `metrics_listen`.
2. `hoike-sign/src/crl_fetch.rs`: fetcher, cache, conditional GET, monotonic
   check. `resolve_source` calls it and hands bytes to the existing path.
3. `hoike check`: show the URL, cache age, and cached `nextUpdate`;
   `--online` performs a fetch.
4. Observability: `hoike_crl_fetch_total{ca,result}`,
   `hoike_crl_fetch_age_seconds{ca}`, `hoike_crl_next_update_seconds{ca}`; an
   audit event on every accepted CRL (issuer, `thisUpdate`, `cRLNumber`,
   SHA-256); two alert rules in `deploy/prometheus/hoike.rules.yml` with
   promtool tests.
5. Admin status: fetch state per CA.
6. Tests (local HTTP server in-process): 200 → 304 → changed; server down with
   a fresh cache (pass succeeds) and a stale cache (pass fails); oversized
   body; slow-loris timeout; redirect to http from https refused; replayed
   older CRL refused; tampered CRL not cached; PEM and DER.
7. Docs: config reference, runbook §1 outage budget (the fetch joins the
   budget), `deploy/compose` example, design §7.

## Retire plan (if the decision is "no")

Add to the limitations list and ship a reviewed example fetch unit in
`deploy/systemd/` (`hoike-crl-fetch.service` + `.timer`: `curl --fail
--max-filesize`, verify with `openssl crl`, atomic rename) so operators do not
each write their own. Fix `hoike-design.md:496`.

## Exit criterion

A signer configured with only a CRL URL produces generations, survives the CRL
host being down for less than the CRL's remaining validity, and raises an alert
before that validity runs out.
