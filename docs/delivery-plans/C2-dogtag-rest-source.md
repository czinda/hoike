# C2 — the Dogtag/RHCS REST revocation source does not exist

- **Tracking:** [czinda/hoike#18](https://github.com/czinda/hoike/issues/18)
- **Class:** design promise not built · **Phase:** 4.4 · **Size:** L (2–3 weeks) to build / S to retire
- **Decision needed:** **yes — open decision 3** (is REST still the primary adapter, or has the LDAP path replaced it?)
- **Verified at:** `d7dd932`

## What exists

`SourceConfig` has two variants, `crl` and `dogtag-sync`
(`hoike-core/src/config.rs:458-528`). The design calls Dogtag REST "the primary
target" (`hoike-design.md:192`, config sketch `:479`), and also lists `akamu`
and a generic SQL source (`:193-194`). Positive issuance today comes from 389 DS
over LDAP, through four feeds into the SQL mirror.

What a REST adapter could reuse unchanged: the mirror (`MirrorRow`,
`Store::upsert_rows`, `replace_population`, `set_meta`, `page_changes` —
`hoike-sign/src/mirror/mod.rs`), the `PersistentSources` registration
(`orchestrate.rs:40-77`, `:140`), the serials query API, and completeness
handling. `hoike-sign` has no runtime HTTP client today (`ureq` 3 is a
dev-dependency there and a real dependency of `hoike-cli`), and its sources are
synchronous.

## The decision

| | Build REST | Retire REST (recommended in the gap analysis) |
|---|---|---|
| Access | CA agent credentials (mTLS) to the CA's HTTPS port; no Directory Manager bind | Directory bind to the CA's internal database |
| Coupling | Public, versioned PKI REST API | 389 DS internals: the reason four feed tiers exist |
| Change feed | **None.** The REST API has search and paging, not a change log | Retro changelog, syncrepl, `modifyTimestamp` |
| Deletes | Only by full reconciliation | Detected (changelog/syncrepl) |
| Load on the CA | Paged search through Tomcat for every poll | Directory search |
| Deployability | Works where the directory is not reachable (network policy, HSM-enclave CAs) | Needs LDAP reachability and a privileged bind |

The honest summary: REST is the *politically* easier integration (an agent
certificate is something a PKI team will issue; a Directory Manager password is
not) and the *technically* weaker one (no change feed, so it is a full poll
with a reconcile bound). It does not remove the LDAP path; it complements it.

**Recommendation:** do not call it "the primary target" any more. Either build
it as a *second, lower-fidelity* source for sites that cannot grant directory
access, or retire it. Decide after [389 DS qualification](Q-389ds-live-qualification.md)
shows whether the LDAP path is solid in a real deployment — that result is the
main input.

## Build plan

**Task 0 — spike against a real instance (3 days, do before committing).**
Using the Dogtag container from the 389 DS qualification lab: confirm the
endpoints and their behaviour on the target versions (PKI 10.x / RHCS 9, PKI
11.x / RHCS 10–11): `GET /ca/rest/certs` and `POST /ca/rest/certs/search`
paging limits and ordering, status and date-range filters, the fields returned
(serial, status, `notValidAfter`, revocation time and reason — reason may need
a per-certificate `GET /ca/rest/certs/{id}`), `v1` vs `v2` path differences,
and the cost of enumerating 1 M certificates. Record the answers in this file.
*Kill criterion:* if revocation reason or revocation time needs one request per
revoked certificate with no batch form, the adapter is a full-poll-only tool
and should be sized and described as such.

**Task 1 — config.** `SourceConfig::DogtagRest { url, auth: "mtls",
client_cert, client_key, ca_cert, issuer_dn (filter), page_size,
reconcile_secs, mirror_backend, mirror_dsn_env }`. `https` only; `ca_cert`
required (no system roots — this is a pinned internal CA, same stance as
`forward_ca`). Update every `SourceConfig` consumer: `orchestrate.rs:140`,
`:292`, `:786`; `admin/status.rs:307`; `admin/serials.rs:315`;
`hoike-cli/src/main.rs:1621`, `:1710`, `:1752`.

**Task 2 — client.** Feature `dogtag-rest` in `hoike-sign`, blocking `ureq` 3
on rustls with the aws-lc provider (confirm provider selection first — the
workspace forbids OpenSSL/native-tls in `deny.toml`). Timeouts, bounded
response bodies, no redirects, bounded retries with backoff.

**Task 3 — feeds.** `fullpoll` (enumerate everything, `replace_population`)
and `timestamp`-equivalent incrementals (search by revocation and issuance date
ranges, `upsert_rows`) with the same rule the LDAP timestamp feed has: an
`authoritative-complete` claim needs `reconcile_secs`, and a missed bound
downgrades the generation to `partial` loudly. Reuse `CompletenessProof` as is.

**Task 4 — `hoike check`.** Trusted-channel reporting for the new source;
connectivity probe behind a flag.

**Task 5 — tests.** A recorded-fixture HTTP server for unit tests; a live job
against the Dogtag container with `HOIKE_REQUIRE_DOGTAG_REST` (skip-with-note
otherwise, never `#[ignore]`).

**Out of scope:** `akamu` and the generic SQL source. They stay "not built";
say so explicitly rather than leaving them in the adapter table as "planned".

## Retire plan

1. `hoike-design.md:188-194`: make the LDAP path *the* Dogtag integration;
   move REST, akamu and SQL to a "not built, not planned" list; fix the §7
   sketch at `:479`.
2. README limitation `:826` and the site: "by decision".
3. Keep this file as the record of why.

## Exit criterion

Build: a signer with only an agent certificate produces an
`authoritative-complete` bundle from a live Dogtag CA, and a revocation made in
the CA appears in the next generation. Retire: the design names one Dogtag
integration.
