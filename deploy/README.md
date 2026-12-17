# Deploying hoike

Reference packaging for the three deployment profiles. Everything here is
reviewed and, where it can be, tested; what has *not* been exercised on a real
target is said so plainly below rather than implied to work.

```
deploy/
├── systemd/      hardened units for edge, signer and combined, plus
│                 sysusers/tmpfiles fragments
├── rpm/          reference spec and the /etc/hoike/hoike.toml template
├── compose/      two-tier example: one signer, two keyless edges
├── prometheus/   alerting rules + promtool unit tests for them
└── grafana/      reference dashboard
```

Operational procedure — first start, key rotation, bundle publication, backup
and restore, incident response — lives in
[`docs/operations.md`](../docs/operations.md). This file is about the files.

## Choosing a profile

| Profile | Holds keys | Serves OCSP | Use when |
|---|---|---|---|
| `hoike-edge` | no | yes | Anything facing untrusted clients. The point of the design: a compromised edge cannot forge a GOOD response for a revoked certificate, because it has nothing to sign with. |
| `hoike-signer` | yes | optionally | The tier that reads the revocation source and produces generations. Keep it off the public path. |
| `hoike-combined` | yes | yes | A single-site PKI, a lab, a pilot. Convenient and weaker: a compromise of the responder is a compromise of the signing key. |

Enable exactly one per host. All three use `/var/lib/hoike/state` as the state
directory — its own subdirectory, because `hoike init-state` refuses a state
directory that already contains anything, and `/var/lib/hoike` also holds
`bundles/`. `hoike serve` holds an exclusive lock on the state directory for
its whole life, so two units on one host would fight over it.

## systemd

```bash
sudo install -Dm0644 deploy/systemd/hoike-edge.service /etc/systemd/system/hoike-edge.service
sudo install -Dm0644 deploy/systemd/hoike.sysusers.conf /usr/lib/sysusers.d/hoike.conf
sudo install -Dm0644 deploy/systemd/hoike.tmpfiles.conf /usr/lib/tmpfiles.d/hoike.conf
sudo systemd-sysusers
sudo systemd-tmpfiles --create
sudo systemctl daemon-reload
```

The units are confined with the usual `Protect*` / `Restrict*` set, an empty
capability bounding set and a `@system-service` syscall filter. Verified with:

```bash
systemd-analyze verify deploy/systemd/hoike-edge.service
systemd-analyze security --offline=true deploy/systemd/hoike-edge.service
```

which reports exposure **1.1** for the edge and **1.5** for the signer and
combined profiles (lower is tighter; systemd calls both "OK"). The signer is
looser in exactly three places, each because its job requires it: it writes
bundles, it may open an HSM device (so no `PrivateDevices=`), and a configured
`rotation_command` runs inside its sandbox.

Three things worth knowing before you edit them:

- **No `Type=notify`.** hoike does not implement `sd_notify`, so systemd
  considers the unit started as soon as the binary execs. Readiness is
  `hoike check` passing, not the unit being active.
- **No automatic restart on upgrade.** A restart drops and retakes the writer
  lock, and `hoike check` should pass against the new binary before it serves.
  The RPM scriptlets deliberately do not restart.
- **Binding below port 1024** needs `CAP_NET_BIND_SERVICE` back in the
  bounding *and* ambient sets. Prefer a high port with a redirect: OCSP
  clients follow the port in the certificate's AIA URL, so 2560 is fine.

## RPM

`deploy/rpm/hoike.spec` builds both binaries with the shipped feature set
(`tls,metrics,pkcs11,dogtag-sync`), installs the units, the sysusers and
tmpfiles fragments, the Prometheus rules, the Grafana dashboard and a
configuration template, and splits `ahu` into its own subpackage under
Apache-2.0 OR MIT.

> **Not qualified.** The spec targets RHEL 10 and later; RHEL 9 is not a
> supported platform. It has not been built with `rpmbuild` or installed on a
> RHEL 10 host — no RPM toolchain exists in this project's CI. Treat it as
> a reviewed starting point: expect to adjust `BuildRequires`, the vendored-
> dependency policy (Fedora/RHEL packaging normally wants `cargo vendor` or
> `%cargo_prep`, not a network build), and the `%license` paths. The
> `embed-webui` feature is omitted on purpose: it needs a Node toolchain in the
> build root.

The installed `/etc/hoike/hoike.toml` does **not** start: it declares no CA
scope, so `hoike check` refuses it until an operator fills one in. A default
configuration that happens to serve something is worse than one that will not
start, because a responder answering for the wrong scope tells clients nothing
while looking healthy.

## Compose

A two-tier example — one signer, two keyless edges, one shared bundle volume
mounted read-only on the edges:

```bash
cd deploy/compose
./make-material.sh                       # CA, CRL, OCSP key, seal pair
podman-compose up --build                # or: docker compose up --build
hoike query --url http://localhost:2560 --cert material/cert-0A.pem --issuer material/ca-cert.pem
```

What it shows: the signer writes generations the edges admit only against the
pinned seal certificate; no signing key material is mounted into an edge; each
node keeps its own state directory.

What it does not show: a real revocation source (the signer reads a CRL from a
file — hoike does not fetch URLs), HSM-held keys, or TLS on the management
plane.

**The good serial answers `unauthorized`, and that is correct.** A CRL-backed
signer learns only which certificates are *revoked*. With
`completeness = "partial"`, a serial the bundle does not hold is out of scope,
not provably never-issued, so RFC 9919 asks for `unauthorized` rather than a
signed `unknown`. To answer GOOD for a specific population, either pass
`hoike sign --good-serials FILE` (a CLI-only input today — there is no
configuration key for it) or use a directory source that sees the whole
population and can prove `authoritative-complete`.

## Container image

`ghcr.io/czinda/hoike`, built from `Containerfile` with the shipped feature set
(`tls,metrics,pkcs11,dogtag-sync,embed-webui`), published by the `Container
Image` CI job on a push to `main` or a `v*` tag. `linux/amd64` only.

Two things to know before mounting anything:

- **It runs as `nonroot:nonroot`, uid 65532.** Every directory the responder
  writes — the state directory above all — must be writable by that uid.
  `chown -R 65532:65532` the volume, or the first write fails with
  `publish …: I/O error: Permission denied (os error 13)`. The bundle
  directory can stay read-only on an edge.
- **Only 2560 is exposed.** The admin and metrics listeners are
  operator-chosen and deliberately not published by the image; expose them
  explicitly, on a private interface.

```bash
podman run -p 2560:2560 \
  -v ./hoike.toml:/etc/hoike/hoike.toml:ro \
  -v ./bundles:/var/lib/hoike/bundles:ro \
  -v ./state:/var/lib/hoike/state \
  ghcr.io/czinda/hoike:latest
```

The build and runtime base images are pinned to an explicit Debian release on
**both** sides, and they must stay equal: the binary is dynamically linked
against the build stage's glibc and the distroless runtime provides only its
own. `scripts/container-smoke.sh IMAGE` runs the image before CI pushes it —
entrypoint, a bundle signed by the image itself, a served REVOKED and GOOD
answer, `/metrics`, and the nonroot posture — so an image that cannot start is
caught on the build rather than by whoever pulls it first.

## Prometheus and Grafana

```bash
promtool check rules deploy/prometheus/hoike.rules.yml
promtool test rules deploy/prometheus/tests/hoike.rules.test.yml
```

Both pass in CI. The rules cover freshness (expiry, staleness, a flat epoch),
integrity (rollback and fork rejections, routing collisions, completeness
downgrades), serving (process down, internal errors, an `unauthorized` surge,
p99 latency, SHA-1 CertIDs still arriving) and the signer and fleet (slow
generation passes, down members, a node with no peers). The two the design
calls out as needing a human immediately — rollback and fork — are the only
`critical` alerts besides "expired" and "down".

Scrape configuration, assuming `metrics_listen = "127.0.0.1:2561"` behind a
private interface:

```yaml
scrape_configs:
  - job_name: hoike          # the rules' `up{job="hoike"}` expects this name
    static_configs:
      - targets: ['edge-1:2561', 'edge-2:2561', 'signer-1:2561']
```

The metrics listener exists only in a build with `--features metrics`;
`hoike check` refuses a configured `metrics_listen` in a binary without it
rather than binding a port that answers every scrape with 503.

Import `deploy/grafana/hoike-dashboard.json` and pick a Prometheus data
source. Every panel uses a metric `hoike-server/src/obs.rs` actually emits.
