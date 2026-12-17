# hoike — multi-stage container build
#
# Build:  podman build -f Containerfile -t hoike .
# Run:    podman run -p 2560:2560 -v ./hoike.toml:/etc/hoike/hoike.toml:ro hoike serve --config /etc/hoike/hoike.toml
#
# Built with the shipped feature set, not cargo's defaults. The crates default
# to `features = []`, which yields a binary with no admin/metrics TLS, no
# /metrics, no directory source, no HSM support and no web UI — correct for a
# library build, useless as a product image. Keep this list in step with
# RELEASE_FEATURES in .github/workflows/ci.yml.
#
# Base images are pinned to an explicit Debian release on BOTH sides. They must
# agree: the binary is dynamically linked against the build stage's glibc, and
# the distroless runtime only provides its own. `rust:1.97-slim` floats to
# whichever Debian is current — it is trixie (glibc 2.41) today — while
# `distroless/cc-debian12` provides at most GLIBC_2.36, so the floating pair
# produced an image that could not start at all:
#
#   hoike: /lib/x86_64-linux-gnu/libc.so.6: version `GLIBC_2.38' not found
#
# Keep the two codenames equal when bumping either.

# ── Stage 1: Web UI ─────────────────────────────
# Built first: the `embed-webui` feature compiles webui/dist into the binary
# via include_dir, so the directory must exist and be populated before cargo
# runs. A stale or empty dist silently ships an empty UI.
FROM docker.io/library/node:24-trixie-slim AS webui
WORKDIR /webui
COPY webui/package.json webui/package-lock.json ./
RUN npm ci --no-audit --no-fund
COPY webui/ ./
RUN npm run build

# ── Stage 2: Build ──────────────────────────────
FROM docker.io/library/rust:1.97-slim-trixie AS builder

RUN apt-get update && apt-get install -y --no-install-recommends \
    pkg-config libssl-dev cmake build-essential \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /build
COPY Cargo.toml Cargo.lock rust-toolchain.toml ./
COPY crates/ ./crates/
COPY --from=webui /webui/dist ./webui/dist

ARG RELEASE_FEATURES=tls,metrics,pkcs11,dogtag-sync,embed-webui
RUN cargo build --release --locked --features "${RELEASE_FEATURES}" \
    && strip target/release/hoike target/release/ahu

# ── Stage 3: Runtime ────────────────────────────
FROM gcr.io/distroless/cc-debian13:nonroot

COPY --from=builder /build/target/release/hoike /usr/local/bin/hoike
COPY --from=builder /build/target/release/ahu /usr/local/bin/ahu
# Licence texts travel with the object code (GPL-3.0 §4/§6; ahu is
# Apache-2.0 OR MIT), as do the statically linked crates' notices.
# /usr/share/doc/<package> is where distroless keeps its own packages'
# copyright files.
COPY LICENSE LICENSE-APACHE LICENSE-MIT THIRD-PARTY-LICENSES.md /usr/share/doc/hoike/

# 2560 OCSP data plane. Management listeners (server.admin_listen,
# server.metrics_listen) are operator-chosen and deliberately not exposed
# here — publish them explicitly, on a private interface.
EXPOSE 2560
USER nonroot:nonroot

ENTRYPOINT ["hoike"]
CMD ["serve", "--config", "/etc/hoike/hoike.toml"]
