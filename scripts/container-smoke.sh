#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-3.0-or-later
#
# Container image smoke test.
#
# The container job used to push straight from the builder, so the published
# image was never executed by anything. That hid a real defect: the build stage
# (`rust:1.97-slim`, Debian trixie, glibc 2.41) and the runtime stage
# (`distroless/cc-debian12`, GLIBC_2.36 at most) had drifted apart, and the
# image could not start at all —
#
#   hoike: /lib/x86_64-linux-gnu/libc.so.6: version `GLIBC_2.38' not found
#
# — while the job still reported success. This script runs the image before it
# is pushed, so that class of failure is caught on the build, not by whoever
# pulls it first.
#
#   scripts/container-smoke.sh IMAGE
#
# Environment:
#   PORT  host port for the data plane    (default: 12680)
#   MPORT host port for /metrics          (default: 12681)

set -euo pipefail

IMAGE="${1:?usage: container-smoke.sh IMAGE}"
PORT="${PORT:-12680}"
MPORT="${MPORT:-12681}"

WORK="$(mktemp -d)"
NAME="hoike-smoke-$$"

cleanup() {
    docker rm -f "$NAME" >/dev/null 2>&1 || true
    rm -rf "$WORK"
}
trap cleanup EXIT INT TERM

step() { printf '\n== %s\n' "$1"; }
pass() { printf '   ok   %s\n' "$1"; }
fail() { printf '   FAIL %s\n' "$1" >&2; exit 1; }

# ──────────────────────────────────────────────────────────────────
# 1. The entrypoint resolves and the dynamic linker is satisfied.
#    A glibc mismatch between the build and runtime bases fails here.
# ──────────────────────────────────────────────────────────────────
step "Entrypoint and dynamic linking"
out="$(docker run --rm "$IMAGE" --help 2>&1)" \
    || fail "the image cannot execute hoike:
$out"
grep -q 'OCSP responder for pre-signed ahu bundles' <<<"$out" \
    || fail "unexpected --help output:
$out"
pass "hoike runs in the image"

docker run --rm --entrypoint /usr/local/bin/ahu "$IMAGE" --help >/dev/null 2>&1 \
    || fail "the image cannot execute ahu"
pass "ahu runs in the image"

# The image must be able to say what it is: with only a tag to go on, an
# operator cannot tell one build from another (FPT_IDV_EXT.1).
hv="$(docker run --rm "$IMAGE" --version 2>&1)" \
    || fail "the image cannot report a version:
$hv"
grep -qE '^hoike [0-9]+\.[0-9]+\.[0-9]+' <<<"$hv" \
    || fail "unexpected --version output: $hv"
av="$(docker run --rm --entrypoint /usr/local/bin/ahu "$IMAGE" --version 2>&1)" \
    || fail "ahu cannot report a version: $av"
grep -qE '^ahu [0-9]+\.[0-9]+\.[0-9]+' <<<"$av" \
    || fail "unexpected ahu --version output: $av"
pass "image reports $hv / $av"

# ──────────────────────────────────────────────────────────────────
# 2. An edge configuration with a metrics listener. Whether the shipped
#    feature set is really compiled in is decided further down, when this
#    listener is scraped: a features=[] build refuses metrics_listen at
#    startup instead of serving it.
# ──────────────────────────────────────────────────────────────────
step "Writing an edge configuration"
mkdir -p "$WORK/bundles" "$WORK/state"
# The image runs as nonroot (uid 65532), so a bind-mounted directory it has
# to write must be writable by that uid. A real deployment chowns the volume
# to 65532; this is scratch, so widen it instead.
chmod 0711 "$WORK"
chmod 0777 "$WORK/bundles" "$WORK/state"
cat > "$WORK/hoike.toml" <<EOF
[server]
mode = "edge"
listen = "0.0.0.0:2560"
metrics_listen = "0.0.0.0:2561"

[storage]
bundle_dir = "/var/lib/hoike/bundles"
state_db = "/var/lib/hoike/state"
allow_unauthenticated_bundles = true

[[ca]]
label = "smoke"
EOF

# ──────────────────────────────────────────────────────────────────
# 3. Produce a bundle with the image's own signer, install it, serve it,
#    and read a real answer back out.
# ──────────────────────────────────────────────────────────────────
step "Signing material"
(
    cd "$WORK"
    openssl ecparam -genkey -name prime256v1 -noout -out ca-key.pem 2>/dev/null
    openssl req -new -x509 -key ca-key.pem -out ca-cert.pem -days 3650 \
        -subj "/CN=hoike Container Smoke CA/O=hoike CI/C=US" \
        -addext "basicConstraints=critical,CA:TRUE" \
        -addext "keyUsage=critical,keyCertSign,cRLSign" 2>/dev/null
    openssl x509 -in ca-cert.pem -outform DER -out issuer.der

    for serial in 01 0A; do
        openssl ecparam -genkey -name prime256v1 -noout -out "cert-$serial-key.pem" 2>/dev/null
        openssl req -new -key "cert-$serial-key.pem" -out "cert-$serial.csr" \
            -subj "/CN=smoke-$serial.example/O=hoike CI/C=US" 2>/dev/null
        openssl x509 -req -in "cert-$serial.csr" -CA ca-cert.pem -CAkey ca-key.pem \
            -set_serial "0x$serial" -days 365 -out "cert-$serial.pem" 2>/dev/null
    done

    touch crl-index.txt
    echo 01 > crl-serial.txt
    cat > crl.cnf <<CNF
[ ca ]
default_ca = CA_default
[ CA_default ]
database = $WORK/crl-index.txt
crlnumber = $WORK/crl-serial.txt
default_md = sha256
default_crl_days = 365
certificate = $WORK/ca-cert.pem
private_key = $WORK/ca-key.pem
[ crl_ext ]
authorityKeyIdentifier=keyid:always
CNF
    openssl ca -config crl.cnf -revoke cert-0A.pem -crl_reason keyCompromise
    openssl ca -config crl.cnf -gencrl -out crl.pem -crlexts crl_ext 2>/dev/null
    # Serial 0A is on the CRL, so it must not also be claimed good: overlapping
    # inputs produce two entries with one CertID and the bundle fails at load.
    printf '01\n' > good-serials.txt
)
pass "CA, certificates and CRL generated"

step "Signing a bundle with the image"
docker run --rm -v "$WORK:/w" "$IMAGE" sign \
    --ca smoke \
    --crl /w/crl.pem \
    --issuer /w/issuer.der \
    --good-serials /w/good-serials.txt \
    --demo-key \
    --epoch 1 \
    -o /w/bundles/smoke.ahu >/dev/null 2>&1 \
    || fail "the image could not produce a bundle"
[[ -s "$WORK/bundles/smoke.ahu" ]] || fail "no bundle was written"
pass "bundle produced: $(wc -c < "$WORK/bundles/smoke.ahu") bytes"

step "Inspecting it with the image's ahu"
docker run --rm -v "$WORK:/w:ro" --entrypoint /usr/local/bin/ahu "$IMAGE" \
    inspect /w/bundles/smoke.ahu > "$WORK/inspect.txt" 2>&1 \
    || fail "ahu inspect failed"
grep -q 'Bundle ID:' "$WORK/inspect.txt" || fail "no bundle id in inspect output"
grep -qE 'Bundle ID:\s+00000000-0000-0000-0000-000000000000' "$WORK/inspect.txt" \
    && fail "bundle id is the nil UUID"
pass "bundle carries a non-nil identity"

step "Serving and answering"
docker run --rm \
    -v "$WORK/hoike.toml:/etc/hoike/hoike.toml:ro" \
    -v "$WORK/bundles:/var/lib/hoike/bundles:ro" \
    -v "$WORK/state:/var/lib/hoike/state" \
    "$IMAGE" init-state --config /etc/hoike/hoike.toml >/dev/null 2>&1 \
    || fail "init-state failed in the image"

# init-state requires an empty directory. Create the snapshot directory
# afterwards as the runner so it can unlink files written by uid 65532
# during cleanup, even when Docker and the runner use different UIDs.
mkdir -m 0777 "$WORK/state/generations"

docker run -d --name "$NAME" \
    -p "127.0.0.1:$PORT:2560" -p "127.0.0.1:$MPORT:2561" \
    -v "$WORK/hoike.toml:/etc/hoike/hoike.toml:ro" \
    -v "$WORK/bundles:/var/lib/hoike/bundles:ro" \
    -v "$WORK/state:/var/lib/hoike/state" \
    "$IMAGE" >/dev/null

for _ in $(seq 1 30); do
    curl -fsS -o /dev/null "http://127.0.0.1:$MPORT/metrics" 2>/dev/null && break
    sleep 1
done

status="$(docker inspect -f '{{.State.Status}}' "$NAME")"
[[ "$status" == "running" ]] || fail "the container is $status:
$(docker logs "$NAME" 2>&1 | tail -20)"
pass "the responder is running"

# The revoked serial must come back REVOKED, through the image's own client.
answer="$(docker run --rm --network host -v "$WORK:/w:ro" "$IMAGE" query \
    --url "http://127.0.0.1:$PORT" \
    --cert /w/cert-0A.pem \
    --issuer /w/ca-cert.pem 2>&1)" || fail "query failed:
$answer"
grep -q 'REVOKED' <<<"$answer" || fail "expected REVOKED, got:
$answer"
grep -q 'KeyCompromise' <<<"$answer" || fail "expected KeyCompromise, got:
$answer"
pass "revoked certificate answered REVOKED / KeyCompromise"

good="$(docker run --rm --network host -v "$WORK:/w:ro" "$IMAGE" query \
    --url "http://127.0.0.1:$PORT" \
    --cert /w/cert-01.pem \
    --issuer /w/ca-cert.pem 2>&1)" || fail "query failed:
$good"
grep -q 'GOOD' <<<"$good" || fail "expected GOOD, got:
$good"
pass "good certificate answered GOOD"

# /metrics answering with hoike_* series proves the `metrics` feature is in
# the binary: a cargo-default build refuses metrics_listen at startup.
curl -fsS "http://127.0.0.1:$MPORT/metrics" > "$WORK/metrics"
series="$(grep -c '^hoike_' "$WORK/metrics" || true)"
[[ "$series" -gt 0 ]] || fail "/metrics returned no hoike_* series"
pass "/metrics serving $series hoike_* series"

grep -q '^hoike_requests_total' "$WORK/metrics" \
    || fail "no hoike_requests_total in /metrics"
pass "request counters present"

step "Runtime posture"
user="$(docker inspect -f '{{.Config.User}}' "$IMAGE")"
[[ "$user" == nonroot* ]] || fail "image runs as '$user', expected nonroot"
pass "runs as $user"

# Distroless has no shell or ls, so read the path out of a created container.
cid="$(docker create --entrypoint /usr/local/bin/hoike "$IMAGE")"
docs="$(docker cp "$cid:/usr/share/doc/hoike" - 2>/dev/null | tar -tf - 2>/dev/null || true)"
docker rm "$cid" >/dev/null
for f in LICENSE LICENSE-APACHE LICENSE-MIT THIRD-PARTY-LICENSES.md; do
    grep -qxF "hoike/$f" <<<"$docs" || fail "image does not carry /usr/share/doc/hoike/$f"
done
pass "licence texts present in /usr/share/doc/hoike"

printf '\n✅ container smoke test passed for %s\n' "$IMAGE"
