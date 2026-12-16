#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-3.0-or-later
#
# Enclave (air-gapped) deployment smoke test.
#
# Design §6.3 asks that air-gapped operation be "a first-class tested
# configuration with its own CI job, not a documented possibility". This is
# that test: a signer side that never talks to the edge, a one-way transfer of
# a single sealed file, and an edge that installs it offline and serves from
# it with no management plane, no revocation source, and no gossip.
#
# Everything is generated inside a scratch directory — no committed fixtures,
# no shared state with the demo — so the run proves the flow end to end from
# an empty disk.
#
#   scripts/enclave-smoke.sh [WORKDIR]
#
# Environment:
#   HOIKE_BIN  path to the `hoike` binary   (default: target/release/hoike)
#   AHU_BIN    path to the `ahu` binary     (default: target/release/ahu)
#   PORT       edge listen port             (default: 12660)

set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
HOIKE_BIN="${HOIKE_BIN:-$REPO_ROOT/target/release/hoike}"
AHU_BIN="${AHU_BIN:-$REPO_ROOT/target/release/ahu}"
PORT="${PORT:-12660}"
WORK="${1:-$(mktemp -d)}"

SIGNER="$WORK/signer"      # holds keys and the revocation source
TRANSFER="$WORK/transfer"  # the sneakernet medium: one file crosses, nothing else
EDGE="$WORK/edge"          # the enclave host: keyless, offline

SERVE_PID=""
cleanup() {
    [[ -n "$SERVE_PID" ]] && kill "$SERVE_PID" 2>/dev/null || true
    wait 2>/dev/null || true
}
trap cleanup EXIT INT TERM

step() { printf '\n== %s\n' "$1"; }
pass() { printf '   ok   %s\n' "$1"; }
fail() { printf '   FAIL %s\n' "$1" >&2; exit 1; }

for bin in "$HOIKE_BIN" "$AHU_BIN"; do
    [[ -x "$bin" ]] || fail "missing binary: $bin (build with: cargo build --release)"
done

mkdir -p "$SIGNER" "$TRANSFER" "$EDGE/bundles" "$EDGE/state"

# ──────────────────────────────────────────────────────────────────
# Signer side: a CA, two end-entity certificates, a CRL, a seal pair
# ──────────────────────────────────────────────────────────────────
step "Signer: generating CA, certificates, CRL and seal pair"
(
    cd "$SIGNER"
    openssl ecparam -genkey -name prime256v1 -noout -out ca-key.pem 2>/dev/null
    openssl req -new -x509 -key ca-key.pem -out ca-cert.pem -days 3650 \
        -subj "/CN=hoike Enclave CA/O=hoike CI/C=US" \
        -addext "basicConstraints=critical,CA:TRUE" \
        -addext "keyUsage=critical,keyCertSign,cRLSign" 2>/dev/null
    openssl x509 -in ca-cert.pem -outform DER -out issuer.der

    for serial in 01 0A; do
        openssl ecparam -genkey -name prime256v1 -noout -out "cert-$serial-key.pem" 2>/dev/null
        openssl req -new -key "cert-$serial-key.pem" -out "cert-$serial.csr" \
            -subj "/CN=enclave-$serial.example/O=hoike CI/C=US" 2>/dev/null
        openssl x509 -req -in "cert-$serial.csr" -CA ca-cert.pem -CAkey ca-key.pem \
            -set_serial "0x$serial" -days 365 -out "cert-$serial.pem" 2>/dev/null
    done

    # The seal key must be distinct from the OCSP signing key (different
    # lifetimes); --demo-key below generates the OCSP key separately.
    openssl ecparam -genkey -name prime256v1 -noout -out seal-sec1.pem 2>/dev/null
    openssl pkcs8 -topk8 -nocrypt -in seal-sec1.pem -out seal-key.p8
    rm seal-sec1.pem
    openssl req -new -x509 -key seal-key.p8 -out seal-cert.pem -days 90 \
        -subj "/CN=hoike Enclave Seal Signer/O=hoike CI/C=US" \
        -addext "keyUsage=critical,digitalSignature" \
        -addext "basicConstraints=critical,CA:FALSE" 2>/dev/null

    touch crl-index.txt
    echo 01 > crl-serial.txt
    cat > crl.cnf <<EOF
[ ca ]
default_ca = CA_default
[ CA_default ]
database = $SIGNER/crl-index.txt
crlnumber = $SIGNER/crl-serial.txt
default_md = sha256
default_crl_days = 365
certificate = $SIGNER/ca-cert.pem
private_key = $SIGNER/ca-key.pem
[ crl_ext ]
authorityKeyIdentifier=keyid:always
EOF
    openssl ca -config crl.cnf -revoke cert-0A.pem -crl_reason keyCompromise 2>/dev/null || true
    openssl ca -config crl.cnf -gencrl -out crl.pem -crlexts crl_ext 2>/dev/null
    printf '01\n02\n03\n' > good-serials.txt
)
pass "signer material generated"

step "Signer: producing a sealed bundle (epoch 1)"
"$HOIKE_BIN" sign \
    --ca enclave-ca \
    --crl "$SIGNER/crl.pem" \
    --issuer "$SIGNER/issuer.der" \
    --good-serials "$SIGNER/good-serials.txt" \
    --demo-key \
    --seal-key "$SIGNER/seal-key.p8" \
    --seal-cert "$SIGNER/seal-cert.pem" \
    --epoch 1 \
    -o "$SIGNER/enclave-epoch1.ahu" >/dev/null
pass "bundle produced: $(wc -c < "$SIGNER/enclave-epoch1.ahu") bytes"

# A second, older generation, kept on the signer side to replay across the gap
# later — the sneakernet failure mode anti-rollback exists for.
"$HOIKE_BIN" sign \
    --ca enclave-ca \
    --crl "$SIGNER/crl.pem" \
    --issuer "$SIGNER/issuer.der" \
    --good-serials "$SIGNER/good-serials.txt" \
    --demo-key \
    --seal-key "$SIGNER/seal-key.p8" \
    --seal-cert "$SIGNER/seal-cert.pem" \
    --epoch 0 \
    -o "$SIGNER/enclave-epoch0.ahu" >/dev/null

# ──────────────────────────────────────────────────────────────────
# The air gap: exactly two files cross — the bundle and the seal
# certificate the edge pins it against. No keys, no network, no DSN.
# ──────────────────────────────────────────────────────────────────
step "Air gap: transferring the bundle and the seal certificate"
cp "$SIGNER/enclave-epoch1.ahu" "$TRANSFER/"
cp "$SIGNER/seal-cert.pem" "$TRANSFER/"
cp "$SIGNER/ca-cert.pem" "$TRANSFER/"   # for the client's --issuer, not for trust
pass "transferred: $(cd "$TRANSFER" && echo *)"

cat > "$EDGE/hoike.toml" <<EOF
# Enclave edge: no admin plane, no metrics listener, no revocation source,
# no forwarding, no gossip. Bundles arrive by hand and are authenticated
# against a pinned seal certificate.
[server]
mode = "edge"
listen = "127.0.0.1:$PORT"
max_request = 8192

[storage]
bundle_dir = "$EDGE/bundles"
state_db = "$EDGE/state"
seal_signer_pins = ["$TRANSFER/seal-cert.pem"]

[[ca]]
label = "enclave-ca"
nonce_policy = "ignore"
completeness = "partial"
EOF

step "Edge: initializing state and installing the bundle offline"
"$HOIKE_BIN" init-state --config "$EDGE/hoike.toml" >/dev/null
"$HOIKE_BIN" import \
    --bundle "$TRANSFER/enclave-epoch1.ahu" \
    --ca enclave-ca \
    --config "$EDGE/hoike.toml" > "$WORK/import.log" 2>&1 \
    || { cat "$WORK/import.log"; fail "offline import"; }
grep -q "seal authenticated against configured trust policy" "$WORK/import.log" \
    || fail "import did not report a seal authenticated against the pin"
pass "authenticated installation committed"

step "Edge: read-only configuration check"
"$HOIKE_BIN" check --config "$EDGE/hoike.toml" > "$WORK/check.log" 2>&1 \
    || { cat "$WORK/check.log"; fail "hoike check"; }
grep -q "Seal: *authenticated" "$WORK/check.log" \
    || fail "check did not report an authenticated seal"
# The point of the enclave profile: nothing but the OCSP data plane exists.
grep -q "None configured" "$WORK/check.log" \
    || fail "check reported a management or inter-component channel in an enclave config"
pass "authenticated seal; no management or inter-component channels"

step "Edge: replaying an older generation across the gap"
if "$HOIKE_BIN" import --bundle "$SIGNER/enclave-epoch0.ahu" --ca enclave-ca \
        --config "$EDGE/hoike.toml" > "$WORK/rollback.log" 2>&1; then
    cat "$WORK/rollback.log"
    fail "an older epoch was installed over a committed generation"
fi
grep -q "rollback" "$WORK/rollback.log" || {
    cat "$WORK/rollback.log"
    fail "the older epoch was rejected, but not as a rollback"
}
pass "anti-rollback rejected the replayed generation"

step "Edge: serving"
"$HOIKE_BIN" serve --config "$EDGE/hoike.toml" > "$WORK/serve.log" 2>&1 &
SERVE_PID=$!
for _ in $(seq 1 40); do
    if "$HOIKE_BIN" query --url "http://127.0.0.1:$PORT" --serial 01 \
            --issuer "$TRANSFER/ca-cert.pem" >/dev/null 2>&1; then
        break
    fi
    sleep 0.25
done
kill -0 "$SERVE_PID" 2>/dev/null || { cat "$WORK/serve.log"; fail "the edge exited at startup"; }
pass "edge listening on 127.0.0.1:$PORT (PID $SERVE_PID)"

query() {
    "$HOIKE_BIN" query --url "http://127.0.0.1:$PORT" --issuer "$TRANSFER/ca-cert.pem" "$@"
}

step "Client: status answers"
query --cert "$SIGNER/cert-01.pem" > "$WORK/q-good.log" 2>&1 || true
grep -q "OCSP status: Successful" "$WORK/q-good.log" || { cat "$WORK/q-good.log"; fail "serial 01"; }
grep -q "Status: GOOD" "$WORK/q-good.log" || { cat "$WORK/q-good.log"; fail "serial 01 not GOOD"; }
pass "serial 01 → Successful / GOOD"

query --cert "$SIGNER/cert-0A.pem" > "$WORK/q-revoked.log" 2>&1 || true
grep -q "Status: REVOKED" "$WORK/q-revoked.log" || { cat "$WORK/q-revoked.log"; fail "serial 0A not REVOKED"; }
grep -q "KeyCompromise" "$WORK/q-revoked.log" || fail "serial 0A lost its revocation reason"
pass "serial 0A → REVOKED / KeyCompromise"

# `partial` completeness plus a keyless edge: an unknown serial is out of
# scope, not provably never-issued, so RFC 9919 asks for `unauthorized`.
query --serial FF > "$WORK/q-unknown.log" 2>&1 || true
grep -q "OCSP status: Unauthorized" "$WORK/q-unknown.log" \
    || { cat "$WORK/q-unknown.log"; fail "serial FF was not Unauthorized"; }
pass "serial FF → Unauthorized (keyless edge, partial scope)"

step "Edge: the installed bundle verifies against the pin"
"$AHU_BIN" verify "$EDGE/bundles/enclave-ca.ahu" --config "$EDGE/hoike.toml" > "$WORK/verify.log" 2>&1 \
    || { cat "$WORK/verify.log"; fail "ahu verify"; }
grep -q "Bundle authenticated" "$WORK/verify.log" || fail "verify did not authenticate the bundle"
pass "$(grep -m1 'Bundle authenticated' "$WORK/verify.log")"

step "No signing key material reached the enclave"
if grep -rlE -- "-----BEGIN (EC |)PRIVATE KEY-----" "$EDGE" "$TRANSFER" 2>/dev/null | grep -q .; then
    fail "private key material found on the enclave side"
fi
pass "edge and transfer directories hold no private keys"

printf '\nEnclave smoke test passed. Work directory: %s\n' "$WORK"
