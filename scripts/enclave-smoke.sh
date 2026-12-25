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
# A second signing host then sends a later generation to a second edge as a
# delta — only the records that changed — and that edge rebuilds the
# signer's bundle from it.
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
#   PORT       edge listen port             (default: 12660; PORT+1 is the
#              second edge's, and PORT+2 is named in a signer configuration
#              that never listens)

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

# ──────────────────────────────────────────────────────────────────
# A later generation crosses as a delta.
#
# A second signing host and a second enclave edge, for a CA with a few
# hundred revoked certificates. The signer is a configuration run one pass
# at a time (`hoike sign --config`), never left running; with
# `incremental_signing` its second pass signs the new revocation and its
# share of renewals and keeps every other response as it was. So the delta
# between the two generations is a fraction of the bundle, and that is all
# that crosses. The edge rebuilds the signer's bundle from it byte for
# byte and admits that bundle under its own seal, like any other.
# ──────────────────────────────────────────────────────────────────
SIGNER2="$WORK/signer2"
TRANSFER2="$WORK/transfer2"
EDGE2="$WORK/edge2"
PORT2=$((PORT + 1))
REVOKED=240
mkdir -p "$SIGNER2/bundles" "$SIGNER2/state" "$TRANSFER2" "$EDGE2/bundles" "$EDGE2/state"

# Revoke serial $1 in a CRL database of its own. The database is written
# directly: a CRL needs serials, not certificates.
revoke2() {
    printf 'R\t350101000000Z\t%s\t%s\tunknown\t/CN=enclave-%s.example\n' \
        "$(date -u +%y%m%d%H%M%SZ)" "$1" "$1" >> "$SIGNER2/crl-index.txt"
}
gencrl2() {
    openssl ca -config "$SIGNER2/crl.cnf" -gencrl -out "$SIGNER2/crl.pem" -crlexts crl_ext 2>/dev/null
}

step "Signer: an offline signing host with $REVOKED revoked certificates"
(
    cd "$SIGNER2"
    # An OCSP signing key on disk, distinct from the seal key: the same key
    # must sign both generations for the second to keep the first's responses.
    openssl ecparam -genkey -name prime256v1 -noout -out ocsp-sec1.pem 2>/dev/null
    openssl pkcs8 -topk8 -nocrypt -in ocsp-sec1.pem -out ocsp-key.p8
    rm ocsp-sec1.pem
    : > crl-index.txt
    echo 01 > crl-serial.txt
    sed "s|$SIGNER|$SIGNER2|g" "$SIGNER/crl.cnf" \
        | sed "s|$SIGNER2/ca-|$SIGNER/ca-|g" > crl.cnf
)
for i in $(seq 1 "$REVOKED"); do
    revoke2 "$(printf '%04X' $((0x1000 + i)))"
done
gencrl2
cat > "$SIGNER2/hoike.toml" <<EOF
# An offline signing host: a signer's configuration, run one pass at a
# time. \`hoike sign\` never opens the listener.
[server]
mode = "signer"
listen = "127.0.0.1:$((PORT + 2))"

[storage]
bundle_dir = "$SIGNER2/bundles"
state_db = "$SIGNER2/state"
seal_signer_pins = ["$SIGNER/seal-cert.pem"]

[[ca]]
label = "enclave-ca"
seal_key = "$SIGNER/seal-key.p8"
seal_cert = "$SIGNER/seal-cert.pem"
incremental_signing = true

[ca.source]
type = "crl"
path = "$SIGNER2/crl.pem"
issuer_cert = "$SIGNER/ca-cert.pem"

[ca.signing_key]
type = "file"
path = "$SIGNER2/ocsp-key.p8"

# A host that is never left running has no other record of what it signed.
[audit]
path = "$SIGNER2/audit.jsonl"
EOF
"$HOIKE_BIN" init-state --config "$SIGNER2/hoike.toml" >/dev/null
"$HOIKE_BIN" sign --config "$SIGNER2/hoike.toml" > "$WORK/sign2-first.log" 2>&1 \
    || { cat "$WORK/sign2-first.log"; fail "first signing pass"; }
cp "$SIGNER2/bundles/enclave-ca.ahu" "$SIGNER2/generation-1.ahu"
FULL_BYTES=$(wc -c < "$SIGNER2/generation-1.ahu" | tr -d ' ')
pass "first generation: $(grep -o 'epoch [0-9]*, [0-9]* entries' "$WORK/sign2-first.log"), $FULL_BYTES bytes"

step "Air gap: the full bundle crosses once"
cp "$SIGNER2/generation-1.ahu" "$TRANSFER2/"
cat > "$EDGE2/hoike.toml" <<EOF
[server]
mode = "edge"
listen = "127.0.0.1:$PORT2"
max_request = 8192

[storage]
bundle_dir = "$EDGE2/bundles"
state_db = "$EDGE2/state"
seal_signer_pins = ["$TRANSFER/seal-cert.pem"]

[[ca]]
label = "enclave-ca"
nonce_policy = "ignore"
completeness = "partial"
EOF
"$HOIKE_BIN" init-state --config "$EDGE2/hoike.toml" >/dev/null
"$HOIKE_BIN" import --bundle "$TRANSFER2/generation-1.ahu" --ca enclave-ca \
    --config "$EDGE2/hoike.toml" > "$WORK/import2.log" 2>&1 \
    || { cat "$WORK/import2.log"; fail "offline import of the first generation"; }
pass "edge holds the first generation"

step "Signer: one more revocation, and only the delta is carried"
revoke2 2001
gencrl2
"$HOIKE_BIN" sign --config "$SIGNER2/hoike.toml" --ca enclave-ca \
    --delta-out "$SIGNER2/generation-2.delta.ahu" > "$WORK/sign2-second.log" 2>&1 \
    || { cat "$WORK/sign2-second.log"; fail "second signing pass"; }
KEPT=$(sed -n 's/.* signed, \([0-9]*\) kept.*/\1/p' "$WORK/sign2-second.log")
[[ "${KEPT:-0}" -gt $((REVOKED / 2)) ]] \
    || { cat "$WORK/sign2-second.log"; fail "the second pass kept ${KEPT:-no} responses; it signed the CA again"; }
DELTA_BYTES=$(wc -c < "$SIGNER2/generation-2.delta.ahu" | tr -d ' ')
NEXT_BYTES=$(wc -c < "$SIGNER2/bundles/enclave-ca.ahu" | tr -d ' ')
[[ "$DELTA_BYTES" -lt $((NEXT_BYTES / 2)) ]] \
    || fail "the delta ($DELTA_BYTES bytes) is not under half the bundle ($NEXT_BYTES bytes)"
# The same delta from the two bundles alone, with no key and no state: what
# a transfer station holding both files can do.
"$AHU_BIN" delta "$SIGNER2/generation-1.ahu" "$SIGNER2/bundles/enclave-ca.ahu" \
    -o "$WORK/station.delta.ahu" > "$WORK/ahu-delta.log" 2>&1 \
    || { cat "$WORK/ahu-delta.log"; fail "ahu delta"; }
cmp -s "$WORK/station.delta.ahu" "$SIGNER2/generation-2.delta.ahu" \
    || fail "ahu delta and hoike sign --delta-out built different deltas"
cp "$SIGNER2/generation-2.delta.ahu" "$TRANSFER2/"
pass "$KEPT responses kept; delta $DELTA_BYTES bytes against a bundle of $NEXT_BYTES"

# Both passes are in the signer's audit file, on one chain.
"$HOIKE_BIN" audit verify "$SIGNER2/audit.jsonl" > "$WORK/audit-verify.log" 2>&1 \
    || { cat "$WORK/audit-verify.log"; fail "the signer's audit file does not verify"; }
PASSES=$(grep -c '"event":"signer_generation"' "$SIGNER2/audit.jsonl" || true)
[[ "$PASSES" -eq 2 ]] \
    || fail "the signer's audit file records $PASSES signing passes, not 2"
pass "both passes are in the signer's audit file: $(grep -m1 '^head:' "$WORK/audit-verify.log")"

step "Edge: installing the delta offline"
"$HOIKE_BIN" import --bundle "$TRANSFER2/generation-2.delta.ahu" --ca enclave-ca \
    --config "$EDGE2/hoike.toml" > "$WORK/import-delta.log" 2>&1 \
    || { cat "$WORK/import-delta.log"; fail "offline import of the delta"; }
grep -q "Applying the delta" "$WORK/import-delta.log" \
    || { cat "$WORK/import-delta.log"; fail "the import did not treat the file as a delta"; }
grep -q "seal authenticated against configured trust policy" "$WORK/import-delta.log" \
    || { cat "$WORK/import-delta.log"; fail "the rebuilt bundle was not authenticated against the pin"; }
# The test's own check, not something an enclave could do: what the edge
# rebuilt is the file the signer holds.
cmp -s "$EDGE2/bundles/enclave-ca.ahu" "$SIGNER2/bundles/enclave-ca.ahu" \
    || fail "the edge's rebuilt bundle differs from the signer's"
pass "rebuilt the signer's bundle byte for byte and admitted it under the pinned seal"

# Offered again, the delta is recognized as already applied; offered to the
# first edge, which holds another generation of this CA, it is turned away.
"$HOIKE_BIN" import --bundle "$TRANSFER2/generation-2.delta.ahu" --ca enclave-ca \
    --config "$EDGE2/hoike.toml" > "$WORK/import-delta-again.log" 2>&1 \
    || { cat "$WORK/import-delta-again.log"; fail "re-importing an applied delta failed"; }
grep -q "Nothing to do" "$WORK/import-delta-again.log" \
    || { cat "$WORK/import-delta-again.log"; fail "an applied delta was not recognized"; }
kill "$SERVE_PID" 2>/dev/null || true
wait "$SERVE_PID" 2>/dev/null || true
SERVE_PID=""
if "$HOIKE_BIN" import --bundle "$TRANSFER2/generation-2.delta.ahu" --ca enclave-ca \
        --config "$EDGE/hoike.toml" > "$WORK/delta-other-base.log" 2>&1; then
    cat "$WORK/delta-other-base.log"
    fail "a delta was installed on a generation it does not apply to"
fi
cmp -s "$EDGE/bundles/enclave-ca.ahu" "$TRANSFER/enclave-epoch1.ahu" \
    || fail "a refused delta changed the bundle it was offered to"
pass "an applied delta is a no-op; one for another generation is refused and changes nothing"

step "Edge: serving the generation the delta carried"
"$HOIKE_BIN" serve --config "$EDGE2/hoike.toml" > "$WORK/serve2.log" 2>&1 &
SERVE_PID=$!
query2() {
    "$HOIKE_BIN" query --url "http://127.0.0.1:$PORT2" --issuer "$TRANSFER/ca-cert.pem" "$@"
}
for _ in $(seq 1 40); do
    if query2 --serial 1001 >/dev/null 2>&1; then
        break
    fi
    sleep 0.25
done
kill -0 "$SERVE_PID" 2>/dev/null || { cat "$WORK/serve2.log"; fail "the second edge exited at startup"; }
query2 --serial 2001 > "$WORK/q-new.log" 2>&1 || true
grep -q "Status: REVOKED" "$WORK/q-new.log" \
    || { cat "$WORK/q-new.log"; fail "serial 2001 not REVOKED after the delta"; }
pass "serial 2001 → REVOKED (carried by the delta)"
query2 --serial 10F0 > "$WORK/q-kept.log" 2>&1 || true
grep -q "Status: REVOKED" "$WORK/q-kept.log" \
    || { cat "$WORK/q-kept.log"; fail "serial 10F0 lost its status"; }
pass "serial 10F0 → REVOKED (a response kept from the first generation)"

step "No signing key material reached the enclave"
# grep's own status, not a pipeline's: 0 is a file with a key in it, 1 is
# none, and anything else is a search that did not look everywhere. (An
# empty alternative, "(EC |)", is such an error to BSD grep: with its
# message discarded, this step used to pass on macOS without searching.)
SCAN=0
LEAKED=$(grep -rlE -- "-----BEGIN ([A-Z]+ )*PRIVATE KEY-----" \
    "$EDGE" "$TRANSFER" "$EDGE2" "$TRANSFER2" 2>&1) || SCAN=$?
case "$SCAN" in
    1) ;;
    0) printf '%s\n' "$LEAKED"; fail "private key material found on the enclave side" ;;
    *) printf '%s\n' "$LEAKED"; fail "the enclave directories could not be searched for key material" ;;
esac
pass "edge and transfer directories hold no private keys"

printf '\nEnclave smoke test passed. Work directory: %s\n' "$WORK"
