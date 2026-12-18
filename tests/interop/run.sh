#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-3.0-or-later
#
# Client interoperability run: real OCSP clients against a running hoike.
#
#   tests/interop/run.sh [WORKDIR]
#
# For each scenario it builds a fresh PKI, starts hoike, and asks every client
# about three certificates — one good, one revoked, one the responder has never
# heard of. A client reports a status only after it has verified the response
# itself. Results go to WORKDIR/results.tsv and are compared with what each
# scenario should produce; differences listed in known-differences.tsv are
# reported and tolerated, anything else fails the run — including a listed
# difference that no longer happens. In a `nonce_policy = "live"` scenario the
# run also counts the answers that were signed on demand and fails if that is
# not one per nonce-sending client.
#
# Environment:
#   HOIKE_BIN              the hoike binary (default: target/release/hoike)
#   HOIKE_INTEROP_CLIENTS  space-separated client families to run
#                          (default: every family whose tools are installed)
#   HOIKE_REQUIRE_INTEROP  if set, a missing client is a failure, not a skip
#   HOIKE_INTEROP_REPORT   write the Markdown matrix to this path
set -uo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO="$(cd "$HERE/../.." && pwd)"
HOIKE_BIN="${HOIKE_BIN:-$REPO/target/release/hoike}"
WORK="${1:-$(mktemp -d)}"
BASE_PORT="${BASE_PORT:-12710}"
RESULTS="$WORK/results.tsv"
mkdir -p "$WORK"; : > "$RESULTS"

[[ -x "$HOIKE_BIN" ]] || { echo "missing binary: $HOIKE_BIN" >&2; exit 2; }

SERVE_PID=""
stop() { [[ -n "$SERVE_PID" ]] && kill "$SERVE_PID" 2>/dev/null; wait 2>/dev/null; SERVE_PID=""; }
trap stop EXIT INT TERM

# ── Clients ──────────────────────────────────────────────────────────────────
# family : required tools. Each client line is "id|command prefix"; the runner
# appends CA.pem CERT.pem URL.
have() { command -v "$1" >/dev/null 2>&1; }
FAMILIES=()
SKIPPED=()
want() { [[ -z "${HOIKE_INTEROP_CLIENTS:-}" ]] || [[ " $HOIKE_INTEROP_CLIENTS " == *" $1 "* ]]; }
family() { # family NAME TOOL...
    local name="$1"; shift
    want "$name" || return 0
    for tool in "$@"; do
        if ! have "$tool"; then SKIPPED+=("$name (no $tool)"); return 0; fi
    done
    FAMILIES+=("$name")
}
family openssl openssl curl
family nss certutil ocspclnt
family go go
family java java
family python python3
if have python3 && ! python3 -c 'import cryptography' 2>/dev/null; then
    FAMILIES=("${FAMILIES[@]/python}"); SKIPPED+=("python (no cryptography package)")
fi

CLIENTS=()
for fam in "${FAMILIES[@]}"; do
    case "$fam" in
        openssl) CLIENTS+=("openssl-sha1|$HERE/clients/openssl.sh sha1"
                           "openssl-sha256|$HERE/clients/openssl.sh sha256"
                           "openssl-nonce|$HERE/clients/openssl.sh nonce"
                           "openssl-get|$HERE/clients/openssl.sh get") ;;
        nss)     CLIENTS+=("nss|$HERE/clients/nss.sh") ;;
        go)      (cd "$HERE/clients/go" && go build -o "$WORK/ocspcheck" .) \
                     || { echo "go client failed to build" >&2; exit 2; }
                 CLIENTS+=("go-sha1|$WORK/ocspcheck"
                           "go-sha256|$WORK/ocspcheck -sha256"
                           "go-get|$WORK/ocspcheck -get") ;;
        java)    mkdir -p "$WORK/java"
                 JAVA_TOOL_OPTIONS= javac -d "$WORK/java" "$HERE/clients/java/OcspCheck.java" \
                     || { echo "java client failed to build" >&2; exit 2; }
                 CLIENTS+=("java|env JAVA_TOOL_OPTIONS= java -cp $WORK/java OcspCheck"
                           "java-nonce|env JAVA_TOOL_OPTIONS= java -Djdk.security.certpath.ocspNonce=true -cp $WORK/java OcspCheck") ;;
        python)  CLIENTS+=("python|python3 $HERE/clients/pyca.py"
                           "python-iterate|python3 $HERE/clients/pyca.py --iterate") ;;
    esac
done
if [[ ${#SKIPPED[@]} -gt 0 ]]; then
    printf 'SKIPPED client: %s\n' "${SKIPPED[@]}"
    [[ -n "${HOIKE_REQUIRE_INTEROP:-}" ]] && { echo "HOIKE_REQUIRE_INTEROP is set: a skipped client is a failure" >&2; exit 1; }
fi
[[ ${#CLIENTS[@]} -gt 0 ]] || { echo "no clients available" >&2; exit 2; }

# ── Scenarios ────────────────────────────────────────────────────────────────
# name | key type | sig_alg | signer | CertID mode | nonce policy
#   signer "direct":    the CA key signs responses; `hoike sign` output served
#                       by an edge. Good, revoked and absent are all answerable.
#   signer "delegated": a combined node signs with a delegated responder
#                       certificate from a CRL source. A CRL lists revocations
#                       only, so "good" is correctly answered `unauthorized`.
SCENARIOS=(
    "ec-direct|ec|ecdsa-p256|direct|dual|ignore"
    "ec-direct-sha256-certid|ec|ecdsa-p256|direct|sha256|ignore"
    "rsa-direct|rsa|rsa-pkcs1-sha256|direct|dual|ignore"
    "rsa-pss-direct|rsa|rsa-pss-sha256|direct|dual|ignore"
    "ec-delegated|ec|ecdsa-p256|delegated|dual|ignore"
    "rsa-delegated|rsa|rsa-pkcs1-sha256|delegated|dual|ignore"
    "ec-delegated-live-nonce|ec|ecdsa-p256|delegated|dual|live"
)

wait_ready() { # wait_ready URL
    for _ in $(seq 1 80); do
        kill -0 "$SERVE_PID" 2>/dev/null || return 1
        curl -s -o /dev/null "$1/" && return 0
        sleep 0.25
    done
    return 1
}

port="$BASE_PORT"
for scenario in "${SCENARIOS[@]}"; do
    IFS='|' read -r name keytype sigalg signer certid nonce <<<"$scenario"
    port=$((port + 1)); url="http://127.0.0.1:$port"
    dir="$WORK/$name"
    echo "== $name ($sigalg, $signer signer, CertID $certid, nonce $nonce)"
    "$HERE/fixture.sh" "$dir" "$keytype" "$port" || { echo "fixture failed" >&2; exit 2; }
    mkdir -p "$dir/bundles" "$dir/state"

    if [[ "$signer" == direct ]]; then
        "$HOIKE_BIN" sign --ca interop --crl "$dir/crl.pem" --issuer "$dir/ca.der" \
            --good-serials "$dir/good-serials.txt" --sig-alg "$sigalg" --certid-compat "$certid" \
            --signing-key "$dir/ca.key.p8" --seal-key "$dir/seal.key.p8" --seal-cert "$dir/seal.pem" \
            -o "$dir/bundles/interop.ahu" > "$dir/sign.log" 2>&1 \
            || { cat "$dir/sign.log"; echo "hoike sign failed" >&2; exit 2; }
        cat > "$dir/hoike.toml" <<TOML
[server]
mode = "edge"
listen = "127.0.0.1:$port"
[storage]
bundle_dir = "$dir/bundles"
state_db = "$dir/state"
seal_signer_pins = ["$dir/seal.pem"]
[[ca]]
label = "interop"
nonce_policy = "ignore"
completeness = "partial"
TOML
    else
        cat > "$dir/hoike.toml" <<TOML
[server]
mode = "combined"
listen = "127.0.0.1:$port"
[storage]
bundle_dir = "$dir/bundles"
state_db = "$dir/state"
seal_signer_pins = ["$dir/seal.pem"]
[[ca]]
label = "interop"
nonce_policy = "$nonce"
completeness = "partial"
certid_compat = "$certid"
sig_alg = "$sigalg"
batch_interval = 3600
validity_secs = 86400
responder_cert = "$dir/responder.pem"
seal_key = "$dir/seal.key.p8"
seal_cert = "$dir/seal.pem"
[ca.signing_key]
type = "file"
path = "$dir/responder.key.p8"
[ca.source]
type = "crl"
path = "$dir/crl.pem"
issuer_cert = "$dir/ca.pem"
TOML
    fi
    "$HOIKE_BIN" init-state --config "$dir/hoike.toml" > "$dir/init.log" 2>&1 \
        || { cat "$dir/init.log"; echo "init-state failed" >&2; exit 2; }
    # The request handler logs each live-signed answer at debug level; the
    # live scenario counts them below.
    RUST_LOG="${RUST_LOG:-info},hoike_server::handlers=debug" \
        "$HOIKE_BIN" serve --config "$dir/hoike.toml" > "$dir/serve.log" 2>&1 &
    SERVE_PID=$!
    wait_ready "$url" || { cat "$dir/serve.log"; echo "hoike did not start for $name" >&2; exit 2; }

    for client in "${CLIENTS[@]}"; do
        id="${client%%|*}"; cmd="${client#*|}"
        for case in good revoked absent; do
            # shellcheck disable=SC2086
            observed="$(timeout 60 $cmd "$dir/ca.pem" "$dir/$case.pem" "$url" 2>/dev/null | tail -1)"
            [[ -n "$observed" ]] || observed="error: no output"
            printf '%s\t%s\t%s\t%s\n' "$name" "$id" "$case" "$observed" >> "$RESULTS"
        done
    done

    # A node with `nonce_policy = "live"` signs on demand only for a request
    # that carries a nonce and names a certificate its bundle holds. Every
    # other request gets the pre-signed answer or an unsigned error, exactly
    # as on a node without a live signer. So in the live scenario the answers
    # that exercised live signing are: one per nonce-sending client (the
    # `*-nonce` rows), for the revoked certificate. Count them, so the matrix
    # cannot be read as more live coverage than was measured.
    if [[ "$nonce" == live ]]; then
        expected_live=0
        for client in "${CLIENTS[@]}"; do
            [[ "${client%%|*}" == *-nonce ]] && expected_live=$((expected_live + 1))
        done
        observed_live="$(grep -c 'signed live response with nonce' "$dir/serve.log" || true)"
        echo "   live-signed answers: $observed_live (expected $expected_live: the revoked certificate, once per nonce-sending client)"
        if [[ "$observed_live" != "$expected_live" ]]; then
            echo "$name: live-signed answer count differs from the nonce-sending clients" >&2
            stop; exit 1
        fi
    fi
    stop
done

# Client versions, for the published matrix.
{
    for fam in "${FAMILIES[@]}"; do
        case "$fam" in
            openssl) printf 'OpenSSL\t%s\n' "$(openssl version | cut -d' ' -f2)" ;;
            nss)     printf 'NSS (`ocspclnt`)\t%s\n' "$(dpkg-query -W -f='${Version}' libnss3-tools 2>/dev/null \
                         || rpm -q --qf '%{VERSION}' nss-tools 2>/dev/null || echo unknown)" ;;
            go)      printf 'Go\t%s\n' "$(cd "$HERE/clients/go" && printf '%s, golang.org/x/crypto %s' \
                         "$(go env GOVERSION | sed 's/^go//')" "$(go list -m -f '{{.Version}}' golang.org/x/crypto)")" ;;
            java)    printf 'Java (`PKIXRevocationChecker`)\t%s\n' \
                         "$(java -version 2>&1 | sed -n 's/.* version "\(.*\)".*/\1/p' | head -1)" ;;
            python)  printf 'Python `cryptography`\t%s\n' \
                         "$(python3 -c 'import cryptography; print(cryptography.__version__)')" ;;
        esac
    done
} > "$WORK/versions.tsv"

python3 "$HERE/report.py" "$RESULTS" "$HERE/known-differences.tsv" \
    ${HOIKE_INTEROP_REPORT:+--markdown "$HOIKE_INTEROP_REPORT" --versions "$WORK/versions.tsv"}
