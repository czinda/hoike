#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-3.0-or-later
#
# Generate the key material and CRL the compose reference needs. Everything
# lands in deploy/compose/material/, which is gitignored — a committed seal
# certificate would carry a fixed expiry window and eventually fail admission
# closed, and a committed private key is a committed private key.
#
#   ./make-material.sh [OUTDIR]
#
# What it makes:
#   ca-cert.pem    the issuing CA (also the CRL signer)
#   crl.pem        a CRL revoking serial 0A, fresh today
#   ocsp-key.p8    the OCSP signing key    (signer only)
#   seal-key.p8    the bundle seal key     (signer only; distinct by rule)
#   seal-cert.pem  the seal certificate    (pinned by the edges)
#   cert-01.pem    a good end-entity certificate, for `hoike query --cert`
#   cert-0A.pem    the revoked one

set -euo pipefail

OUT="${1:-$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/material}"
mkdir -p "$OUT"
cd "$OUT"

echo "Generating compose material in $OUT"

# ── Issuing CA ──────────────────────────────────────────────────────
if [[ ! -f ca-key.pem ]]; then
    openssl ecparam -genkey -name prime256v1 -noout -out ca-key.pem 2>/dev/null
    openssl req -new -x509 -key ca-key.pem -out ca-cert.pem -days 3650 \
        -subj "/CN=hoike Compose CA/O=hoike Reference/C=US" \
        -addext "basicConstraints=critical,CA:TRUE" \
        -addext "keyUsage=critical,keyCertSign,cRLSign" 2>/dev/null
    echo "  ca-cert.pem"
fi

for serial in 01 0A; do
    [[ -f "cert-$serial.pem" ]] && continue
    openssl ecparam -genkey -name prime256v1 -noout -out "cert-$serial-key.pem" 2>/dev/null
    openssl req -new -key "cert-$serial-key.pem" -out "cert-$serial.csr" \
        -subj "/CN=compose-$serial.example/O=hoike Reference/C=US" 2>/dev/null
    openssl x509 -req -in "cert-$serial.csr" -CA ca-cert.pem -CAkey ca-key.pem \
        -set_serial "0x$serial" -days 365 -out "cert-$serial.pem" 2>/dev/null
    rm -f "cert-$serial.csr"
    echo "  cert-$serial.pem"
done

# ── Signer keys ─────────────────────────────────────────────────────
# Two keys, not one. hoike refuses a seal key whose public key equals the
# OCSP signing key even under a different file name: they have different
# lifetimes and different blast radii.
for name in ocsp seal; do
    [[ -f "$name-key.p8" ]] && continue
    openssl ecparam -genkey -name prime256v1 -noout -out "$name-sec1.pem" 2>/dev/null
    openssl pkcs8 -topk8 -nocrypt -in "$name-sec1.pem" -out "$name-key.p8"
    rm -f "$name-sec1.pem"
    echo "  $name-key.p8"
done

# The seal certificate stays inside the supported seal profile: only
# subjectKeyIdentifier, keyUsage=digitalSignature and basicConstraints=CA:FALSE.
# A 90-day window, regenerated rather than committed.
if [[ ! -f seal-cert.pem ]]; then
    openssl req -new -x509 -key seal-key.p8 -out seal-cert.pem -days 90 \
        -subj "/CN=hoike Compose Seal Signer/O=hoike Reference/C=US" \
        -addext "keyUsage=critical,digitalSignature" \
        -addext "basicConstraints=critical,CA:FALSE" 2>/dev/null
    echo "  seal-cert.pem"
fi

# ── CRL ─────────────────────────────────────────────────────────────
# Always regenerated: a stale thisUpdate makes the signer refuse to produce
# ("generated response would already be expired"), which is correct and
# confusing the first time you meet it.
touch crl-index.txt
[[ -f crl-serial.txt ]] || echo 01 > crl-serial.txt
cat > crl.cnf <<EOF
[ ca ]
default_ca = CA_default
[ CA_default ]
database = $OUT/crl-index.txt
crlnumber = $OUT/crl-serial.txt
default_md = sha256
default_crl_days = 7
certificate = $OUT/ca-cert.pem
private_key = $OUT/ca-key.pem
[ crl_ext ]
authorityKeyIdentifier=keyid:always
EOF
openssl ca -config crl.cnf -revoke cert-0A.pem -crl_reason keyCompromise 2>/dev/null || true
openssl ca -config crl.cnf -gencrl -out crl.pem -crlexts crl_ext 2>/dev/null
rm -f crl.cnf
echo "  crl.pem (revokes 0A, nextUpdate in 7 days)"

echo
echo "Material ready. The CA key is in $OUT/ca-key.pem — the compose signer"
echo "does not mount it, and nothing should: it signs certificates, not"
echo "responses."
