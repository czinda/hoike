#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-3.0-or-later
#
# Build a fresh PKI for one interop scenario. Nothing here is committed: every
# run makes new keys and new validity windows, so no fixture can expire.
#
#   fixture.sh OUTDIR KEYTYPE PORT
#
# KEYTYPE is `ec` (P-256) or `rsa` (RSA-2048) and applies to the CA, the
# delegated responder and the end-entity certificates.
#
# Produces in OUTDIR:
#   ca.pem / ca.key.p8        issuing CA
#   good.pem                  issued, not revoked
#   revoked.pem               issued, revoked (keyCompromise)
#   absent.pem                issued by the CA but unknown to the responder
#   responder.pem / .key.p8   delegated OCSP signer (id-kp-OCSPSigning, nocheck)
#   crl.pem                   CRL revoking `revoked`
#   good-serials.txt          the serials the responder is told are good
#   seal.pem / seal.key.p8    bundle seal pair
set -euo pipefail

OUT="$1"; KEYTYPE="$2"; PORT="$3"
URL="http://127.0.0.1:$PORT"
mkdir -p "$OUT"; cd "$OUT"

genkey() { # genkey NAME
    case "$KEYTYPE" in
        ec)  openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 -out "$1.key.p8" 2>/dev/null ;;
        rsa) openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:2048 -out "$1.key.p8" 2>/dev/null ;;
        *)   echo "unknown key type $KEYTYPE" >&2; exit 2 ;;
    esac
}

genkey ca
openssl req -new -x509 -key ca.key.p8 -out ca.pem -days 30 -sha256 \
    -subj "/CN=hoike Interop CA ($KEYTYPE)/O=hoike interop/C=US" \
    -addext "basicConstraints=critical,CA:TRUE" \
    -addext "keyUsage=critical,keyCertSign,cRLSign,digitalSignature" 2>/dev/null

cat > ext.cnf <<CNF
[ ee ]
basicConstraints = critical,CA:FALSE
keyUsage = critical,digitalSignature
extendedKeyUsage = serverAuth,clientAuth
subjectKeyIdentifier = hash
authorityKeyIdentifier = keyid
authorityInfoAccess = OCSP;URI:$URL
[ responder ]
basicConstraints = critical,CA:FALSE
keyUsage = critical,digitalSignature
extendedKeyUsage = OCSPSigning
subjectKeyIdentifier = hash
authorityKeyIdentifier = keyid
noCheck = ignored
CNF

issue() { # issue NAME SERIAL SECTION
    genkey "$1"
    openssl req -new -key "$1.key.p8" -out "$1.csr" \
        -subj "/CN=$1.interop.example/O=hoike interop/C=US" 2>/dev/null
    openssl x509 -req -in "$1.csr" -CA ca.pem -CAkey ca.key.p8 -set_serial "0x$2" \
        -days 20 -sha256 -extfile ext.cnf -extensions "$3" -out "$1.pem" 2>/dev/null
    rm -f "$1.csr"
}
# Serials with the high bit set in the first octet, so DER carries a leading
# zero: the encoding every client must get right when it builds a CertID.
issue good      A1B2C3D4E5F60711 ee
issue revoked   B1B2C3D4E5F60722 ee
issue absent    C1B2C3D4E5F60733 ee
issue responder D1B2C3D4E5F60744 responder
printf 'A1B2C3D4E5F60711\n' > good-serials.txt

# Seal pair: always P-256, independent of the scenario's signing algorithm.
openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 -out seal.key.p8 2>/dev/null
openssl req -new -x509 -key seal.key.p8 -out seal.pem -days 20 \
    -subj "/CN=hoike Interop Seal/O=hoike interop/C=US" \
    -addext "keyUsage=critical,digitalSignature" \
    -addext "basicConstraints=critical,CA:FALSE" 2>/dev/null

touch index.txt; echo 01 > crlnumber
cat > crl.cnf <<CNF
[ ca ]
default_ca = CA_default
[ CA_default ]
database = $OUT/index.txt
crlnumber = $OUT/crlnumber
default_md = sha256
default_crl_days = 7
certificate = $OUT/ca.pem
private_key = $OUT/ca.key.p8
[ crl_ext ]
authorityKeyIdentifier = keyid:always
CNF
openssl ca -config crl.cnf -revoke revoked.pem -crl_reason keyCompromise 2>/dev/null
openssl ca -config crl.cnf -gencrl -out crl.pem -crlexts crl_ext 2>/dev/null
openssl x509 -in ca.pem -outform DER -out ca.der
