#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-3.0-or-later
#
# A signer whose only revocation source is a CRL in an LDAP directory, run
# through the hoike binary against the 389 DS lab.
#
#   scripts/389ds-lab.sh up LAB && source LAB/env
#   scripts/crl-ldap-lab.sh HOIKE_BINARY AHU_BINARY WORKDIR
#
# hoike must be built with the dogtag-sync feature. Needs openssl and docker
# (the directory is written from inside the lab's container).
#
# What it shows, each step through `hoike serve` in signer mode:
#   1. the CRL is read over LDAPS as a read-only user and a generation signed;
#   2. a newer CRL in the directory reaches the next generation;
#   3. with the directory stopped, the signer signs from the CRL it kept;
#   4. an older CRL put back in the directory is refused and nothing is
#      un-revoked.
# The CA here is OpenSSL's, not Dogtag: the CRLs are real, their publication
# to the directory is this script's.
set -euo pipefail

HOIKE="$(cd "$(dirname "${1:?hoike binary}")" && pwd)/$(basename "$1")"
AHU="$(cd "$(dirname "${2:?ahu binary}")" && pwd)/$(basename "$2")"
WORK="$(mkdir -p "${3:?work directory}" && cd "$3" && pwd)"
: "${HOIKE_TEST_LDAPS_URL:?source the 389 DS lab env file first}"
CONTAINER="$HOIKE_TEST_LDAP_CONTAINER"
SUFFIX="$HOIKE_TEST_LDAP_SUFFIX"
PARENT="ou=crl-lab-$$,$SUFFIX"
ENTRY="cn=Lab CRL CA,$PARENT"
PORT="${PORT:-25698}"

rm -rf "$WORK/pki" "$WORK/node"
mkdir -p "$WORK/pki" "$WORK/node"
cd "$WORK/pki"

p256() { openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 -out "$1" 2>/dev/null; }
p256 ca.key; p256 seal.key; p256 ocsp.key
openssl req -x509 -new -key ca.key -subj "/O=hoike lab/CN=Lab CRL CA" -days 2 -out ca.pem \
    -addext "basicConstraints=critical,CA:TRUE" -addext "keyUsage=critical,keyCertSign,cRLSign"
openssl req -x509 -new -key seal.key -subj "/O=hoike lab/CN=Lab seal" -days 2 -out seal.pem
cat > ca.cnf <<CNF
[ca]
default_ca = lab
[lab]
database = $WORK/pki/index.txt
crlnumber = $WORK/pki/crlnumber
default_md = sha256
CNF
echo 01 > crlnumber
: > index.txt
revoke() { # revoke SERIAL_HEX: a line of OpenSSL's database, revoked a minute ago
    printf 'R\t350101000000Z\t%s\t%s\tunknown\t/CN=leaf %s\n' \
        "$(date -u -d '1 minute ago' +%y%m%d%H%M%SZ 2>/dev/null || date -u -v-1M +%y%m%d%H%M%SZ)" \
        "$1" "$1" >> index.txt
}
gencrl() { # gencrl OUT.der
    openssl ca -config ca.cnf -gencrl -keyfile ca.key -cert ca.pem -crlhours 2 2>/dev/null \
        | openssl crl -outform DER -out "$1"
}

directory() { # directory add|replace|delete  (CRL DER on stdin for add and replace)
    docker exec -i "$CONTAINER" python3 -c '
import sys, ldap
op, parent, entry, admin, password = sys.argv[1:6]
c = ldap.initialize("ldap://localhost:3389")
c.simple_bind_s(admin, password)
attribute = "certificateRevocationList;binary"
if op == "delete":
    for dn in (entry, parent):
        try: c.delete_s(dn)
        except ldap.NO_SUCH_OBJECT: pass
    sys.exit(0)
crl = sys.stdin.buffer.read()
if op == "add":
    ou = parent.split(",")[0].split("=")[1]
    c.add_s(parent, [("objectClass", [b"top", b"organizationalUnit"]), ("ou", [ou.encode()])])
    c.add_s(entry, [("objectClass", [b"top", b"cRLDistributionPoint"]),
                    ("cn", [b"Lab CRL CA"]), (attribute, [crl])])
else:
    c.modify_s(entry, [(ldap.MOD_REPLACE, attribute, [crl])])
' "$1" "$PARENT" "$ENTRY" "$HOIKE_TEST_LDAP_ADMIN_DN" "$HOIKE_TEST_LDAP_ADMIN_PW"
}
cleanup() { docker start "$CONTAINER" >/dev/null 2>&1 || true; sleep 2; directory delete || true; }
trap cleanup EXIT

URL="$HOIKE_TEST_LDAPS_URL/$(printf '%s' "$ENTRY" | sed 's/ /%20/g')?certificateRevocationList;binary"
cat > "$WORK/node/hoike.toml" <<TOML
[server]
mode = "signer"
listen = "127.0.0.1:$PORT"

[storage]
bundle_dir = "$WORK/node/bundles"
state_db = "$WORK/node/state"
seal_signer_pins = ["$WORK/pki/seal.pem"]

[[ca]]
label = "lab"
seal_key = "$WORK/pki/seal.key"
seal_cert = "$WORK/pki/seal.pem"

[ca.source]
type = "crl"
url = "$URL"
issuer_cert = "$WORK/pki/ca.pem"
ca_cert = "$HOIKE_TEST_LDAP_CA"
ldap_bind_dn = "$HOIKE_TEST_LDAP_READER_DN"
ldap_bind_password_env = "HOIKE_TEST_LDAP_READER_PW"

[ca.signing_key]
type = "file"
path = "$WORK/pki/ocsp.key"
TOML

# One signing pass: start the signer, wait for a generation newer than the
# one on disk, stop it. Prints the number of certificates in the bundle.
BUNDLE="$WORK/node/bundles/lab.ahu"
pass() { # pass NAME
    local log="$WORK/node/$1.log" before="" pid
    [[ -f "$BUNDLE" ]] && before="$(cksum < "$BUNDLE")"
    RUST_LOG=info "$HOIKE" serve --config "$WORK/node/hoike.toml" > "$log" 2>&1 &
    pid=$!
    for _ in $(seq 1 60); do
        if [[ -f "$BUNDLE" && "$(cksum < "$BUNDLE")" != "$before" ]]; then break; fi
        kill -0 "$pid" 2>/dev/null || break
        sleep 0.5
    done
    kill "$pid" 2>/dev/null || true; wait "$pid" 2>/dev/null || true
    if [[ ! -f "$BUNDLE" || "$(cksum < "$BUNDLE")" == "$before" ]]; then
        echo "step $1: the signer produced no new generation:" >&2; tail -20 "$log" >&2; exit 1
    fi
    # Two records per certificate: one for each CertID digest (the default).
    "$AHU" inspect "$BUNDLE" | awk '/Entry count:/ {print $3 / 2}'
}
expect() { # expect WHAT ACTUAL WANTED
    [[ "$2" == "$3" ]] || { echo "$1: got $2, wanted $3" >&2; exit 1; }
    echo "ok: $1 ($2)"
}
logged() { grep -q "$2" "$WORK/node/$1.log" || { echo "step $1: no \"$2\" in its log" >&2; exit 1; }; }

"$HOIKE" init-state --config "$WORK/node/hoike.toml" > /dev/null

revoke 0A; gencrl crl-1.der
directory add < crl-1.der

# Before the first pass there is no bundle, which `hoike check` reports as a
# failure of its own; the line about the fetch is what is read here.
"$HOIKE" check --online --config "$WORK/node/hoike.toml" > "$WORK/node/check.txt" 2>&1 || true
grep -q "Fetch:     OK — verified, 1 revoked" "$WORK/node/check.txt" \
    || { echo "hoike check --online did not verify the CRL:" >&2; cat "$WORK/node/check.txt" >&2; exit 1; }
echo "ok: hoike check --online read and verified the CRL from the directory"

expect "first generation, one certificate revoked" "$(pass first)" 1
logged first crl_fetched

revoke 0B; gencrl crl-2.der
directory replace < crl-2.der
expect "a newer CRL reaches the next generation" "$(pass newer)" 2

docker stop "$CONTAINER" >/dev/null
expect "the directory stopped: signed from the CRL kept" "$(pass down)" 2
logged down "CRL fetch failed"
docker start "$CONTAINER" >/dev/null
for _ in $(seq 1 120); do
    if directory replace < crl-1.der 2>/dev/null; then break; fi
    sleep 1
done

expect "the older CRL put back: nothing un-revoked" "$(pass replayed)" 2
logged replayed crl_fetch_replayed

echo "crl ldap lab: passed"
