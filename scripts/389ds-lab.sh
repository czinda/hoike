#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-3.0-or-later
#
# 389 Directory Server instances for testing the dogtag-sync change feeds
# against a real directory.
#
#   scripts/389ds-lab.sh up   WORKDIR   # start; writes WORKDIR/env
#   scripts/389ds-lab.sh down WORKDIR   # stop and remove
#
# Starts, with Docker:
#   main   retro changelog and content synchronization (RFC 4533) plugins on
#   plain  neither plugin: what most 389 DS installations look like
# Each has the suffix o=pki-lab-CA, the part of Dogtag's schema that
# certificate records use, and a bind user that can only read.
#
# There is no Dogtag CA here. The tests write certificate records themselves,
# in the form Dogtag's record mappers produce; see docs/qualification/389ds.md
# for what that does and does not show.
#
# `source WORKDIR/env` exports what crates/hoike-sign/tests/dogtag_live.rs reads.
#
#   DS_IMAGE   default docker.io/389ds/dirsrv:3.1
#   BASE_PORT  default 15500 (uses BASE_PORT+1 … +3)
#   DS_HOST    default localhost: the containers' host name, which the server
#              puts in its certificate, and the host in the URLs written to
#              WORKDIR/env. It must resolve to this machine's loopback.
set -euo pipefail

cmd="${1:?up or down}"
WORK="$(mkdir -p "${2:?work directory}" && cd "$2" && pwd)"
DS_IMAGE="${DS_IMAGE:-docker.io/389ds/dirsrv:3.1}"
BASE_PORT="${BASE_PORT:-15500}"
DS_HOST="${DS_HOST:-localhost}"
MAIN="hoike-389ds-lab-main"
PLAIN="hoike-389ds-lab-plain"
SUFFIX="o=pki-lab-CA"
DM_PW="hoike-lab-dm"
READER_DN="uid=hoike-sync,ou=people,$SUFFIX"
READER_PW="hoike-lab-reader"
# The same rights, with the per-user search size limit lifted (nsSizeLimit).
UNLIMITED_DN="uid=hoike-sync-unlimited,ou=people,$SUFFIX"
# `localhost` resolves to ::1 first on some hosts; publish on both loopbacks
# where the host has IPv6.
V6=""; if [[ -e /proc/net/if_inet6 ]] && grep -q ' lo$' /proc/net/if_inet6; then V6=1; fi

down() { docker rm -f "$MAIN" "$PLAIN" >/dev/null 2>&1 || true; }
if [[ "$cmd" == down ]]; then down; exit 0; fi
[[ "$cmd" == up ]] || { echo "usage: $0 up|down WORKDIR" >&2; exit 2; }
down

p() { echo $((BASE_PORT + $1)); }
publish() { # publish HOSTPORT CONTAINERPORT
    printf -- '-p 127.0.0.1:%s:%s ' "$1" "$2"
    if [[ -n "$V6" ]]; then printf -- '-p [::1]:%s:%s ' "$1" "$2"; fi
}
# The server makes its own CA and a certificate naming its host name at first
# start, so the host name is the one the tests connect to.
# shellcheck disable=SC2046
docker run -d --name "$MAIN" --hostname "$DS_HOST" -e DS_DM_PASSWORD="$DM_PW" \
    $(publish "$(p 1)" 3389) $(publish "$(p 2)" 3636) "$DS_IMAGE" >/dev/null
# shellcheck disable=SC2046
docker run -d --name "$PLAIN" --hostname "$DS_HOST" -e DS_DM_PASSWORD="$DM_PW" \
    $(publish "$(p 3)" 3389) "$DS_IMAGE" >/dev/null

in_ds() { local name="$1"; shift; docker exec -i "$name" "$@"; }
# The older images carry no ldapsearch or ldapmodify, but every image has the
# Python LDAP module its own tools are written in.
vendor_version() { # vendor_version NAME [BIND_DN PASSWORD]
    in_ds "$1" python3 -c '
import sys, ldap
c = ldap.initialize("ldap://localhost:3389")
if len(sys.argv) > 1:
    c.simple_bind_s(sys.argv[1], sys.argv[2])
r = c.search_s("", ldap.SCOPE_BASE, "(objectClass=*)", ["vendorVersion"])
print(r[0][1]["vendorVersion"][0].decode())
' "${@:2}" 2>/dev/null
}
wait_for() { # wait until the server answers an anonymous root DSE search
    local name="$1"
    for _ in $(seq 1 120); do
        if vendor_version "$name" | grep -q .; then return 0; fi
        docker inspect -f '{{.State.Running}}' "$name" 2>/dev/null | grep -q true \
            || { docker logs "$name" 2>&1 | tail -20; echo "$name exited" >&2; exit 2; }
        sleep 1
    done
    docker logs "$name" 2>&1 | tail -20; echo "$name did not become ready" >&2; exit 2
}
# The container sets the Directory Manager password after the server is
# already answering, so wait for a bind, not only for the port.
wait_for_bind() {
    local name="$1"
    for _ in $(seq 1 120); do
        if vendor_version "$name" "cn=Directory Manager" "$DM_PW" | grep -q .; then return 0; fi
        sleep 1
    done
    echo "$name: Directory Manager bind did not succeed" >&2; exit 2
}
# Apply LDIF from stdin as Directory Manager. Understands what this script
# writes: `changetype: add`, and `changetype: modify` with `add:` blocks.
modify() { # modify NAME  (LDIF on stdin)
    in_ds "$1" python3 -c '
import sys, ldap
c = ldap.initialize("ldap://localhost:3389")
c.simple_bind_s("cn=Directory Manager", sys.argv[1])
for record in sys.stdin.read().strip().split("\n\n"):
    lines = [l.split(": ", 1) for l in record.splitlines() if l.strip() and l.strip() != "-"]
    dn, kind, body = lines[0][1], lines[1][1], lines[2:]
    if kind == "add":
        attrs = {}
        for name, value in body:
            attrs.setdefault(name, []).append(value.encode())
        c.add_s(dn, list(attrs.items()))
    else:
        mods = [(ldap.MOD_ADD, name, [value.encode()]) for name, value in body if name != "add"]
        c.modify_s(dn, mods)
' "$DM_PW" || { echo "directory update failed on $1" >&2; exit 2; }
}

for n in "$MAIN" "$PLAIN"; do wait_for "$n"; wait_for_bind "$n"; done

in_ds "$MAIN" dsconf localhost plugin retro-changelog enable >/dev/null
# Content synchronization finds changed entries by the unique id recorded in
# the changelog, which the changelog records only when told to. Without this
# the server answers an incremental sync with no entries at all.
in_ds "$MAIN" dsconf localhost plugin retro-changelog set --attribute nsuniqueid:targetUniqueId >/dev/null
in_ds "$MAIN" dsconf localhost plugin contentsync enable >/dev/null
docker restart "$MAIN" >/dev/null     # plugins load at start
wait_for "$MAIN"; wait_for_bind "$MAIN"

for n in "$MAIN" "$PLAIN"; do
    in_ds "$n" dsconf localhost backend create --suffix "$SUFFIX" --be-name pkilab >/dev/null
    # The attributes and the object class of a Dogtag certificate record,
    # as Dogtag's schema declares them: all directory strings, `cn` required.
    modify "$n" <<LDIF
dn: cn=schema
changetype: modify
add: attributeTypes
attributeTypes: ( serialno-oid NAME 'serialno' DESC 'lab: Dogtag certificate record' SYNTAX 1.3.6.1.4.1.1466.115.121.1.15 X-ORIGIN 'hoike lab' )
attributeTypes: ( certStatus-oid NAME 'certStatus' DESC 'lab: Dogtag certificate record' SYNTAX 1.3.6.1.4.1.1466.115.121.1.15 X-ORIGIN 'hoike lab' )
attributeTypes: ( revInfo-oid NAME 'revInfo' DESC 'lab: Dogtag certificate record' SYNTAX 1.3.6.1.4.1.1466.115.121.1.15 X-ORIGIN 'hoike lab' )
attributeTypes: ( revokedOn-oid NAME 'revokedOn' DESC 'lab: Dogtag certificate record' SYNTAX 1.3.6.1.4.1.1466.115.121.1.15 X-ORIGIN 'hoike lab' )
attributeTypes: ( revokedBy-oid NAME 'revokedBy' DESC 'lab: Dogtag certificate record' SYNTAX 1.3.6.1.4.1.1466.115.121.1.15 X-ORIGIN 'hoike lab' )
attributeTypes: ( notBefore-oid NAME 'notBefore' DESC 'lab: Dogtag certificate record' SYNTAX 1.3.6.1.4.1.1466.115.121.1.15 X-ORIGIN 'hoike lab' )
attributeTypes: ( notAfter-oid NAME 'notAfter' DESC 'lab: Dogtag certificate record' SYNTAX 1.3.6.1.4.1.1466.115.121.1.15 X-ORIGIN 'hoike lab' )
attributeTypes: ( dateOfCreate-oid NAME 'dateOfCreate' DESC 'lab: Dogtag certificate record' SYNTAX 1.3.6.1.4.1.1466.115.121.1.15 X-ORIGIN 'hoike lab' )
attributeTypes: ( dateOfModify-oid NAME 'dateOfModify' DESC 'lab: Dogtag certificate record' SYNTAX 1.3.6.1.4.1.1466.115.121.1.15 X-ORIGIN 'hoike lab' )
attributeTypes: ( subjectName-oid NAME 'subjectName' DESC 'lab: Dogtag certificate record' SYNTAX 1.3.6.1.4.1.1466.115.121.1.15 X-ORIGIN 'hoike lab' )
-
add: objectClasses
objectClasses: ( certificateRecord-oid NAME 'certificateRecord' DESC 'lab: Dogtag certificate record' SUP top STRUCTURAL MUST cn MAY ( serialno \$ dateOfCreate \$ dateOfModify \$ certStatus \$ revInfo \$ revokedOn \$ revokedBy \$ notBefore \$ notAfter \$ subjectName ) X-ORIGIN 'hoike lab' )
LDIF
    modify "$n" <<LDIF
dn: $SUFFIX
changetype: add
objectClass: top
objectClass: organization
o: pki-lab-CA
aci: (targetattr="*")(version 3.0; acl "hoike lab: sync user reads"; allow (read,search,compare) userdn="ldap:///$READER_DN || ldap:///$UNLIMITED_DN";)

dn: ou=people,$SUFFIX
changetype: add
objectClass: top
objectClass: organizationalUnit
ou: people

dn: $READER_DN
changetype: add
objectClass: top
objectClass: person
objectClass: organizationalPerson
objectClass: inetOrgPerson
uid: hoike-sync
cn: hoike sync
sn: sync
userPassword: $READER_PW

dn: $UNLIMITED_DN
changetype: add
objectClass: top
objectClass: person
objectClass: organizationalPerson
objectClass: inetOrgPerson
uid: hoike-sync-unlimited
cn: hoike sync unlimited
sn: sync
userPassword: $READER_PW
nsSizeLimit: -1

dn: ou=ca,$SUFFIX
changetype: add
objectClass: top
objectClass: organizationalUnit
ou: ca
LDIF
done
# The retro changelog is its own suffix with its own access control.
modify "$MAIN" <<LDIF
dn: cn=changelog
changetype: modify
add: aci
aci: (targetattr="*")(version 3.0; acl "hoike lab: sync user reads the changelog"; allow (read,search,compare) userdn="ldap:///$READER_DN || ldap:///$UNLIMITED_DN";)
LDIF

docker cp "$MAIN:/data/config/Self-Signed-CA.pem" "$WORK/ca.pem" >/dev/null
chmod 644 "$WORK/ca.pem"
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 7 \
    -keyout /dev/null -out "$WORK/other-ca.pem" -subj "/CN=an unrelated CA" \
    -addext "basicConstraints=critical,CA:TRUE" >/dev/null 2>&1

version="$(vendor_version "$MAIN")"
cat > "$WORK/env" <<ENV
export HOIKE_TEST_LDAP_URL="ldap://$DS_HOST:$(p 1)"
export HOIKE_TEST_LDAPS_URL="ldaps://$DS_HOST:$(p 2)"
export HOIKE_TEST_LDAP_PLAIN_URL="ldap://$DS_HOST:$(p 3)"
export HOIKE_TEST_LDAP_SUFFIX="$SUFFIX"
export HOIKE_TEST_LDAP_ADMIN_DN="cn=Directory Manager"
export HOIKE_TEST_LDAP_ADMIN_PW="$DM_PW"
export HOIKE_TEST_LDAP_READER_DN="$READER_DN"
export HOIKE_TEST_LDAP_READER_PW="$READER_PW"
export HOIKE_TEST_LDAP_UNLIMITED_READER_DN="$UNLIMITED_DN"
export HOIKE_TEST_LDAP_CA="$WORK/ca.pem"
export HOIKE_TEST_LDAP_OTHER_CA="$WORK/other-ca.pem"
export HOIKE_TEST_LDAP_CONTAINER="$MAIN"
ENV
echo "lab is up ($version); source $WORK/env"
