#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-3.0-or-later
#
# PostgreSQL and MariaDB servers for testing the SQL mirror's TLS connectors.
#
#   scripts/sql-mirror-tls-lab.sh up   WORKDIR   # start; writes WORKDIR/env
#   scripts/sql-mirror-tls-lab.sh down WORKDIR   # stop and remove
#
# Starts, per database, with Docker:
#   tls      TLS on, certificate for DNS name `localhost` only, issued by a
#            CA made here; a second user that must present a client certificate
#   plain    TLS off
#   expired  TLS on, with a server certificate that expired yesterday
# and writes the CA, an unrelated CA, and a client certificate to WORKDIR/tls.
#
# `source WORKDIR/env` exports what the `tls_live_*` tests read. Every run
# makes fresh keys and certificates; nothing here is committed.
#
#   PG_IMAGE       default postgres:17
#   MARIADB_IMAGE  default mariadb:11.4
#   BASE_PORT      default 15400 (uses BASE_PORT+1 … +6)
set -euo pipefail

cmd="${1:?up or down}"
WORK="$(mkdir -p "${2:?work directory}" && cd "$2" && pwd)"
PG_IMAGE="${PG_IMAGE:-postgres:17}"
MARIADB_IMAGE="${MARIADB_IMAGE:-mariadb:11.4}"
BASE_PORT="${BASE_PORT:-15400}"
# `localhost` resolves to ::1 first on some hosts, and the MariaDB client
# tries only the first address, so publish on both loopbacks where the host
# has IPv6.
V6=""; if [[ -e /proc/net/if_inet6 ]] && grep -q ' lo$' /proc/net/if_inet6; then V6=1; fi
NAMES=(pg-tls pg-plain pg-expired my-tls my-plain my-expired)
PREFIX="hoike-mirror-lab"

down() {
    for n in "${NAMES[@]}"; do docker rm -f "$PREFIX-$n" >/dev/null 2>&1 || true; done
}
if [[ "$cmd" == down ]]; then down; exit 0; fi
[[ "$cmd" == up ]] || { echo "usage: $0 up|down WORKDIR" >&2; exit 2; }
down

T="$WORK/tls"; rm -rf "$T"; mkdir -p "$T"
q() { "$@" >/dev/null 2>&1 || { echo "failed: $*" >&2; exit 2; }; }

# ── Certificates ────────────────────────────────────────────────────────────
ca() { # ca NAME CN
    q openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 30 \
        -keyout "$T/$1.key" -out "$T/$1.crt" -subj "/CN=$2" \
        -addext "basicConstraints=critical,CA:TRUE" -addext "keyUsage=critical,keyCertSign,cRLSign"
}
leaf() { # leaf NAME CN EXT [not_before not_after]
    q openssl req -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes \
        -keyout "$T/$1.key" -out "$T/$1.csr" -subj "/CN=$2"
    printf '%s\n' "$3" > "$T/$1.ext"
    if [[ $# -ge 5 ]]; then
        q openssl x509 -req -in "$T/$1.csr" -CA "$T/ca.crt" -CAkey "$T/ca.key" -CAcreateserial \
            -not_before "$4" -not_after "$5" -extfile "$T/$1.ext" -out "$T/$1.crt"
    else
        q openssl x509 -req -in "$T/$1.csr" -CA "$T/ca.crt" -CAkey "$T/ca.key" -CAcreateserial \
            -days 7 -extfile "$T/$1.ext" -out "$T/$1.crt"
    fi
}
ca ca "hoike mirror lab CA"
ca other-ca "an unrelated CA"
server_ext=$'subjectAltName=DNS:localhost\nextendedKeyUsage=serverAuth'
leaf server localhost "$server_ext"
# `openssl x509 -not_before` needs OpenSSL 3.4; older ones backdate with faketime-free `ca`.
if openssl x509 -help 2>&1 | grep -q -- '-not_before'; then
    leaf expired localhost "$server_ext" "$(date -u -d '-10 days' +%Y%m%d%H%M%SZ)" "$(date -u -d '-1 day' +%Y%m%d%H%M%SZ)"
else
    q openssl req -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes \
        -keyout "$T/expired.key" -out "$T/expired.csr" -subj "/CN=localhost"
    mkdir -p "$T/cadb"; : > "$T/cadb/index.txt"; echo 1000 > "$T/cadb/serial"
    cat > "$T/cadb/ca.cnf" <<CNF
[ca]
default_ca = lab
[lab]
database = $T/cadb/index.txt
serial = $T/cadb/serial
new_certs_dir = $T/cadb
default_md = sha256
policy = any
unique_subject = no
[any]
commonName = supplied
[ext]
subjectAltName = DNS:localhost
extendedKeyUsage = serverAuth
CNF
    q openssl ca -batch -config "$T/cadb/ca.cnf" -extensions ext -cert "$T/ca.crt" -keyfile "$T/ca.key" \
        -startdate "$(date -u -d '-10 days' +%y%m%d%H%M%SZ)" -enddate "$(date -u -d '-1 day' +%y%m%d%H%M%SZ)" \
        -in "$T/expired.csr" -out "$T/expired.crt"
fi
# The client certificate's CN is the database user it authenticates.
leaf client hoike_cert "extendedKeyUsage=clientAuth"
chmod 644 "$T/server.key" "$T/expired.key"   # read by the containers through a read-only mount

# ── Servers ─────────────────────────────────────────────────────────────────
cat > "$WORK/pg-init.sh" <<'SH'
#!/bin/sh
# Runs once at first start. A user that can only log in with a certificate.
psql -v ON_ERROR_STOP=1 -U "$POSTGRES_USER" -d "$POSTGRES_DB" \
    -c "CREATE ROLE hoike_cert LOGIN" \
    -c "GRANT ALL ON DATABASE $POSTGRES_DB TO hoike_cert" \
    -c "GRANT ALL ON SCHEMA public TO hoike_cert"
{ echo "hostssl all hoike_cert all cert"; cat "$PGDATA/pg_hba.conf"; } > "$PGDATA/pg_hba.new"
mv "$PGDATA/pg_hba.new" "$PGDATA/pg_hba.conf"
SH
chmod 755 "$WORK/pg-init.sh"
cat > "$WORK/my-init.sql" <<'SQL'
CREATE USER 'hoike_cert'@'%' IDENTIFIED BY 'hoike-ci' REQUIRE X509;
GRANT ALL ON hoike_mirror.* TO 'hoike_cert'@'%';
SQL

# Each server copies its key to a file its own user owns, as both demand.
pg() { # pg NAME PORT CERT|-
    local tls=()
    if [[ "$3" != - ]]; then
        tls=(-c ssl=on -c ssl_cert_file=/tls/server.crt -c ssl_key_file=/tls/server.key -c ssl_ca_file=/tls/ca.crt)
    fi
    docker run -d --name "$PREFIX-$1" -p "127.0.0.1:$2:5432" ${V6:+-p "[::1]:$2:5432"} \
        -e POSTGRES_USER=hoike -e POSTGRES_PASSWORD=hoike-ci -e POSTGRES_DB=hoike_mirror \
        -e LAB_CERT="$3" -v "$T:/lab:ro" -v "$WORK/pg-init.sh:/docker-entrypoint-initdb.d/lab.sh:ro" \
        --entrypoint sh "$PG_IMAGE" -c '
            mkdir -p /tls
            if [ "$LAB_CERT" != - ]; then
                cp "/lab/$LAB_CERT.crt" /tls/server.crt; cp "/lab/$LAB_CERT.key" /tls/server.key
                cp /lab/ca.crt /tls/ca.crt; chown -R postgres /tls; chmod 600 /tls/server.key
            fi
            exec docker-entrypoint.sh postgres "$@"' sh "${tls[@]}" >/dev/null
}
my() { # my NAME PORT CERT|-
    local tls=(--skip-ssl)
    if [[ "$3" != - ]]; then
        tls=(--ssl-cert=/tls/server.crt --ssl-key=/tls/server.key --ssl-ca=/tls/ca.crt)
    fi
    docker run -d --name "$PREFIX-$1" -p "127.0.0.1:$2:3306" ${V6:+-p "[::1]:$2:3306"} \
        -e MARIADB_USER=hoike -e MARIADB_PASSWORD=hoike-ci -e MARIADB_DATABASE=hoike_mirror \
        -e MARIADB_RANDOM_ROOT_PASSWORD=1 \
        -e LAB_CERT="$3" -v "$T:/lab:ro" -v "$WORK/my-init.sql:/docker-entrypoint-initdb.d/lab.sql:ro" \
        --entrypoint sh "$MARIADB_IMAGE" -c '
            mkdir -p /tls
            if [ "$LAB_CERT" != - ]; then
                cp "/lab/$LAB_CERT.crt" /tls/server.crt; cp "/lab/$LAB_CERT.key" /tls/server.key
                cp /lab/ca.crt /tls/ca.crt; chown -R mysql /tls; chmod 600 /tls/server.key
            fi
            exec docker-entrypoint.sh mariadbd "$@"' sh "${tls[@]}" >/dev/null
}
p() { echo $((BASE_PORT + $1)); }
pg pg-tls "$(p 1)" server;  pg pg-plain "$(p 2)" -;  pg pg-expired "$(p 3)" expired
my my-tls "$(p 4)" server;  my my-plain "$(p 5)" -;  my my-expired "$(p 6)" expired

wait_for() { # wait_for NAME CMD...
    local name="$1"; shift
    for _ in $(seq 1 120); do
        if docker exec "$PREFIX-$name" "$@" >/dev/null 2>&1; then return 0; fi
        docker inspect -f '{{.State.Running}}' "$PREFIX-$name" 2>/dev/null | grep -q true \
            || { docker logs "$PREFIX-$name" 2>&1 | tail -20; echo "$name exited" >&2; exit 2; }
        sleep 1
    done
    docker logs "$PREFIX-$name" 2>&1 | tail -20; echo "$name did not become ready" >&2; exit 2
}
# Over TCP, so the first-start temporary server (socket only) does not count.
for n in pg-tls pg-plain pg-expired; do
    wait_for "$n" pg_isready -h 127.0.0.1 -U hoike -d hoike_mirror
done
for n in my-tls my-plain my-expired; do
    wait_for "$n" healthcheck.sh --connect --innodb_initialized
done

cat > "$WORK/env" <<ENV
export HOIKE_TEST_MIRROR_TLS_DIR="$T"
export HOIKE_TEST_PG_TLS_PORT=$(p 1)
export HOIKE_TEST_PG_PLAIN_PORT=$(p 2)
export HOIKE_TEST_PG_EXPIRED_PORT=$(p 3)
export HOIKE_TEST_MY_TLS_PORT=$(p 4)
export HOIKE_TEST_MY_PLAIN_PORT=$(p 5)
export HOIKE_TEST_MY_EXPIRED_PORT=$(p 6)
ENV
echo "lab is up ($PG_IMAGE, $MARIADB_IMAGE); source $WORK/env"
