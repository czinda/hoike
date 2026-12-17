#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-3.0-or-later
#
# OCSP client using `openssl ocsp` against the live responder.
#
#   openssl.sh MODE CA.pem CERT.pem URL
#
# MODE: sha1 | sha256        POST, no nonce, CertID hashed with that digest
#       nonce                POST with a nonce (OpenSSL's default)
#       get                  HTTP GET of the base64 request (curl), response
#                            verified by openssl
#
# Prints one line: good | revoked | unknown | unauthorized | error: <why>.
# A status is printed only when OpenSSL reported "Response verify OK".
set -uo pipefail
mode="$1"; ca="$2"; cert="$3"; url="$4"
tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT

case "$mode" in
    sha1)   out="$(openssl ocsp -issuer "$ca" -sha1 -cert "$cert" -url "$url" -CAfile "$ca" -no_nonce 2>&1)" ;;
    sha256) out="$(openssl ocsp -issuer "$ca" -sha256 -cert "$cert" -url "$url" -CAfile "$ca" -no_nonce 2>&1)" ;;
    nonce)  out="$(openssl ocsp -issuer "$ca" -cert "$cert" -url "$url" -CAfile "$ca" 2>&1)" ;;
    get)
        openssl ocsp -issuer "$ca" -cert "$cert" -no_nonce -reqout "$tmp/req.der" >/dev/null 2>&1
        b64="$(base64 -w0 "$tmp/req.der" | sed -e 's/%/%25/g' -e 's/+/%2B/g' -e 's|/|%2F|g' -e 's/=/%3D/g')"
        code="$(curl -sS -o "$tmp/resp.der" -w '%{http_code} %{content_type}' "$url/$b64" 2>&1)"
        if [[ "$code" != "200 application/ocsp-response" ]]; then
            echo "error: GET returned $code"; exit 0
        fi
        out="$(openssl ocsp -issuer "$ca" -cert "$cert" -respin "$tmp/resp.der" -CAfile "$ca" 2>&1)"
        ;;
    *) echo "error: unknown mode $mode"; exit 0 ;;
esac

if grep -q "Responder Error: unauthorized" <<<"$out"; then echo unauthorized; exit 0; fi
if ! grep -q "Response verify OK" <<<"$out"; then
    echo "error: $(printf '%s' "$out" | tr '\n' ' ' | cut -c1-200)"; exit 0
fi
status="$(grep -E "^$cert: " <<<"$out" | sed -e "s|^$cert: ||" | head -1)"
case "$status" in
    good|revoked|unknown) echo "$status" ;;
    *) echo "error: no status line: $(printf '%s' "$out" | tr '\n' ' ' | cut -c1-200)" ;;
esac
