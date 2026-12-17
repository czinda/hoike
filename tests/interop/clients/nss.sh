#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-3.0-or-later
#
# OCSP client using NSS (`ocspclnt` from the NSS tools), which takes the
# responder URL from the certificate's AIA extension.
#
#   nss.sh CA.pem CERT.pem URL
#
# URL is unused: NSS follows the AIA, which the fixture points at the server
# under test. Prints one line: good | revoked | unauthorized | error: <why>.
set -uo pipefail
ca="$1"; cert="$2"
db="$(mktemp -d)"
trap 'rm -rf "$db"' EXIT
certutil -N -d "sql:$db" --empty-password >/dev/null 2>&1
certutil -A -d "sql:$db" -n ca -t "CT,C,C" -i "$ca" >/dev/null 2>&1
certutil -A -d "sql:$db" -n subject -t ",," -i "$cert" >/dev/null 2>&1
out="$(ocspclnt -d "sql:$db" -S subject 2>&1)"
case "$out" in
    *"succeeded"*)               echo good ;;
    *"has been revoked"*)        echo revoked ;;
    *"refused this request as unauthorized"*) echo unauthorized ;;
    *) echo "error: $(printf '%s' "$out" | tr '\n' ' ' | cut -c1-200)" ;;
esac
