#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-3.0-or-later
#
# Browser smoke of the admin console against a real hoike.
#
#   scripts/webui-smoke.sh [WORKDIR]
#
# Builds a fresh PKI, starts a combined node with the embedded UI and two
# operators, and drives it with webui/e2e/smoke.mjs (Chromium via Playwright).
#
#   HOIKE_BIN              hoike built with `--features embed-webui`
#                          (default: target/release/hoike)
#   HOIKE_UI_SCREENSHOTS   directory for a screenshot of each page
#   HOIKE_REQUIRE_WEBUI_SMOKE
#                          if set, a missing Playwright is a failure, not a skip
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
HOIKE_BIN="${HOIKE_BIN:-$ROOT/target/release/hoike}"
WORK="${1:-$(mktemp -d)}"
PORT="${PORT:-12790}"

[[ -x "$HOIKE_BIN" ]] || { echo "error: $HOIKE_BIN not found; build with --features embed-webui" >&2; exit 2; }
if ! (cd "$ROOT/webui" && node -e "require('playwright')") 2>/dev/null; then
    echo "SKIPPED web UI smoke: Playwright is not installed"
    [[ -z "${HOIKE_REQUIRE_WEBUI_SMOKE:-}" ]] || { echo "HOIKE_REQUIRE_WEBUI_SMOKE is set: a skip is a failure" >&2; exit 1; }
    exit 0
fi

mkdir -p "$WORK/bundles" "$WORK/state"
pki="$WORK/pki"
"$ROOT/tests/interop/fixture.sh" "$pki" ec "$PORT" > "$WORK/fixture.log" 2>&1 \
    || { cat "$WORK/fixture.log"; echo "fixture failed" >&2; exit 2; }

# Synthetic test-only credential: bcrypt of "test-password", cost 4.
hash='$2y$04$DM3Fnh2MyUkSAP1Q5Rk4/eyX2w.VlF4vWTGcTvhex.StxDFv7HzWq'
cat > "$WORK/hoike.toml" <<TOML
[server]
mode = "combined"
listen = "127.0.0.1:$PORT"
[server.webui]
[server.admin]
[[server.admin.operators]]
name = "admin"
password_hash = '$hash'
role = "administrator"
[[server.admin.operators]]
name = "viewer"
password_hash = '$hash'
role = "viewer"
[storage]
bundle_dir = "$WORK/bundles"
state_db = "$WORK/state"
seal_signer_pins = ["$pki/seal.pem"]
[[ca]]
label = "smoke-ca"
nonce_policy = "ignore"
completeness = "partial"
sig_alg = "ecdsa-p256"
batch_interval = 3600
validity_secs = 86400
responder_cert = "$pki/responder.pem"
seal_key = "$pki/seal.key.p8"
seal_cert = "$pki/seal.pem"
[ca.signing_key]
type = "file"
path = "$pki/responder.key.p8"
[ca.source]
type = "crl"
path = "$pki/crl.pem"
issuer_cert = "$pki/ca.pem"
TOML

"$HOIKE_BIN" init-state --config "$WORK/hoike.toml" > "$WORK/init.log" 2>&1 \
    || { cat "$WORK/init.log"; echo "init-state failed" >&2; exit 2; }
"$HOIKE_BIN" serve --config "$WORK/hoike.toml" > "$WORK/serve.log" 2>&1 &
pid=$!
trap 'kill "$pid" 2>/dev/null || true' EXIT

for _ in $(seq 1 80); do
    kill -0 "$pid" 2>/dev/null || { cat "$WORK/serve.log"; echo "hoike exited" >&2; exit 2; }
    code="$(curl -s -o /dev/null -w '%{http_code}' "http://127.0.0.1:$PORT/ui/" || true)"
    [[ "$code" == 200 ]] && break
    sleep 0.25
done
[[ "$code" == 200 ]] || { cat "$WORK/serve.log"; echo "the UI did not come up (is the binary built with embed-webui?)" >&2; exit 2; }

cd "$ROOT/webui"
HOIKE_UI_URL="http://127.0.0.1:$PORT" HOIKE_UI_PASSWORD=test-password node e2e/smoke.mjs
