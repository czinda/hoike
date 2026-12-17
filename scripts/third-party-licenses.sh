#!/usr/bin/env bash
# Regenerate THIRD-PARTY-LICENSES.md, or with --check fail if it is stale.
#
#   scripts/third-party-licenses.sh            # rewrite the file
#   scripts/third-party-licenses.sh --check    # CI: diff against the lockfile
#
# Needs cargo-about 0.9.3 (`cargo install --locked cargo-about@0.9.3
# --features cli`); another version may render texts differently and make
# --check fail for no change in the dependency tree. Runs offline against the
# local registry, so `cargo fetch --locked` must have run first, and reads the
# web UI's installed packages, so `npm ci` must have run in webui/.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
OUT="$ROOT/THIRD-PARTY-LICENSES.md"
WANT_ABOUT="0.9.3"

have="$(cargo about --version 2>/dev/null | awk '{print $2}')" || true
[[ "$have" == "$WANT_ABOUT" ]] || {
    echo "error: need cargo-about $WANT_ABOUT, found '${have:-none}'" >&2
    exit 1
}

tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT

(
    cd "$ROOT"
    cargo about generate --offline --fail --format json \
        --config about.toml \
        --workspace \
        --features "tls metrics pkcs11 dogtag-sync embed-webui" \
        -o "$tmp/about.json"
)
[[ -d "$ROOT/webui/node_modules" ]] || {
    echo "error: webui/node_modules is missing; run \`npm ci\` in webui/ first" >&2
    exit 1
}
python3 -I "$ROOT/scripts/render-third-party-licenses.py" "$tmp/about.json" "$ROOT/webui" > "$tmp/out.md"

if [[ "${1:-}" == "--check" ]]; then
    if ! diff -u "$OUT" "$tmp/out.md" > "$tmp/diff"; then
        head -n 60 "$tmp/diff" >&2
        echo "error: THIRD-PARTY-LICENSES.md is stale; run scripts/third-party-licenses.sh" >&2
        exit 1
    fi
    echo "ok: THIRD-PARTY-LICENSES.md matches Cargo.lock and webui/package-lock.json"
else
    mv "$tmp/out.md" "$OUT"
    echo "wrote $OUT"
fi
