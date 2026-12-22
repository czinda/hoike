#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-3.0-or-later
#
# The audit records' way off the host, end to end, with a collector that is
# away for part of it:
#
#   hoike  ->  journald  ->  systemd-journal-upload  ->  systemd-journal-remote
#
#   scripts/audit-journal-lab.sh HOIKE_BINARY WORKDIR
#
# Needs Linux with systemd as the running init, root through `sudo`, OpenSSL
# and the systemd-journal-remote package. The collector listens on loopback
# over plain HTTP: this shows delivery and recovery, not the TLS a real
# collector needs (docs/operations.md, "Sending the audit records off the
# host").
#
# What it does:
#   1. A node with `[audit] journal = true` and a checkpoint key writes
#      records. (It is an edge with no bundle, so each start writes its
#      records and stops; the audit path is the one a serving node uses.)
#   2. The collector is up: the records are uploaded.
#   3. The collector is down: the node writes more, and the upload fails.
#   4. The collector is back: the upload resumes where it stopped.
#   5. What the collector holds is the node's file, line for line; its chain
#      holds, its checkpoints verify, and it ends at the node's head.
#
#   PORT  default 19532
set -euo pipefail

HOIKE="$(cd "$(dirname "${1:?hoike binary}")" && pwd)/$(basename "$1")"
WORK="$(mkdir -p "${2:?work directory}" && cd "$2" && pwd)"
PORT="${PORT:-19532}"
LIB=/usr/lib/systemd
STARTED="$(date +%s)"

for tool in "$LIB/systemd-journal-remote" "$LIB/systemd-journal-upload"; do
    [[ -x "$tool" ]] || { echo "missing $tool: install systemd-journal-remote" >&2; exit 2; }
done
[[ -S /run/systemd/journal/socket ]] || { echo "journald is not running here" >&2; exit 2; }

say() { printf '\n== %s\n' "$*"; }

rm -rf "$WORK/node" "$WORK/remote" "$WORK/upload.state"
mkdir -p "$WORK/node/bundles" "$WORK/remote"

openssl genpkey -algorithm ed25519 -out "$WORK/node/checkpoint.key" 2>/dev/null
openssl pkey -in "$WORK/node/checkpoint.key" -pubout -out "$WORK/checkpoint.pub.pem"

cat > "$WORK/node/hoike.toml" <<TOML
[server]
mode = "edge"
listen = "127.0.0.1:25699"

[audit]
path = "$WORK/node/audit.jsonl"
checkpoint_key = "$WORK/node/checkpoint.key"
journal = true

[storage]
bundle_dir = "$WORK/node/bundles"
state_db = "$WORK/node/state"
allow_unauthenticated_bundles = true

[[ca]]
label = "lab"
bundle_file = "$WORK/node/bundles/absent.ahu"
TOML

# One start of the node: it must add records to its audit file.
node_writes() {
    local before after
    before=0
    [[ -f "$WORK/node/audit.jsonl" ]] && before="$(wc -l < "$WORK/node/audit.jsonl")"
    RUST_LOG=error timeout 20 "$HOIKE" serve --config "$WORK/node/hoike.toml" \
        > "$WORK/node/serve.log" 2>&1 || true
    after="$(wc -l < "$WORK/node/audit.jsonl")"
    [[ "$after" -gt "$before" ]] || {
        echo "the node wrote no audit record:" >&2; cat "$WORK/node/serve.log" >&2; exit 1
    }
}

REMOTE_PID=""
collector_up() {
    "$LIB/systemd-journal-remote" --listen-http="127.0.0.1:$PORT" \
        --split-mode=none --output="$WORK/remote/remote.journal" \
        > "$WORK/remote/remote.log" 2>&1 &
    REMOTE_PID=$!
    for _ in $(seq 50); do
        if (exec 3<>"/dev/tcp/127.0.0.1/$PORT") 2>/dev/null; then return; fi
        sleep 0.2
    done
    echo "the collector did not start:" >&2; cat "$WORK/remote/remote.log" >&2; exit 1
}
collector_down() {
    [[ -n "$REMOTE_PID" ]] && kill "$REMOTE_PID" 2>/dev/null && wait "$REMOTE_PID" 2>/dev/null || true
    REMOTE_PID=""
}
trap collector_down EXIT

# Send what the journal holds past the saved position, then stop.
upload() {
    sudo journalctl --sync
    sudo "$LIB/systemd-journal-upload" --url="http://127.0.0.1:$PORT" \
        --save-state="$WORK/upload.state" --follow=no
}

# The audit records the collector holds, in the order it received them.
collected() {
    journalctl --file "$WORK/remote/remote.journal" --since "@$STARTED" \
        -t hoike-audit -o cat --no-pager 2>/dev/null || true
}

say "the node writes, the collector is up"
node_writes
node_writes
collector_up
upload
first="$(collected | wc -l)"
[[ "$first" -eq "$(wc -l < "$WORK/node/audit.jsonl")" ]] || {
    echo "the collector holds $first records, the node wrote $(wc -l < "$WORK/node/audit.jsonl")" >&2
    exit 1
}
echo "collector holds $first records"

say "the collector is down, the node goes on writing"
collector_down
node_writes
node_writes
if upload > "$WORK/upload-down.log" 2>&1; then
    echo "the upload reported success with no collector" >&2; exit 1
fi
echo "upload failed, as it should: $(tail -n 1 "$WORK/upload-down.log")"

say "the collector is back"
collector_up
upload
collector_down
collected > "$WORK/collector.jsonl"
echo "collector holds $(wc -l < "$WORK/collector.jsonl") records"
[[ "$(wc -l < "$WORK/collector.jsonl")" -gt "$first" ]] || {
    echo "nothing arrived after the outage" >&2; exit 1
}

say "what the collector holds is what the node wrote"
cmp "$WORK/node/audit.jsonl" "$WORK/collector.jsonl"
head="$("$HOIKE" audit verify "$WORK/node/audit.jsonl" | sed -n 's/^head: *//p')"
"$HOIKE" audit verify --checkpoint-key "$WORK/checkpoint.pub.pem" \
    --expect-head "$head" "$WORK/collector.jsonl"

say "and a record changed on the node no longer matches it"
sed -i '1s/audit_log_opened/audit_log_0pened/' "$WORK/node/audit.jsonl"
if cmp -s "$WORK/node/audit.jsonl" "$WORK/collector.jsonl"; then
    echo "the lab did not change the node's file" >&2; exit 1
fi
if "$HOIKE" audit verify "$WORK/node/audit.jsonl" > "$WORK/tampered.log"; then
    echo "an edited record was not reported" >&2; exit 1
fi
head -n 1 "$WORK/tampered.log"
"$HOIKE" audit verify --expect-head "$head" "$WORK/collector.jsonl" > /dev/null

say "audit journal lab: passed"
