#!/usr/bin/env bash
# Fail if a glibc-linked release binary needs a newer glibc than the
# documented floor.
#
#   scripts/check-glibc-floor.sh <floor> <binary>...
#   scripts/check-glibc-floor.sh 2.38 target/x86_64-unknown-linux-gnu/release/hoike
#
# The floor decides which distributions can run the -gnu archives, and nothing
# else holds it still: it follows the build host's glibc headers, not the code.
# v0.3.0 shipped needing 2.38 because AWS-LC's C sources, compiled against the
# runner's glibc 2.39 headers, bind sscanf/strtol to the C23 __isoc23_*
# variants — so those archives do not start on RHEL 9 (2.34), Debian 12 (2.36)
# or Ubuntu 22.04 (2.35). This check makes that number a decision, not a
# side effect of a runner image update. The decision: Red Hat Enterprise Linux
# is supported from RHEL 10 (glibc 2.39), so 2.38 leaves RHEL 9 out on purpose.
#
# Only strong (GLOBAL) undefined references count. Weak references, such as
# std's pidfd_spawnp@GLIBC_2.39, resolve to null on an older glibc and are
# probed at run time, so they do not raise the floor. readelf is used rather
# than objdump because it reads any ELF architecture from an x86_64 host.
set -euo pipefail

[[ $# -ge 2 ]] || { echo "usage: $0 <floor, e.g. 2.38> <binary>..." >&2; exit 2; }
floor="$1"; shift
status=0

for bin in "$@"; do
    need="$(readelf --dyn-syms -W "$bin" \
        | awk '$5 == "GLOBAL" && $7 == "UND"' \
        | grep -oE '@GLIBC_[0-9]+\.[0-9]+' \
        | cut -d_ -f2 | sort -V -u | tail -n1 || true)"
    if [[ -z "$need" ]]; then
        echo "error: $bin has no versioned glibc references; is it a glibc-linked binary?" >&2
        status=1
        continue
    fi
    if [[ "$(printf '%s\n%s\n' "$need" "$floor" | sort -V | tail -n1)" != "$floor" ]]; then
        echo "error: $bin needs glibc $need, above the documented floor of $floor." >&2
        echo "       Strong references above the floor:" >&2
        readelf --dyn-syms -W "$bin" | awk '$5 == "GLOBAL" && $7 == "UND" {print $8}' \
            | grep -E "@GLIBC_" | while IFS= read -r sym; do
                v="${sym##*@GLIBC_}"
                [[ "$(printf '%s\n%s\n' "$v" "$floor" | sort -V | tail -n1)" != "$floor" ]] \
                    && echo "         $sym" >&2
            done
        status=1
    else
        echo "ok: $bin needs glibc $need (floor $floor)"
    fi
done
exit "$status"
