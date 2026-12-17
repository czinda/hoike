#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Judge an interop run and render the matrix.

    report.py RESULTS.tsv KNOWN-DIFFERENCES.tsv [--markdown OUT.md [--versions VERSIONS.tsv]]

RESULTS.tsv has one line per (scenario, client, certificate): what the client
reported after verifying the response itself.

What each certificate should produce:

    good     good            (direct scenarios)
             unauthorized    (delegated scenarios: the source is a CRL, which
                              lists revocations only, so the responder holds no
                              entry for an unrevoked certificate)
    revoked  revoked
    absent   unauthorized    (RFC 9919: a responder with no record answers
                              `unauthorized`, not `unknown`)

A result that differs is a failure unless known-differences.tsv lists it with
the same observed value. A listed difference that did not occur is a failure
too, so the list cannot go stale.

Exit status: 0 clean, 1 on any unexplained difference.
"""
import collections
import sys

CASES = ("good", "revoked", "absent")


def expected(scenario, case):
    if case == "revoked":
        return "revoked"
    if case == "absent":
        return "unauthorized"
    return "unauthorized" if "delegated" in scenario else "good"


def read_tsv(path, width):
    rows = []
    with open(path, encoding="utf-8") as handle:
        for line in handle:
            line = line.rstrip("\n")
            if not line or line.startswith("#"):
                continue
            parts = line.split("\t", width - 1)
            if len(parts) != width:
                sys.exit(f"{path}: expected {width} tab-separated fields: {line!r}")
            rows.append(parts)
    return rows


def main():
    args = sys.argv[1:]
    markdown = None
    if "--markdown" in args:
        at = args.index("--markdown")
        markdown = args[at + 1]
        del args[at:at + 2]
    versions = None
    if "--versions" in args:
        at = args.index("--versions")
        versions = args[at + 1]
        del args[at:at + 2]
    results_path, known_path = args

    results = collections.OrderedDict()
    for scenario, client, case, observed in read_tsv(results_path, 4):
        results[(scenario, client, case)] = observed
    known = {}
    for scenario, client, case, observed, reason in read_tsv(known_path, 5):
        known[(scenario, client, case)] = (observed, reason)

    failures, tolerated, used = [], [], set()
    for key, observed in results.items():
        want = expected(key[0], key[2])
        # Errors carry free text; compare on the leading word.
        got = "error" if observed.startswith("error") else observed
        if got == want:
            continue
        listed = known.get(key)
        if listed and listed[0] == got:
            used.add(key)
            tolerated.append((key, observed, listed[1]))
        else:
            failures.append((key, want, observed))
    clients_run = {key[1] for key in results}
    stale = [key for key in known if key not in used and key[1] in clients_run]

    total = len(results)
    print(f"\n{total} checks, {total - len(failures) - len(tolerated)} as expected, "
          f"{len(tolerated)} known differences, {len(failures)} unexplained")
    for key, observed, reason in tolerated:
        print(f"  known  {'/'.join(key)}: {observed.split(':')[0]} — {reason}")
    for key, want, observed in failures:
        print(f"  FAIL   {'/'.join(key)}: expected {want}, got {observed}")
    for key in stale:
        print(f"  FAIL   {'/'.join(key)}: listed in known-differences.tsv but did not occur; remove the line")

    if markdown:
        scenarios = list(collections.OrderedDict.fromkeys(key[0] for key in results))
        clients = list(collections.OrderedDict.fromkeys(key[1] for key in results))
        lines = []
        if versions:
            lines += ["| Client | Version |", "|---|---|"]
            lines += [f"| {name} | {version} |" for name, version in read_tsv(versions, 2)]
            lines.append("")
        for scenario in scenarios:
            lines += [f"### `{scenario}`", "",
                      "| Client | good | revoked | absent |", "|---|---|---|---|"]
            for client in clients:
                cells = []
                for case in CASES:
                    observed = results.get((scenario, client, case))
                    if observed is None:
                        cells.append("not run")
                        continue
                    got = "error" if observed.startswith("error") else observed
                    if got == expected(scenario, case):
                        cells.append(f"✓ {got}")
                    elif (scenario, client, case) in used:
                        cells.append(f"△ {got}")
                    else:
                        cells.append(f"✗ {got}")
                lines.append(f"| `{client}` | " + " | ".join(cells) + " |")
            lines.append("")
        with open(markdown, "w", encoding="utf-8") as out:
            out.write("\n".join(lines))
        print(f"matrix written to {markdown}")

    return 1 if failures or stale else 0


if __name__ == "__main__":
    sys.exit(main())
