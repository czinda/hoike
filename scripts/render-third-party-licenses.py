"""Render THIRD-PARTY-LICENSES.md for everything the release binaries embed.

    python3 -I scripts/render-third-party-licenses.py about.json webui/ > THIRD-PARTY-LICENSES.md

Called by scripts/third-party-licenses.sh; run that instead. Two inputs:

* `cargo about generate --format json` for the statically linked Rust crates.
  JSON rather than cargo-about's handlebars templates because the workspace's
  own crates must be left out — they are not third parties — and a licence
  group whose only users are workspace crates must then disappear, which a
  template cannot express.
* `webui/package-lock.json` plus the installed `webui/node_modules` for the
  web UI that `embed-webui` compiles into `hoike`. The minifier strips most
  JavaScript licence banners (only React's `@license` survives), so the
  bundle does not carry these notices itself. Every non-dev package in the
  lockfile is listed: a superset of what tree-shaking keeps, never a subset.

Output is deterministic: sorted, line endings normalised, no local paths.
"""

import json
import os
import sys

FEATURES = "tls,metrics,pkcs11,dogtag-sync,embed-webui"
LICENCE_PREFIXES = ("license", "licence", "copying")


def normalise(text: str) -> str:
    lines = text.replace("\r\n", "\n").replace("\r", "\n").split("\n")
    return "\n".join(line.rstrip() for line in lines).strip("\n")


def rust_groups(about_json: str):
    data = json.load(open(about_json, encoding="utf-8"))
    groups = []
    for lic in data["licenses"]:
        users = sorted(
            {
                (u["crate"]["name"], u["crate"]["version"])
                for u in lic["used_by"]
                # Workspace crates have no source; everything linked from a
                # registry or git does.
                if u["crate"].get("source")
            }
        )
        if users:
            groups.append((lic["name"], lic["id"], normalise(lic["text"]), users))
    return groups


def npm_groups(webui: str):
    lock = json.load(open(os.path.join(webui, "package-lock.json"), encoding="utf-8"))
    by_text = {}
    for path, meta in lock["packages"].items():
        if not path or meta.get("dev") or meta.get("devOptional"):
            continue
        name = path.rsplit("node_modules/", 1)[1]
        version = meta["version"]
        pkg_dir = os.path.join(webui, path)
        installed = json.load(open(os.path.join(pkg_dir, "package.json"), encoding="utf-8"))
        if installed.get("version") != version:
            sys.exit(
                f"error: {name} is {installed.get('version')} in node_modules but "
                f"{version} in package-lock.json; run `npm ci` in webui/"
            )
        files = sorted(f for f in os.listdir(pkg_dir) if f.lower().startswith(LICENCE_PREFIXES))
        if not files:
            sys.exit(f"error: {name} {version} ships no licence file; add a clarification")
        text = normalise(
            "\n\n".join(open(os.path.join(pkg_dir, f), encoding="utf-8").read() for f in files)
        )
        spdx = meta.get("license", "UNKNOWN")
        by_text.setdefault((spdx, text), set()).add((name, version))
    return [(spdx, spdx, text, sorted(users)) for (spdx, text), users in by_text.items()]


def section(w, heading, groups):
    groups = sorted(groups, key=lambda g: (g[0], g[3][0]))
    for name, spdx, text, users in groups:
        w("---")
        w("")
        w(f"### {heading}: {name}" + (f" (`{spdx}`)" if spdx != name else ""))
        w("")
        w("Used by:")
        w("")
        for pkg, version in users:
            w(f"- {pkg} {version}")
        w("")
        if "```" in text:
            sys.exit(f"error: the licence text for {users[0][0]} contains a code fence")
        w("```text")
        w(text)
        w("```")
        w("")


def overview(w, groups):
    per = {}
    for name, _spdx, _text, users in groups:
        per.setdefault(name, set()).update(users)
    for name in sorted(per, key=lambda n: (-len(per[n]), n)):
        n = len(per[name])
        w(f"- {name}: {n} package{'s' if n != 1 else ''}")


def main() -> int:
    rust = rust_groups(sys.argv[1])
    npm = npm_groups(sys.argv[2])
    n_rust = len({u for g in rust for u in g[3]})
    n_npm = len({u for g in npm for u in g[3]})

    out = []
    w = out.append
    w("# Third-party licences")
    w("")
    w("`hoike` and `ahu` statically link the Rust crates listed below, and `hoike`")
    w("embeds the web UI's JavaScript packages. This file reproduces their licence")
    w("texts, as those licences require when they are distributed in binary form.")
    w("hoike's own licences are `LICENSE` (GPL-3.0-or-later) and, for the `ahu`")
    w("crate, `LICENSE-APACHE` and `LICENSE-MIT`.")
    w("")
    w("Generated from `Cargo.lock` (by `cargo about`, for the shipped feature set")
    w(f"`{FEATURES}` on the four release targets) and")
    w("from `webui/package-lock.json` (every non-dev package). Do not edit by hand:")
    w("run `scripts/third-party-licenses.sh`, which CI also runs with `--check`.")
    w("")
    w(f"## Overview: {n_rust} Rust crates, {n_npm} npm packages")
    w("")
    w("Rust crates:")
    w("")
    overview(w, rust)
    w("")
    w("Web UI (npm):")
    w("")
    overview(w, npm)
    w("")
    w("## Rust crates")
    w("")
    section(w, "Rust", rust)
    w("## Web UI (npm)")
    w("")
    section(w, "npm", npm)
    sys.stdout.write("\n".join(out).rstrip("\n") + "\n")
    return 0


if __name__ == "__main__":
    sys.exit(main())
