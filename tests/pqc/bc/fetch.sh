#!/usr/bin/env bash
# Download the Bouncy Castle jars the ML-DSA peer needs into DIR, checking each
# against a pinned SHA-256. Prints the classpath for HOIKE_BC_CLASSPATH.
#
#   tests/pqc/bc/fetch.sh DIR
set -euo pipefail

dir="${1:?usage: fetch.sh DIR}"
version="1.87"
base="https://repo1.maven.org/maven2/org/bouncycastle"

# artifact  sha256
jars="
bcprov-jdk18on 12d2d3dd82a9ec15e92ec7c7943ee64f6097c6dc12c07e984f1693b77565b9aa
bcutil-jdk18on af46dd381553fdc466cd0c18f8bf2144c7dbcb7337eee3e16cab15e96613ddf0
bcpkix-jdk18on a44be2660d72ed88673372b8cc2d53a25a5aaf27122fb803ed93f07147536aa1
"

mkdir -p "$dir"
classpath=""
while read -r artifact sha; do
  [ -n "$artifact" ] || continue
  file="$dir/$artifact-$version.jar"
  if ! echo "$sha  $file" | sha256sum -c --status 2>/dev/null; then
    curl -fsSL -o "$file" "$base/$artifact/$version/$artifact-$version.jar"
    echo "$sha  $file" | sha256sum -c --status || {
      echo "checksum mismatch for $file" >&2
      exit 1
    }
  fi
  classpath="${classpath:+$classpath:}$file"
done <<<"$jars"
echo "$classpath"
