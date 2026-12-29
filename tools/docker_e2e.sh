#!/usr/bin/env bash
# End to end for the webids image: version, then scan a log (read-only mount, stdout).
set -euo pipefail
IMG="${1:-webids}"

test "$(docker run --rm "$IMG" --version)" = "webids 1.0.0"

tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT
cat > "$tmp/access.log" <<'LOG'
10.0.0.9 - - [10/Oct/2026:13:55:36 +0000] "GET /index.html HTTP/1.1" 200 531 "-" "Mozilla/5.0"
45.9.1.7 - - [10/Oct/2026:13:56:01 +0000] "GET /p?id=1%20union%20select%20pw HTTP/1.1" 200 12 "-" "curl/8"
77.2.3.4 - - [10/Oct/2026:13:56:20 +0000] "GET /dl?file=../../etc/passwd HTTP/1.1" 404 0 "-" "curl/8"
LOG

out="$(docker run --rm -v "$tmp/access.log:/data/access.log:ro" "$IMG" scan /data/access.log -f json --fail-on none)"
echo "$out" | grep -q '"sqli"' || { echo "unexpected: $out"; exit 1; }

# a high detection fails the gate (exit 1); a missing file is a usage error (exit 2)
set +e
docker run --rm -v "$tmp/access.log:/data/access.log:ro" "$IMG" scan /data/access.log --fail-on high >/dev/null
test $? -eq 1 || { echo "expected exit 1 on high detection"; exit 1; }
docker run --rm "$IMG" scan /data/missing.log >/dev/null 2>&1
test $? -eq 2 || { echo "expected exit 2 on missing file"; exit 1; }
set -e

echo "docker e2e ok"
