#!/usr/bin/env bash
# Inside the lab: run a real HTTP server, fire benign + malicious traffic at it, then scan its access
# log with webids and assert the attacks (and only the attacks) are detected.
set -euo pipefail

RUN="${RUN:-run1}"
OUT="/out/${RUN}"
PORT=8080
mkdir -p "$OUT"
: > "$OUT/access.log"
export LOG="$OUT/access.log"

echo "== start the web server =="
python3 /lab/server.py "$PORT" &
SRV_PID=$!
trap 'kill "$SRV_PID" 2>/dev/null || true' EXIT

echo "== wait for it to listen =="
for _ in $(seq 1 30); do
    if python3 -c "import socket;socket.create_connection(('127.0.0.1',${PORT}),timeout=1).close()" 2>/dev/null; then
        break
    fi
    sleep 0.3
done

echo "== fire mixed traffic =="
python3 /lab/client.py "http://127.0.0.1:${PORT}"
echo "--- access log ---"
cat "$OUT/access.log"

echo "== scan the access log =="
webids scan "$OUT/access.log" -f json -o "$OUT/detections.json" --fail-on none
webids scan "$OUT/access.log" --fail-on none

echo "== assert attacks detected and benign traffic clean =="
python3 - "$OUT/detections.json" <<'PY'
import json, sys
d = json.load(open(sys.argv[1]))
cats = {x["category"] for x in d["detections"]}
urls = [x["url"] for x in d["detections"]]
for needed in ("sqli", "path_traversal", "xss", "scanner"):
    assert needed in cats, (needed, cats)
assert not any("index.html" in u or "how-to-use-union-types" in u for u in urls), urls
print("detection ok:", sorted(cats), f"({d['summary']['detections']} detections)")
PY
echo "== wrote $OUT =="
