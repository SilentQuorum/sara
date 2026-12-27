#!/usr/bin/env bash
# Start the app container alone (no model) and check that it is locked down,
# healthy, keeps its data, and that every bundled scanner really runs.
# Usage: tools/container-smoke.sh [image]      (needs docker, curl and openssl)
set -euo pipefail
IMAGE="${1:-sara}"
NAME="sara-smoke-$$"
DEMO="$(cd "$(dirname "$0")/../demo" && pwd)"
TOKEN="$(openssl rand -hex 16)"
trap 'docker rm -f "$NAME" >/dev/null 2>&1 || true; docker volume rm "$NAME" >/dev/null 2>&1 || true' EXIT
ok() { echo "ok    $*"; }
die() { echo "FAIL  $*" >&2; docker logs "$NAME" 2>&1 | tail -20 >&2 || true; exit 1; }

if docker run --rm "$IMAGE" >/dev/null 2>&1; then die "started without a token"; fi
ok "refuses to start without a token"

start() {
  docker run -d --name "$NAME" --cap-drop ALL --security-opt no-new-privileges \
    -p 127.0.0.1::8787 -v "$NAME:/data" -v "$DEMO:/demo:ro" -e SARA_TOKEN="$TOKEN" "$IMAGE" >/dev/null
  BASE="http://$(docker port "$NAME" 8787/tcp | head -1)"
  for _ in $(seq 40); do curl -fs "$BASE/healthz" >/dev/null 2>&1 && return; sleep 0.5; done
  die "never became healthy"
}
code() { curl -s -o /dev/null -w '%{http_code}' "$@"; }

start
ok "healthy"
[ "$(docker exec "$NAME" id -u)" != 0 ] || die "runs as root"
[ "$(code "$BASE/status")" = 401 ] || die "answers without the token"
[ "$(code -H "Authorization: Bearer $TOKEN" "$BASE/readyz")" = 200 ] || die "not ready"
ok "non-root, token enforced, ready"
[ "$(code "$BASE/ui/src/main.jsx")" = 401 ] || die "serves the dashboard without the token"
for f in loader.js src/main.jsx styles/tokens.css; do
  [ "$(code -H "Authorization: Bearer $TOKEN" "$BASE/ui/$f")" = 200 ] || die "dashboard file $f is missing"
done
ok "dashboard files served"

curl -fsS -X POST "$BASE/scope" -H "Authorization: Bearer $TOKEN" -H 'Content-Type: application/json' \
  -d '{"action":"add","kind":"host","value":"smoke.example"}' >/dev/null
docker rm -f "$NAME" >/dev/null
start
curl -fsS -H "Authorization: Bearer $TOKEN" "$BASE/scope" | grep -q smoke.example || die "scope lost on restart"
ok "data survives a new container"

# Scan the demo target inside the container. Each scanner has to find something.
docker exec -d "$NAME" python /demo/vuln_target.py
docker exec -i "$NAME" python - <<'PY' || die "a scanner did not work"
import json, sys, time, urllib.request
from concurrent.futures import ThreadPoolExecutor
from sara.tools import REGISTRY, availability

WEB, HOST = "http://127.0.0.1:8000", "127.0.0.1"
for _ in range(40):
    try:
        urllib.request.urlopen(WEB, timeout=2); break
    except OSError:
        time.sleep(0.25)
# tool -> (target, text its result must contain)
SCANS = {"nmap": (HOST, "8000"), "httpx": (WEB, "200"), "katana": (WEB, "/"), "nuclei": (WEB, "matched"),
         "whatweb": (WEB, "200"), "wafw00f": (WEB, ""), "content": (WEB, ".git"), "headers": (WEB, "missing"),
         "webpolicy": (WEB, "issue"), "wellknown": (WEB, "robots")}
INSTALLED = ("subfinder", "dnsx", "tlsx", "arjun", "dnstwist", "mailsec", "dnsaudit", "takeover", "urls")
have = availability()
missing = [n for n in (*SCANS, *INSTALLED) if not have[n]]

def scan(item):
    name, (target, want) = item
    t0 = time.time()
    slow = {"timeout": 400} if name == "nuclei" else {}   # small CI machines
    r = REGISTRY[name][0](target, **slow)
    found = json.dumps(r.data, default=str) + r.summary
    return name, r.ok and want in found, time.time() - t0, " ".join(r.summary.split())[:100], (r.raw or "")[-300:]

bad = []
with ThreadPoolExecutor(4) as pool:
    for name, ok, secs, summary, raw in pool.map(scan, SCANS.items()):
        print(f"  {'ok  ' if ok else 'FAIL'} {name} ({secs:.0f}s): {summary}", flush=True)
        if not ok:
            bad.append(name)
            print("      " + raw.replace("\n", "\n      "))
if missing:
    print("  not installed:", ", ".join(missing))
sys.exit(bool(bad or missing))
PY
for t in "subfinder -version" "dnsx -version" "tlsx -version" "arjun --help" "dnstwist --version" "gau --version"; do
  docker exec "$NAME" $t >/dev/null 2>&1 || die "$t"
done
ok "bundled scanners work"
echo "all container checks passed"
