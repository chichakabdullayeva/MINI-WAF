#!/usr/bin/env bash
# Builds the WAF and starts the full local demo:
#   demo backend  http://127.0.0.1:8000  (testapp/app.py)
#   WAF proxy     http://127.0.0.1:8080
#   dashboard     http://127.0.0.1:9090  (admin token printed below)
# Optionally generates traffic:  scripts/run_demo.sh --simulate
set -euo pipefail
cd "$(dirname "$0")/.."

SIMULATE=0
[[ "${1:-}" == "--simulate" ]] && SIMULATE=1

make -s
mkdir -p data logs

if [[ -z "${WAF_ADMIN_TOKEN:-}" ]]; then
  if [[ -f .env ]]; then set -a; . ./.env; set +a; fi
fi
if [[ -z "${WAF_ADMIN_TOKEN:-}" || "${WAF_ADMIN_TOKEN}" == change-me* ]]; then
  WAF_ADMIN_TOKEN="$(head -c 24 /dev/urandom | od -An -tx1 | tr -d ' \n')"
  export WAF_ADMIN_TOKEN
  GENERATED=1
fi

cleanup() {
  [[ -n "${WAF_PID:-}" ]] && kill "$WAF_PID" 2>/dev/null || true
  [[ -n "${APP_PID:-}" ]] && kill "$APP_PID" 2>/dev/null || true
  wait 2>/dev/null || true
}
trap cleanup EXIT INT TERM

python3 testapp/app.py --port 8000 --quiet &
APP_PID=$!
# wait for the backend so the WAF's first health probe succeeds
for _ in $(seq 50); do
  (exec 3<>/dev/tcp/127.0.0.1/8000) 2>/dev/null && break
  sleep 0.1
done
./build/miniwaf -c config/miniwaf.conf &
WAF_PID=$!
sleep 1

echo
echo "  Demo backend : http://127.0.0.1:8000"
echo "  WAF proxy    : http://127.0.0.1:8080   (send traffic here)"
echo "  Dashboard    : http://127.0.0.1:9090"
if [[ "${GENERATED:-0}" == 1 ]]; then
  echo "  Admin token  : ${WAF_ADMIN_TOKEN}   (generated for this session)"
else
  echo "  Admin token  : from WAF_ADMIN_TOKEN / .env"
fi
echo
echo "  Try:  curl -i 'http://127.0.0.1:8080/search?q=boots'"
echo "        curl -i \"http://127.0.0.1:8080/search?q=%27%20OR%201=1--\""
echo

if [[ "$SIMULATE" == 1 ]]; then
  python3 tools/simulate_traffic.py --duration 60 --rate 25 --burst
fi
echo "Press Ctrl+C to stop."
wait "$WAF_PID"
