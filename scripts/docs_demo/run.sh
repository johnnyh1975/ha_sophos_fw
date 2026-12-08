#!/usr/bin/env bash
# Regenerate the screenshots in docs/images from a demo Home Assistant and a
# simulated firewall (the test fakes). See README.md in this folder.
#
#   bash scripts/docs_demo/run.sh [demo_dir]
#
# DEMO_PY  Python with homeassistant, home-assistant-frontend,
#          pytest-homeassistant-custom-component, playwright and Pillow
# CHROME   a Chrome or Chromium binary (default /usr/bin/google-chrome)
#
# It starts two processes (the firewall and Home Assistant) and stops them
# when it ends. Nothing leaves this machine: both listen on 127.0.0.1.
# Run it as yourself: only the firewall binds a port below 1024 (SNMP, 161),
# so on Linux only firewall.py is started with sudo. On macOS, binding a low
# port on 127.0.0.1 needs no root.

set -euo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"
REPO="$(cd "$HERE/../.." && pwd)"
DEMO="$(mkdir -p "${1:-/tmp/sophos_firewall_demo}" && cd "${1:-/tmp/sophos_firewall_demo}" && pwd)"
PY="${DEMO_PY:?set DEMO_PY}"
export CHROME="${CHROME:-/usr/bin/google-chrome}"
# No bytecode from the demo lands next to the sources.
export PYTHONDONTWRITEBYTECODE=1

pids=()
cleanup() { for p in "${pids[@]}"; do kill "$p" 2>/dev/null || true; done; }
trap cleanup EXIT

wait_http() { for _ in $(seq 1 120); do curl -s -o /dev/null "$1" && return 0; sleep 2; done; echo "no answer from $1"; exit 1; }

echo "== demo in $DEMO"
rm -rf "$DEMO/config" "$DEMO/shots" "$DEMO/token.json"
mkdir -p "$DEMO/config/custom_components"
ln -s "$REPO/custom_components/sophos_firewall" "$DEMO/config/custom_components/sophos_firewall"
cat > "$DEMO/config/configuration.yaml" <<'YAML'
homeassistant:
  name: Demo Home
  unit_system: metric
  time_zone: Europe/Berlin
  country: DE
  language: en
  currency: EUR
frontend:
config:
logger:
  default: warning
YAML
[ -f "$DEMO/cert.pem" ] || openssl req -x509 -newkey rsa:2048 -nodes -days 30 -subj "/CN=firewall" \
  -keyout "$DEMO/key.pem" -out "$DEMO/cert.pem" 2>/dev/null

echo "== the firewall"
as_root=()
if [ "$(id -u)" -ne 0 ] && [ "$(uname)" = Linux ]; then as_root=(sudo); fi
${as_root[@]+"${as_root[@]}"} "$PY" "$HERE/firewall.py" "$DEMO/cert.pem" "$DEMO/key.pem" > "$DEMO/firewall.log" 2>&1 & pids+=($!)
sleep 3

echo "== Home Assistant and onboarding"
"$(dirname "$PY")/python" -m homeassistant -c "$DEMO/config" --skip-pip-packages sophos_firewall \
  > "$DEMO/ha.log" 2>&1 & pids+=($!)
wait_http http://127.0.0.1:8123/api/onboarding
"$PY" "$HERE/demo.py" onboard "$DEMO"

echo "== setup, options and screenshots"
"$PY" "$HERE/demo.py" shots "$DEMO"
"$PY" "$HERE/demo.py" images "$DEMO" "$REPO/docs/images"

if grep -E "ERROR|Detected blocking" "$DEMO/ha.log" | grep -i sophos_firewall; then
  echo "!! the integration logged errors in the demo, see $DEMO/ha.log"
fi
echo "== done: $REPO/docs/images"
