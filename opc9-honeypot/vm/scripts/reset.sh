#!/usr/bin/env bash
# Wipe and recreate the shared sandbox. Logs (/opt/opc9/data) are untouched.
#   reset.sh            restart from the existing image (fast, ~3s; tmpfs state is wiped)
#   reset.sh --rebuild  rebuild image with latest Ubuntu security updates first
set -euo pipefail
cd /opt/opc9/vm
[ "${1:-}" = "--rebuild" ] && docker compose build --pull
docker compose down --timeout 3
docker compose up -d
sqlite3 /opt/opc9/data/opc9.db "INSERT INTO events(ts,session_id,kind,data) VALUES(strftime('%s','now'),NULL,'reset','{\"by\":\"reset.sh\"}');" || true
echo "sandbox reset at $(date -Is)"
