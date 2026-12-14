#!/bin/sh
set -e

CADDYFILE_PATH="${CADDYFILE_PATH:-/etc/caddy/Caddyfile}"
CADDY_ADMIN="${CADDY_ADMIN:-unix//tmp/caddygee-admin.sock}"
export CADDY_ADMIN
DEPLOY_PORT="${DEPLOY_PORT:-9090}"

# caddygee-server handles cold-start GCS fetch, writes the Caddyfile,
# then starts listening for /deploy requests.
# Caddy is started separately once the Caddyfile is ready.

echo "Starting caddygee-server (deploy endpoint on :${DEPLOY_PORT})..."
caddygee-server &
SERVER_PID=$!

# caddygee-server writes the Caddyfile within COLD_START_TIMEOUT, falling back
# to a config without tenant routes if checking them takes longer, so wait for
# as long as it runs.
while [ ! -f "$CADDYFILE_PATH" ]; do
  if ! kill -0 "$SERVER_PID" 2>/dev/null; then
    echo "ERROR: caddygee-server exited before writing the Caddyfile, aborting"
    exit 1
  fi
  sleep 0.2
done

echo "Starting Caddy..."
exec caddy run --config "$CADDYFILE_PATH" --adapter caddygee
