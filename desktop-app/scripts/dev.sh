#!/usr/bin/env bash
# Dhurandhar — Dev Mode
#
# Starts everything in one command:
#   1. Node.js backend  (node --watch  →  auto-restarts on BE file changes)
#   2. Frontend watcher (dev-watch.js  →  auto-runs prep-assets on FE changes)
#   3. Tauri dev        (cargo tauri dev  →  auto-reloads webview on dist/ changes)
#
# Usage:
#   npm run dev          (from desktop-app/)
#   bash scripts/dev.sh  (direct)

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT_DIR="$(dirname "$SCRIPT_DIR")"                       # desktop-app/
EDIT_FILES_DIR="$(dirname "$ROOT_DIR")/edit-files"        # Dhurandhar/edit-files/
BACKEND_DIR="$EDIT_FILES_DIR/dhurandhar-backend"

# ── cleanup: kill all child processes when this script exits ──────────────────
PIDS=()
cleanup() {
    echo ""
    echo "[dev] shutting down..."
    for pid in "${PIDS[@]}"; do
        kill "$pid" 2>/dev/null || true
    done
    wait 2>/dev/null || true
    echo "[dev] bye."
}
trap cleanup SIGINT SIGTERM EXIT

# ── 1. Start backend with node --watch ───────────────────────────────────────
echo "[dev] starting backend (node --watch) ..."
cd "$BACKEND_DIR"
node --watch server.js &
PIDS+=($!)
cd "$ROOT_DIR"

# Wait until port 4444 is accepting connections (max 15s)
echo "[dev] waiting for backend on port 4444 ..."
READY=0
for i in $(seq 1 60); do
    if node -e "
        const net = require('net');
        const s = net.createConnection(4444, '127.0.0.1');
        s.on('connect', () => { s.destroy(); process.exit(0); });
        s.on('error',   () => { s.destroy(); process.exit(1); });
    " 2>/dev/null; then
        READY=1
        break
    fi
    sleep 0.25
done

if [ "$READY" -eq 0 ]; then
    echo "[dev] ERROR: backend did not start on port 4444 within 15s"
    exit 1
fi
echo "[dev] backend ready ✓"

# ── 2. Start FE watcher ───────────────────────────────────────────────────────
echo "[dev] starting frontend watcher ..."
node scripts/dev-watch.js &
PIDS+=($!)

# ── 3. Start Tauri dev (blocks until window is closed) ───────────────────────
echo "[dev] starting Tauri dev ..."
echo "─────────────────────────────────────────────────"
echo " FE changes  →  edit-files/tools/security-tool-v5/"
echo " BE changes  →  edit-files/dhurandhar-backend/"
echo " Both auto-reload without restart."
echo "─────────────────────────────────────────────────"
cargo tauri dev
