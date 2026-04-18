#!/bin/zsh

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
cd "$SCRIPT_DIR"

export PATH="$HOME/.cargo/bin:/usr/local/node/bin:/opt/homebrew/bin:/usr/local/bin:$PATH"

clear
echo "╔══════════════════════════════╗"
echo "║       Dhurandhar Dev         ║"
echo "╚══════════════════════════════╝"
echo
echo "Workspace: $SCRIPT_DIR"
echo

npm run tauri:dev
