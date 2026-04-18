#!/bin/bash
# Dhurandhar — One-command build & install
# Usage: ./build.sh

set -e
cd "$(dirname "$0")"

echo "━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━"
echo "  Dhurandhar Build Script"
echo "━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━"

# Step 1: Prep assets (edit-files → dist/)
echo ""
echo "[ 1/3 ] Preparing assets..."
node scripts/prep-assets.js

# Step 2: Build Tauri app
echo ""
echo "[ 2/3 ] Building app (this takes ~15-20 min)..."
cargo tauri build

# Step 3: Copy new .app to Applications (replaces old automatically)
APP_SRC="src-tauri/target/release/bundle/macos/Dhurandhar.app"
APP_DST="/Applications/Dhurandhar.app"

echo ""
echo "[ 3/3 ] Installing to /Applications/..."

if [ -d "$APP_DST" ]; then
    echo "  → Removing old Dhurandhar.app..."
    rm -rf "$APP_DST"
fi

cp -R "$APP_SRC" "$APP_DST"
echo "  → Installed: $APP_DST"

echo ""
echo "━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━"
echo "  ✓ Done! Open Dhurandhar from Applications."
echo "━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━"
