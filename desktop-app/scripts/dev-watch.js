'use strict';
/**
 * Dhurandhar — Frontend Dev Watcher
 *
 * Watches edit-files/tools/security-tool-v5/ for any change and
 * auto-runs prep-assets.js so Tauri dev mode picks up the update
 * and reloads the webview automatically.
 */

const fs   = require('fs');
const path = require('path');
const { execSync } = require('child_process');

const rootDir      = path.resolve(__dirname, '..');                          // desktop-app/
const editFilesDir = path.resolve(rootDir, '..', 'edit-files');
const watchDirs    = [
    path.join(editFilesDir, 'tools', 'security-tool-v5'),
    path.join(editFilesDir, 'shared'),
];

let debounceTimer = null;
let running       = false;

function runPrepAssets(changedFile) {
    if (running) return;
    running = true;
    try {
        console.log(`[fe-watch] changed: ${changedFile}`);
        console.log('[fe-watch] running prep-assets.js ...');
        execSync('node scripts/prep-assets.js', { cwd: rootDir, stdio: 'inherit' });
        console.log('[fe-watch] done ✓\n');
    } catch (e) {
        console.error('[fe-watch] prep-assets failed:', e.message, '\n');
    } finally {
        running = false;
    }
}

for (const dir of watchDirs) {
    if (!fs.existsSync(dir)) {
        console.warn(`[fe-watch] watch dir not found, skipping: ${dir}`);
        continue;
    }
    console.log(`[fe-watch] watching → ${dir}`);
    fs.watch(dir, { recursive: true }, (_, filename) => {
        if (!filename) return;
        // ignore editor temp files & OS metadata
        if (filename.startsWith('.') || filename.endsWith('~')) return;
        clearTimeout(debounceTimer);
        debounceTimer = setTimeout(() => runPrepAssets(filename), 350);
    });
}

console.log('[fe-watch] ready — edit any file to trigger a rebuild\n');
