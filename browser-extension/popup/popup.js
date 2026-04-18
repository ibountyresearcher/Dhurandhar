'use strict';

// ── Popup JS ──────────────────────────────────────────────────────────────────

async function loadState() {
    const { requests = [], isRecording = true } = await new Promise(resolve => {
        chrome.runtime.sendMessage({ type: 'GET_STATE' }, r => resolve(r || {}));
    });

    const allReqs = await new Promise(resolve => {
        chrome.runtime.sendMessage({ type: 'GET_REQUESTS' }, r => resolve((r || {}).requests || []));
    });

    document.getElementById('statTotal').textContent  = allReqs.length;
    document.getElementById('statErrors').textContent = allReqs.filter(r => r.responseStatus >= 400).length;
    const hosts = [...new Set(allReqs.map(r => r.hostname))];
    document.getElementById('statHosts').textContent  = hosts.length;

    const recStatus = document.getElementById('recStatus');
    if (isRecording) {
        recStatus.innerHTML = '<div class="dot green"></div> Active';
        document.getElementById('btnToggle').textContent = '⏸ Pause Recording';
    } else {
        recStatus.innerHTML = '<div class="dot grey"></div> Paused';
        document.getElementById('btnToggle').textContent = '▶ Resume Recording';
    }
}

async function checkDhurandhar() {
    const el = document.getElementById('dhrStatus');
    try {
        await fetch('http://localhost:4444/api/health', { signal: AbortSignal.timeout(2000) });
        el.innerHTML = '<div class="dot green"></div> Connected';
    } catch {
        el.innerHTML = '<div class="dot red"></div> Not running';
    }
}

// Open DevTools panel hint
document.getElementById('btnOpenPanel').addEventListener('click', () => {
    chrome.tabs.create({ url: 'chrome://inspect' });
});

// Toggle recording
document.getElementById('btnToggle').addEventListener('click', async () => {
    const current = await new Promise(r => chrome.runtime.sendMessage({ type: 'GET_STATE' }, r));
    const newVal  = !(current?.isRecording !== false);
    await new Promise(r => chrome.runtime.sendMessage({ type: 'SET_RECORDING', value: newVal }, r));
    await loadState();
});

// Export
document.getElementById('btnExport').addEventListener('click', async () => {
    const result = await new Promise(r => chrome.runtime.sendMessage({ type: 'EXPORT_JSON' }, r));
    if (!result?.ok || !result.json) { alert('Nothing captured yet!'); return; }
    const blob = new Blob([result.json], { type: 'application/json' });
    const url  = URL.createObjectURL(blob);
    const a    = document.createElement('a');
    a.href     = url;
    a.download = `dhurandhar-capture-${new Date().toISOString().slice(0,10)}.json`;
    a.click();
    URL.revokeObjectURL(url);
});

// Clear
document.getElementById('btnClear').addEventListener('click', async () => {
    if (!confirm('Clear all captured requests?')) return;
    await new Promise(r => chrome.runtime.sendMessage({ type: 'CLEAR_REQUESTS' }, r));
    await loadState();
});

// Init
loadState();
checkDhurandhar();
