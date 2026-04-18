'use strict';

// ── Dhurandhar Recon — Service Worker ────────────────────────────────────────
// Handles storage, badge updates, and Dhurandhar backend communication.

const STORAGE_KEY   = 'dhr_captured_requests';
const STATE_KEY     = 'dhr_recording_state';
const DHURANDHAR_URL = 'http://localhost:4444/api/security/import-browser-capture';

// ── Badge helpers ─────────────────────────────────────────────────────────────
async function updateBadge(tabId) {
    try {
        const data = await chrome.storage.local.get([STORAGE_KEY, STATE_KEY]);
        const requests = data[STORAGE_KEY] || [];
        const isRecording = data[STATE_KEY] !== false;

        const tabRequests = tabId
            ? requests.filter(r => r.tabId === tabId)
            : requests;

        const count = tabRequests.length;
        const text  = count > 0 ? (count > 999 ? '999+' : String(count)) : '';
        const color = isRecording ? '#00d4aa' : '#636e72';

        await chrome.action.setBadgeText({ text });
        await chrome.action.setBadgeBackgroundColor({ color });
    } catch {}
}

// ── Message handler ───────────────────────────────────────────────────────────
chrome.runtime.onMessage.addListener((msg, sender, sendResponse) => {
    (async () => {
        switch (msg.type) {

            case 'ADD_REQUESTS': {
                const data  = await chrome.storage.local.get(STORAGE_KEY);
                const existing = data[STORAGE_KEY] || [];
                const merged   = [...existing, ...msg.requests];
                await chrome.storage.local.set({ [STORAGE_KEY]: merged });
                await updateBadge(msg.tabId);
                sendResponse({ ok: true, total: merged.length });
                break;
            }

            case 'GET_REQUESTS': {
                const data = await chrome.storage.local.get(STORAGE_KEY);
                sendResponse({ requests: data[STORAGE_KEY] || [] });
                break;
            }

            case 'CLEAR_REQUESTS': {
                await chrome.storage.local.set({ [STORAGE_KEY]: [] });
                await updateBadge();
                sendResponse({ ok: true });
                break;
            }

            case 'SET_RECORDING': {
                await chrome.storage.local.set({ [STATE_KEY]: msg.value });
                await updateBadge();
                sendResponse({ ok: true });
                break;
            }

            case 'GET_STATE': {
                const data = await chrome.storage.local.get([STORAGE_KEY, STATE_KEY]);
                sendResponse({
                    isRecording: data[STATE_KEY] !== false,
                    count: (data[STORAGE_KEY] || []).length
                });
                break;
            }

            case 'SEND_TO_DHURANDHAR': {
                try {
                    const data     = await chrome.storage.local.get(STORAGE_KEY);
                    const requests = data[STORAGE_KEY] || [];

                    if (requests.length === 0) {
                        sendResponse({ ok: false, error: 'No captured requests' });
                        break;
                    }

                    const payload = buildDhurandharPayload(requests);

                    const res = await fetch(DHURANDHAR_URL, {
                        method:  'POST',
                        headers: { 'Content-Type': 'application/json' },
                        body:    JSON.stringify(payload),
                        signal:  AbortSignal.timeout(10000)
                    });

                    if (!res.ok) throw new Error(`HTTP ${res.status}`);
                    const json = await res.json();
                    sendResponse({ ok: true, result: json });
                } catch (e) {
                    sendResponse({ ok: false, error: e.message });
                }
                break;
            }

            case 'EXPORT_JSON': {
                const data     = await chrome.storage.local.get(STORAGE_KEY);
                const requests = data[STORAGE_KEY] || [];
                const payload  = buildDhurandharPayload(requests);
                sendResponse({ ok: true, json: JSON.stringify(payload, null, 2) });
                break;
            }

            default:
                sendResponse({ ok: false, error: 'Unknown message type' });
        }
    })();
    return true; // keep channel open for async
});

// ── Build Dhurandhar payload ──────────────────────────────────────────────────
function buildDhurandharPayload(requests) {
    const flows = detectFlows(requests);

    // Deduplicate endpoints
    const endpointMap = {};
    for (const r of requests) {
        const key = `${r.method}|${r.hostname}|${r.pathname}`;
        if (!endpointMap[key]) {
            endpointMap[key] = {
                method:   r.method,
                hostname: r.hostname,
                pathname: r.pathname,
                fullUrl:  r.url,
                count:    0,
                samples:  []
            };
        }
        endpointMap[key].count++;
        if (endpointMap[key].samples.length < 3) {
            endpointMap[key].samples.push({
                requestHeaders:  r.requestHeaders,
                requestBody:     r.requestBody,
                responseStatus:  r.responseStatus,
                responseBody:    r.responseBody ? r.responseBody.slice(0, 500) : ''
            });
        }
    }

    const hosts = [...new Set(requests.map(r => r.hostname))];

    return {
        source:      'browser-extension',
        version:     '1.0.0',
        capturedAt:  new Date().toISOString(),
        totalRequests: requests.length,
        hosts,
        endpoints:   Object.values(endpointMap),
        flows,
        rawRequests: requests.map(r => ({
            ...r,
            responseBody: r.responseBody ? r.responseBody.slice(0, 1000) : ''
        }))
    };
}

// ── Flow detection (time-gap based) ──────────────────────────────────────────
function detectFlows(requests) {
    if (requests.length === 0) return [];

    const sorted = [...requests].sort((a, b) => a.timestamp - b.timestamp);
    const flows  = [];
    let   current = [sorted[0]];
    const GAP_MS  = 3000; // 3s gap = new flow

    for (let i = 1; i < sorted.length; i++) {
        const gap = sorted[i].timestamp - sorted[i - 1].timestamp;
        if (gap > GAP_MS) {
            flows.push(buildFlow(current, flows.length + 1));
            current = [sorted[i]];
        } else {
            current.push(sorted[i]);
        }
    }
    if (current.length > 0) flows.push(buildFlow(current, flows.length + 1));
    return flows;
}

function buildFlow(reqs, flowId) {
    return {
        flowId,
        startTime:  new Date(reqs[0].timestamp).toISOString(),
        endTime:    new Date(reqs[reqs.length - 1].timestamp).toISOString(),
        pageUrl:    reqs[0].pageUrl || '',
        stepCount:  reqs.length,
        steps: reqs.map((r, i) => ({
            step:     i + 1,
            method:   r.method,
            url:      r.url,
            pathname: r.pathname,
            status:   r.responseStatus,
            duration: r.duration
        }))
    };
}

// ── Init ──────────────────────────────────────────────────────────────────────
chrome.runtime.onInstalled.addListener(async () => {
    await chrome.storage.local.set({
        [STORAGE_KEY]: [],
        [STATE_KEY]: true
    });
    await updateBadge();
});
