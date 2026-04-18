'use strict';

// ── Dhurandhar Recon — Panel JS ───────────────────────────────────────────────

// ── State ─────────────────────────────────────────────────────────────────────
let capturedRequests = [];
let isRecording      = true;
let activeHost       = 'all';
let selectedId       = null;
let activeDetailPane = 'overview';
let viewMode         = 'requests';

// ── Colors ────────────────────────────────────────────────────────────────────
const METHOD_COLORS = {
    GET:    { bg: '#1e3a5f', text: '#74b9ff' },
    POST:   { bg: '#1a2e1a', text: '#2ed573' },
    PUT:    { bg: '#2a1f00', text: '#fdcb6e' },
    PATCH:  { bg: '#2a2000', text: '#ffeaa7' },
    DELETE: { bg: '#2a1111', text: '#ff4757' },
    HEAD:   { bg: '#1a1a2e', text: '#a29bfe' },
    OPTIONS:{ bg: '#1a1a1a', text: '#636e72' }
};

function methodStyle(m) {
    const c = METHOD_COLORS[m] || { bg: '#1a1a2e', text: '#888' };
    return `background:${c.bg};color:${c.text};`;
}

function statusColor(s) {
    if (s >= 500) return '#ff4757';
    if (s >= 400) return '#e17055';
    if (s >= 300) return '#ffeaa7';
    if (s >= 200) return '#2ed573';
    return '#888';
}

function escH(s) {
    return String(s || '').replace(/&/g,'&amp;').replace(/</g,'&lt;').replace(/>/g,'&gt;').replace(/"/g,'&quot;');
}

function fmtSize(bytes) {
    if (!bytes) return '—';
    if (bytes < 1024) return bytes + 'B';
    return (bytes / 1024).toFixed(1) + 'KB';
}

function fmtTime(ms) {
    if (!ms) return '—';
    return Math.round(ms) + 'ms';
}

// ── Network capture ───────────────────────────────────────────────────────────
chrome.devtools.network.onRequestFinished.addListener(async (entry) => {
    if (!isRecording) return;

    const url = entry.request.url;
    if (!url.startsWith('http')) return;

    let parsed;
    try { parsed = new URL(url); } catch { return; }

    // Skip extension internal requests
    if (parsed.hostname === 'localhost' && parsed.port === '4444') return;

    // Get response body (async)
    let responseBody = '';
    try {
        responseBody = await new Promise((resolve) => {
            entry.getContent((content) => resolve(content || ''));
        });
    } catch {}

    // Get request body
    let requestBody = '';
    if (entry.request.postData) {
        requestBody = entry.request.postData.text || '';
        if (!requestBody && entry.request.postData.params) {
            requestBody = entry.request.postData.params
                .map(p => `${p.name}=${p.value}`).join('&');
        }
    }

    const reqHeaders = {};
    for (const h of (entry.request.headers || [])) {
        reqHeaders[h.name] = h.value;
    }
    const resHeaders = {};
    for (const h of (entry.response.headers || [])) {
        resHeaders[h.name] = h.value;
    }

    const captured = {
        id:              Date.now() + '_' + Math.random().toString(36).slice(2, 6),
        timestamp:       Date.now(),
        method:          entry.request.method,
        url,
        hostname:        parsed.hostname,
        pathname:        parsed.pathname,
        search:          parsed.search,
        requestHeaders:  reqHeaders,
        requestBody,
        responseStatus:  entry.response.status,
        responseHeaders: resHeaders,
        responseBody:    responseBody.slice(0, 5000),
        duration:        Math.round(entry.time || 0),
        size:            entry.response.content?.size || 0,
        mimeType:        entry.response.content?.mimeType || '',
        pageUrl:         '' // filled by content script if available
    };

    capturedRequests.push(captured);

    // Persist to service worker storage (fire and forget)
    chrome.runtime.sendMessage({ type: 'ADD_REQUESTS', requests: [captured] }).catch(() => {});

    render();
});

// ── Render ────────────────────────────────────────────────────────────────────
function getFilteredRequests() {
    const search = document.getElementById('searchInput').value.toLowerCase();
    const method = document.getElementById('methodFilter').value;
    const status = document.getElementById('statusFilter').value;

    return capturedRequests.filter(r => {
        if (activeHost !== 'all' && r.hostname !== activeHost) return false;
        if (method !== 'ALL' && r.method !== method) return false;
        if (status !== 'ALL') {
            const s = r.responseStatus;
            if (status === '2xx' && !(s >= 200 && s < 300)) return false;
            if (status === '3xx' && !(s >= 300 && s < 400)) return false;
            if (status === '4xx' && !(s >= 400 && s < 500)) return false;
            if (status === '5xx' && !(s >= 500)) return false;
        }
        if (search) {
            const haystack = `${r.url} ${r.method} ${r.responseStatus}`.toLowerCase();
            if (!haystack.includes(search)) return false;
        }
        return true;
    });
}

function render() {
    updateStats();
    updateHostList();

    const filtered = getFilteredRequests();
    document.getElementById('filteredCount').textContent =
        filtered.length !== capturedRequests.length
            ? `${filtered.length} / ${capturedRequests.length} shown`
            : `${capturedRequests.length} requests`;

    const empty   = document.getElementById('emptyState');
    const table   = document.getElementById('reqTable');
    const flowDiv = document.getElementById('flowView');
    const epDiv   = document.getElementById('endpointView');

    // Hide all views
    empty.style.display   = 'none';
    table.style.display   = 'none';
    flowDiv.style.display = 'none';
    epDiv.style.display   = 'none';

    if (capturedRequests.length === 0) {
        empty.style.display = 'flex';
        empty.style.flexDirection = 'column';
        empty.style.alignItems = 'center';
        return;
    }

    if (viewMode === 'requests') {
        table.style.display = '';
        renderRequestTable(filtered);
    } else if (viewMode === 'flows') {
        flowDiv.style.display = '';
        renderFlowView(filtered);
    } else if (viewMode === 'endpoints') {
        epDiv.style.display = '';
        renderEndpointView(filtered);
    }
}

function renderRequestTable(filtered) {
    const tbody = document.getElementById('reqBody');
    if (!filtered.length) {
        tbody.innerHTML = `<tr><td colspan="6" style="text-align:center;padding:30px;color:#444;">No matching requests</td></tr>`;
        return;
    }

    tbody.innerHTML = filtered.map((r, idx) => {
        const sc = statusColor(r.responseStatus);
        const ms = methodStyle(r.method);
        const isSelected = r.id === selectedId;
        return `<tr class="req-row${isSelected ? ' selected' : ''}" data-id="${r.id}">
            <td style="color:#636e72;">${idx + 1}</td>
            <td><span class="method-badge" style="${ms}">${r.method}</span></td>
            <td style="max-width:0;color:#e2e8f0;font-family:monospace;" title="${escH(r.url)}">
                <span style="color:#636e72;">${escH(r.hostname)}</span>${escH(r.pathname)}${r.search ? `<span style="color:#4a5568;">${escH(r.search.slice(0,30))}</span>` : ''}
            </td>
            <td><span class="status-badge" style="color:${sc};">${r.responseStatus || '—'}</span></td>
            <td style="color:#888;">${fmtTime(r.duration)}</td>
            <td style="color:#636e72;">${fmtSize(r.size)}</td>
        </tr>`;
    }).join('');

    // Row click → detail
    tbody.querySelectorAll('.req-row').forEach(row => {
        row.addEventListener('click', () => {
            const id = row.dataset.id;
            selectedId = id;
            const req = capturedRequests.find(r => r.id === id);
            if (req) showDetail(req);
            render();
        });
    });
}

function renderFlowView(filtered) {
    const el = document.getElementById('flowView');
    if (!filtered.length) {
        el.innerHTML = '<div style="text-align:center;padding:40px;color:#444;">No requests to show flows</div>';
        return;
    }

    const flows = detectFlows(filtered);
    el.innerHTML = '<div class="flow-container">' + flows.map((flow, fi) => `
        <div class="flow-card">
            <div class="flow-header">
                <span class="flow-id">FLOW-${fi + 1}</span>
                <span class="flow-meta">${flow.steps.length} steps</span>
                <span class="flow-meta" style="margin-left:auto;">${new Date(flow.startTime).toLocaleTimeString()}</span>
            </div>
            <div class="flow-steps">
                ${flow.steps.map((s, si) => {
                    const sc = statusColor(s.status);
                    const ms = methodStyle(s.method);
                    return `<div class="flow-step">
                        <span class="flow-step-num">${si + 1}</span>
                        <span class="method-badge" style="${ms};padding:1px 5px;font-size:9px;">${s.method}</span>
                        <span class="flow-step-url">${escH(s.pathname)}</span>
                        <span class="flow-step-status" style="color:${sc};">${s.status || '—'}</span>
                        <span style="color:#444;font-size:10px;min-width:50px;text-align:right;">${fmtTime(s.duration)}</span>
                    </div>`;
                }).join('')}
            </div>
        </div>
    `).join('') + '</div>';
}

function renderEndpointView(filtered) {
    const el = document.getElementById('endpointView');
    if (!filtered.length) {
        el.innerHTML = '<div style="text-align:center;padding:40px;color:#444;">No endpoints to show</div>';
        return;
    }

    const epMap = {};
    for (const r of filtered) {
        const key = `${r.method}|${r.hostname}|${r.pathname}`;
        if (!epMap[key]) epMap[key] = { method: r.method, hostname: r.hostname, pathname: r.pathname, count: 0, statuses: [] };
        epMap[key].count++;
        if (!epMap[key].statuses.includes(r.responseStatus)) epMap[key].statuses.push(r.responseStatus);
    }

    const eps = Object.values(epMap).sort((a, b) => b.count - a.count);
    el.innerHTML = `<div style="padding:12px;">
        <table style="width:100%;border-collapse:collapse;">
            <thead><tr>
                <th style="background:#0d1117;padding:7px 10px;text-align:left;font-size:10px;color:#74b9ff;border-bottom:1px solid #1e3a5f;">Method</th>
                <th style="background:#0d1117;padding:7px 10px;text-align:left;font-size:10px;color:#74b9ff;border-bottom:1px solid #1e3a5f;">Endpoint</th>
                <th style="background:#0d1117;padding:7px 10px;text-align:left;font-size:10px;color:#74b9ff;border-bottom:1px solid #1e3a5f;">Calls</th>
                <th style="background:#0d1117;padding:7px 10px;text-align:left;font-size:10px;color:#74b9ff;border-bottom:1px solid #1e3a5f;">Statuses</th>
            </tr></thead>
            <tbody>
                ${eps.map(ep => {
                    const ms = methodStyle(ep.method);
                    return `<tr style="border-bottom:1px solid #0f1629;">
                        <td style="padding:6px 10px;"><span class="method-badge" style="${ms}">${ep.method}</span></td>
                        <td style="padding:6px 10px;font-family:monospace;font-size:11px;color:#e2e8f0;">
                            <span style="color:#636e72;">${escH(ep.hostname)}</span>${escH(ep.pathname)}
                        </td>
                        <td style="padding:6px 10px;color:#00d4aa;font-weight:bold;">${ep.count}</td>
                        <td style="padding:6px 10px;">${ep.statuses.map(s => `<span style="color:${statusColor(s)};margin-right:4px;font-size:11px;">${s}</span>`).join('')}</td>
                    </tr>`;
                }).join('')}
            </tbody>
        </table>
    </div>`;
}

// ── Detail view ───────────────────────────────────────────────────────────────
function showDetail(r) {
    const panel = document.getElementById('detailPanel');
    panel.classList.remove('hidden');

    // Overview
    const sc = statusColor(r.responseStatus);
    const ms = methodStyle(r.method);
    document.getElementById('pane-overview').innerHTML = `
        <div class="url-display">${escH(r.url)}</div>
        <div class="meta-row">
            <span class="meta-tag"><span class="method-badge" style="${ms};padding:1px 5px;">${r.method}</span></span>
            <span class="meta-tag">Status: <strong style="color:${sc};">${r.responseStatus}</strong></span>
            <span class="meta-tag">Time: <strong>${fmtTime(r.duration)}</strong></span>
            <span class="meta-tag">Size: <strong>${fmtSize(r.size)}</strong></span>
            <span class="meta-tag">Host: <strong style="color:#74b9ff;">${escH(r.hostname)}</strong></span>
        </div>
        <div style="font-size:10px;color:#636e72;margin-top:6px;">
            Captured: ${new Date(r.timestamp).toLocaleTimeString()}
        </div>`;

    // Request body
    let reqBodyText = r.requestBody || '';
    try { reqBodyText = JSON.stringify(JSON.parse(reqBodyText), null, 2); } catch {}
    document.getElementById('pane-reqbody').innerHTML = reqBodyText
        ? `<pre class="code-block">${escH(reqBodyText)}</pre>`
        : '<div style="color:#444;padding:20px;text-align:center;">No request body</div>';

    // Response body
    let resBodyText = r.responseBody || '';
    try { resBodyText = JSON.stringify(JSON.parse(resBodyText), null, 2); } catch {}
    document.getElementById('pane-resbody').innerHTML = resBodyText
        ? `<pre class="code-block response">${escH(resBodyText.slice(0, 3000))}${resBodyText.length > 3000 ? '\n…[truncated]' : ''}</pre>`
        : '<div style="color:#444;padding:20px;text-align:center;">No response body captured</div>';

    // Headers
    const allHeaders = [
        '<div style="color:#00d4aa;font-size:10px;margin-bottom:6px;font-weight:bold;">REQUEST HEADERS</div>',
        '<pre class="code-block headers">' + escH(Object.entries(r.requestHeaders || {}).map(([k,v]) => `${k}: ${v}`).join('\n') || 'None') + '</pre>',
        '<div style="color:#00d4aa;font-size:10px;margin:10px 0 6px;font-weight:bold;">RESPONSE HEADERS</div>',
        '<pre class="code-block headers">' + escH(Object.entries(r.responseHeaders || {}).map(([k,v]) => `${k}: ${v}`).join('\n') || 'None') + '</pre>'
    ].join('');
    document.getElementById('pane-headers').innerHTML = allHeaders;

    // Show active pane
    showDetailPane(activeDetailPane);
}

function showDetailPane(paneName) {
    activeDetailPane = paneName;
    document.querySelectorAll('.detail-pane').forEach(p => p.classList.remove('active'));
    document.querySelectorAll('.detail-tab').forEach(t => t.classList.remove('active'));
    const pane = document.getElementById('pane-' + paneName);
    if (pane) pane.classList.add('active');
    document.querySelectorAll('.detail-tab').forEach(t => {
        if (t.dataset.pane === paneName) t.classList.add('active');
    });
}

// ── Stats + Host list ─────────────────────────────────────────────────────────
function updateStats() {
    document.getElementById('statTotal').textContent  = capturedRequests.length;
    const hosts = [...new Set(capturedRequests.map(r => r.hostname))];
    document.getElementById('statHosts').textContent  = hosts.length;
    document.getElementById('statFlows').textContent  = detectFlows(capturedRequests).length;
    const errors = capturedRequests.filter(r => r.responseStatus >= 400).length;
    document.getElementById('statErrors').textContent = errors;
    document.getElementById('hostCountAll').textContent = capturedRequests.length;

    // Bottom bar
    if (capturedRequests.length > 0) {
        const last = capturedRequests[capturedRequests.length - 1];
        document.getElementById('bottomInfo').innerHTML =
            `Last: <span style="color:#00d4aa;">${last.method} ${last.pathname}</span> — ${capturedRequests.length} total | ${hosts.length} host(s)`;
    }
}

function updateHostList() {
    const hosts = [...new Set(capturedRequests.map(r => r.hostname))];
    const hostList = document.getElementById('hostList');

    // Keep "All" item, rebuild rest
    const allItem = hostList.querySelector('[data-host="all"]');
    hostList.innerHTML = '';
    hostList.appendChild(allItem);

    for (const host of hosts) {
        const count = capturedRequests.filter(r => r.hostname === host).length;
        const item  = document.createElement('div');
        item.className = `host-item${activeHost === host ? ' active' : ''}`;
        item.dataset.host = host;
        item.innerHTML = `<div class="host-dot" style="background:#74b9ff;"></div>
            <span style="overflow:hidden;text-overflow:ellipsis;white-space:nowrap;flex:1;" title="${escH(host)}">${escH(host)}</span>
            <span class="host-count">${count}</span>`;
        item.addEventListener('click', () => {
            activeHost = host;
            document.querySelectorAll('.host-item').forEach(i => i.classList.remove('active'));
            item.classList.add('active');
            render();
        });
        hostList.appendChild(item);
    }

    // Update "All" active state
    allItem.classList.toggle('active', activeHost === 'all');
}

// ── Flow detection ────────────────────────────────────────────────────────────
function detectFlows(requests) {
    if (!requests.length) return [];
    const sorted  = [...requests].sort((a, b) => a.timestamp - b.timestamp);
    const flows   = [];
    let   current = [sorted[0]];
    const GAP     = 3000;
    for (let i = 1; i < sorted.length; i++) {
        if (sorted[i].timestamp - sorted[i-1].timestamp > GAP) {
            flows.push(buildFlow(current, flows.length + 1));
            current = [sorted[i]];
        } else {
            current.push(sorted[i]);
        }
    }
    if (current.length) flows.push(buildFlow(current, flows.length + 1));
    return flows;
}

function buildFlow(reqs, id) {
    return {
        flowId: id,
        startTime: new Date(reqs[0].timestamp).toISOString(),
        stepCount: reqs.length,
        pageUrl: reqs[0].pageUrl || '',
        steps: reqs.map((r, i) => ({
            step: i+1, method: r.method, url: r.url, pathname: r.pathname,
            status: r.responseStatus, duration: r.duration
        }))
    };
}

// ── Check Dhurandhar connection ───────────────────────────────────────────────
async function checkDhurandhar() {
    const el = document.getElementById('connStatus');
    try {
        const r = await fetch('http://localhost:4444/api/health', { signal: AbortSignal.timeout(2000) });
        if (r.ok) {
            el.innerHTML = '<span style="color:#2ed573;">● Connected</span>';
        } else {
            el.innerHTML = '<span style="color:#ffa502;">● Reachable</span>';
        }
    } catch {
        el.innerHTML = '<span style="color:#ff4757;">● Not running</span>';
    }
}

// ── Toast ─────────────────────────────────────────────────────────────────────
function showToast(msg, isError = false) {
    const el = document.getElementById('toast');
    el.textContent = msg;
    el.className = isError ? 'error' : '';
    el.style.display = 'block';
    clearTimeout(el._t);
    el._t = setTimeout(() => { el.style.display = 'none'; }, 4000);
}

// ── Event listeners ───────────────────────────────────────────────────────────

// Toggle recording
document.getElementById('btnToggleRec').addEventListener('click', () => {
    isRecording = !isRecording;
    const dot = document.getElementById('recDot');
    const btn = document.getElementById('btnToggleRec');
    if (isRecording) {
        dot.classList.remove('paused');
        btn.textContent = '⏸ Pause';
        showToast('Recording resumed');
    } else {
        dot.classList.add('paused');
        btn.textContent = '▶ Resume';
        showToast('Recording paused');
    }
    chrome.runtime.sendMessage({ type: 'SET_RECORDING', value: isRecording }).catch(() => {});
});

// Clear
document.getElementById('btnClear').addEventListener('click', () => {
    capturedRequests = [];
    selectedId = null;
    document.getElementById('detailPanel').classList.add('hidden');
    chrome.runtime.sendMessage({ type: 'CLEAR_REQUESTS' }).catch(() => {});
    render();
    showToast('All captured requests cleared');
});

// Export JSON
document.getElementById('btnExport').addEventListener('click', () => {
    if (capturedRequests.length === 0) {
        showToast('Nothing to export', true);
        return;
    }

    const flows    = detectFlows(capturedRequests);
    const epMap    = {};
    for (const r of capturedRequests) {
        const key = `${r.method}|${r.hostname}|${r.pathname}`;
        if (!epMap[key]) epMap[key] = { method: r.method, hostname: r.hostname, pathname: r.pathname, count: 0, samples: [] };
        epMap[key].count++;
        if (epMap[key].samples.length < 3) epMap[key].samples.push({ requestHeaders: r.requestHeaders, requestBody: r.requestBody, responseStatus: r.responseStatus, responseBody: (r.responseBody || '').slice(0, 500) });
    }

    const payload = {
        source: 'browser-extension',
        version: '1.0.0',
        capturedAt: new Date().toISOString(),
        totalRequests: capturedRequests.length,
        hosts: [...new Set(capturedRequests.map(r => r.hostname))],
        endpoints: Object.values(epMap),
        flows,
        rawRequests: capturedRequests.map(r => ({ ...r, responseBody: (r.responseBody || '').slice(0, 1000) }))
    };

    const blob = new Blob([JSON.stringify(payload, null, 2)], { type: 'application/json' });
    const url  = URL.createObjectURL(blob);
    const a    = document.createElement('a');
    a.href     = url;
    a.download = `dhurandhar-capture-${new Date().toISOString().slice(0,19).replace(/:/g,'-')}.json`;
    a.click();
    URL.revokeObjectURL(url);
    showToast(`Exported ${capturedRequests.length} requests`);
});

// Send to Dhurandhar
document.getElementById('btnSend').addEventListener('click', async () => {
    const btn = document.getElementById('btnSend');
    if (capturedRequests.length === 0) {
        showToast('No requests captured yet', true);
        return;
    }
    btn.disabled = true;
    btn.textContent = '⏳ Sending...';

    try {
        const flows = detectFlows(capturedRequests);
        const epMap = {};
        for (const r of capturedRequests) {
            const key = `${r.method}|${r.hostname}|${r.pathname}`;
            if (!epMap[key]) epMap[key] = { method: r.method, hostname: r.hostname, pathname: r.pathname, count: 0, samples: [] };
            epMap[key].count++;
            if (epMap[key].samples.length < 3) epMap[key].samples.push({ requestHeaders: r.requestHeaders, requestBody: r.requestBody, responseStatus: r.responseStatus, responseBody: (r.responseBody || '').slice(0, 500) });
        }

        const payload = {
            source: 'browser-extension',
            version: '1.0.0',
            capturedAt: new Date().toISOString(),
            totalRequests: capturedRequests.length,
            hosts: [...new Set(capturedRequests.map(r => r.hostname))],
            endpoints: Object.values(epMap),
            flows,
            rawRequests: capturedRequests.map(r => ({ ...r, responseBody: (r.responseBody || '').slice(0, 1000) }))
        };

        const res = await fetch('http://localhost:4444/api/security/import-browser-capture', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify(payload),
            signal: AbortSignal.timeout(10000)
        });

        if (!res.ok) throw new Error(`HTTP ${res.status}`);
        showToast(`✅ ${capturedRequests.length} requests sent to Dhurandhar!`);
    } catch (e) {
        showToast(`Failed: ${e.message} — Is Dhurandhar running?`, true);
    } finally {
        btn.disabled = false;
        btn.textContent = '🚀 Prepare to Scan';
    }
});

// Detail tabs
document.querySelectorAll('.detail-tab').forEach(tab => {
    tab.addEventListener('click', () => {
        if (tab.dataset.pane) showDetailPane(tab.dataset.pane);
    });
});

// Close detail
document.getElementById('detailClose').addEventListener('click', () => {
    document.getElementById('detailPanel').classList.add('hidden');
    selectedId = null;
    render();
});

// Host "All" click
document.querySelector('.host-item[data-host="all"]').addEventListener('click', () => {
    activeHost = 'all';
    document.querySelectorAll('.host-item').forEach(i => i.classList.remove('active'));
    document.querySelector('.host-item[data-host="all"]').classList.add('active');
    render();
});

// Filters
document.getElementById('searchInput').addEventListener('input', render);
document.getElementById('methodFilter').addEventListener('change', render);
document.getElementById('statusFilter').addEventListener('change', render);
document.getElementById('viewMode').addEventListener('change', e => {
    viewMode = e.target.value;
    render();
});

// ── Init ──────────────────────────────────────────────────────────────────────
checkDhurandhar();
setInterval(checkDhurandhar, 15000);
render();
