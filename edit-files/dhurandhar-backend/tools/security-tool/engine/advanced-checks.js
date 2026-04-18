'use strict';
/**
 * Advanced Active Probe Checks
 * Sends live HTTP probes to detect vulnerabilities that cannot be found from
 * response analysis alone.
 *
 * New probes added from real-world issues:
 *   - BLA payment/shipping bypass flag injection (BLA-001/002)
 *   - GWP/gift-with-purchase ID manipulation (BLA business impact)
 *   - Race condition on flash-sale/vote/claim endpoints (BLA-006/007)
 *   - NoSQL operator injection probe — $gt/$ne/$where (NOSQL-001/002)
 *   - Auth header bypass — SOC-PLATFORM, X-Internal, X-Role (AUTH-002)
 *   - XSS expanded: callback_url/redirect_url + SSTI probe + more payloads
 *   - Existing: SQLi, SSRF, rate burst, CSRF, WebSocket, file upload, GraphQL
 */

const { executeWithRetry, buildRequest } = require('./executor');

// ── Probe payloads ────────────────────────────────────────────────────────────
const SQL_PAYLOADS  = ["' OR '1'='1", "'; SELECT 1--", "' OR 1=1--"];
const XSS_PAYLOADS  = [
    '<img src=x onerror=alert(1)>',
    '"><script>alert(1)</script>',
    "javascript:alert(document.cookie)"
];
const SSTI_PROBE    = '{{7*7}}';   // if response contains "49" → SSTI confirmed
const SSRF_PAYLOAD  = 'http://127.0.0.1:1/';

const SQL_ERRORS = [
    /sql syntax/i, /mysql/i, /mariadb/i, /postgres/i, /sqlite/i,
    /ora-\d+/i, /odbc/i, /sequelize/i, /knex/i, /syntax error at or near/i,
    /pg\s+error|typeorm.*error|prisma.*error/i
];

const SSRF_ERRORS = [
    /127\.0\.0\.1/i, /localhost/i, /econnrefused/i, /connection refused/i,
    /private address/i, /metadata/i, /169\.254\.169\.254/i
];

// ── Helpers ───────────────────────────────────────────────────────────────────
function isEnabled(scanConfig, category, flag) {
    if (flag && scanConfig[flag] === true) return true;
    const cats = (scanConfig.enabled_categories || []).map(c => String(c).toLowerCase());
    return cats.includes(category);
}

function makeResult(endpoint, route, category, result, statusCode, testType, explanation, extra = {}) {
    return {
        method:     endpoint.method,
        route,
        category:   category.toUpperCase(),
        testType,
        result,
        statusCode: statusCode || 0,
        explanation,
        pattern:    explanation,
        ...extra
    };
}

function responseText(resp) {
    if (!resp) return '';
    return [
        resp.error || '',
        typeof resp.body_raw === 'string' ? resp.body_raw : '',
        typeof resp.body === 'string' ? resp.body : JSON.stringify(resp.body || '')
    ].join(' ');
}

function cloneBody(body) {
    if (!body || typeof body !== 'object' || Array.isArray(body)) return null;
    try { return JSON.parse(JSON.stringify(body)); } catch { return null; }
}

function mutateFirstMatching(body, matcher, value) {
    const cloned = cloneBody(body);
    if (!cloned) return null;
    let changed = false;
    for (const key of Object.keys(cloned)) {
        if (changed) break;
        if (matcher(key, cloned[key])) { cloned[key] = value; changed = true; }
    }
    return changed ? cloned : null;
}

function withQuery(baseUrl, route, key, value) {
    try {
        const url = new URL(baseUrl.replace(/\/$/, '') + route);
        url.searchParams.set(key, value);
        return url.toString();
    } catch { return null; }
}

function isSensitiveRateRoute(route) {
    return /login|otp|verify|register|forgot|reset|password|search/i.test(route);
}

function isUrlSink(endpoint, body) {
    const route = endpoint.path || '';
    if (/url|uri|callback|redirect|webhook|avatar|image|fetch|proxy/i.test(route)) return true;
    if (!body || typeof body !== 'object') return false;
    return Object.keys(body).some(k => /url|uri|callback|redirect|webhook|avatar|image|link|target/i.test(k));
}

// ─────────────────────────────────────────────────────────────────────────────
// EXISTING CHECKS (hardened)
// ─────────────────────────────────────────────────────────────────────────────

async function runSqlInjectionCheck(endpoint, route, baseUrl, token, sentBody, extraHeaders) {
    const probes = [];
    const targetParam = (endpoint.query_params && endpoint.query_params[0]) ||
        (/search|filter|query|find|q=/i.test(route) ? 'q' : null);

    if (endpoint.method === 'GET' && targetParam) {
        const url = withQuery(baseUrl, route, targetParam, SQL_PAYLOADS[0]);
        if (url) probes.push({ req: { method: 'GET', url, headers: token ? { Authorization: `Bearer ${token}` } : {}, timeout: 5000 }, probe: targetParam });
    }

    const mutatedBody = mutateFirstMatching(sentBody, (_k, v) => typeof v === 'string' || typeof v === 'number', SQL_PAYLOADS[0]);
    if (mutatedBody && ['POST', 'PUT', 'PATCH'].includes(endpoint.method)) {
        probes.push({ req: buildRequest(endpoint, route, baseUrl, token, mutatedBody, extraHeaders), probe: 'body' });
    }

    if (probes.length === 0) {
        return makeResult(endpoint, route, 'SQLI', 'PASS-N/A', 0, 'SQL_INJECT', 'No query/body injection point detected for SQLi probe');
    }

    for (const probe of probes.slice(0, 2)) {
        const resp = await executeWithRetry(probe.req, 0);
        if (SQL_ERRORS.some(r => r.test(responseText(resp)))) {
            return makeResult(endpoint, route, 'SQLI', 'FAIL', resp.status, 'SQL_INJECT',
                `SQLi CRITICAL: SQL error signature exposed after ${probe.probe} injection`);
        }
    }
    return makeResult(endpoint, route, 'SQLI', 'PASS', 0, 'SQL_INJECT', 'SQLi probe did not expose SQL error signatures');
}

async function runSsrfCheck(endpoint, route, baseUrl, token, sentBody, extraHeaders) {
    if (!isUrlSink(endpoint, sentBody)) {
        return makeResult(endpoint, route, 'SSRF', 'PASS-N/A', 0, 'SSRF_PROBE', 'No URL/callback sink detected for SSRF probe');
    }

    const param = (endpoint.query_params || []).find(k => /url|uri|callback|redirect|webhook|avatar|image|link|target/i.test(k)) || 'url';
    let req;
    if (endpoint.method === 'GET') {
        const url = withQuery(baseUrl, route, param, SSRF_PAYLOAD);
        if (!url) return makeResult(endpoint, route, 'SSRF', 'PASS-N/A', 0, 'SSRF_PROBE', 'Could not construct SSRF probe URL');
        req = { method: 'GET', url, headers: token ? { Authorization: `Bearer ${token}` } : {}, timeout: 5000 };
    } else {
        const body = mutateFirstMatching(sentBody || { url: '' }, k => /url|uri|callback|redirect|webhook|avatar|image|link|target/i.test(k), SSRF_PAYLOAD) || { url: SSRF_PAYLOAD };
        req = buildRequest(endpoint, route, baseUrl, token, body, extraHeaders);
    }

    const resp = await executeWithRetry(req, 0);
    const text = responseText(resp);
    if (SSRF_ERRORS.some(r => r.test(text)) || (resp.status >= 200 && resp.status < 300)) {
        return makeResult(endpoint, route, 'SSRF', 'FAIL', resp.status, 'SSRF_PROBE',
            'SSRF: Endpoint accepted or processed an internal URL probe');
    }
    return makeResult(endpoint, route, 'SSRF', 'PASS', resp.status, 'SSRF_PROBE', 'SSRF probe rejected or not processed');
}

async function runRateBurstCheck(endpoint, route, baseUrl, token, sentBody, extraHeaders) {
    if (!isSensitiveRateRoute(route)) {
        return makeResult(endpoint, route, 'RATE', 'PASS-N/A', 0, 'RATE_BURST', 'Not a rate-limit-sensitive route; burst test skipped');
    }
    const req = buildRequest(endpoint, route, baseUrl, token, sentBody, extraHeaders);
    req.timeout = 5000;
    const responses = await Promise.all(Array.from({ length: 10 }, () => executeWithRetry(req, 0)));
    const statuses  = responses.map(r => r.status);
    const has429    = statuses.some(s => s === 429);
    return makeResult(endpoint, route, 'RATE', has429 ? 'PASS' : 'FAIL', statuses[0] || 0, 'RATE_BURST',
        has429 ? `Rate limiting triggered: ${statuses.join(',')}` : `RATE: No 429 in 10-request burst: ${statuses.join(',')}`,
        { burst_statuses: statuses });
}

function runCsrfCheck(endpoint, route, withAuthResp) {
    if (!['POST', 'PUT', 'PATCH', 'DELETE'].includes(endpoint.method)) {
        return makeResult(endpoint, route, 'CSRF', 'PASS-N/A', 0, 'CSRF_HEADERS', 'Read-only method; CSRF check not applicable');
    }
    const headers    = withAuthResp?.headers || {};
    const cors       = String(headers['access-control-allow-origin'] || '');
    const setCookie  = String(headers['set-cookie'] || '');
    const hasSameSite = /samesite=(lax|strict)/i.test(setCookie);
    const wildcardCors = cors === '*';
    if (wildcardCors || (setCookie && !hasSameSite)) {
        return makeResult(endpoint, route, 'CSRF', 'FAIL', withAuthResp?.status, 'CSRF_HEADERS',
            'CSRF: State-changing endpoint has weak CSRF/CORS cookie protections (wildcard CORS or missing SameSite)');
    }
    return makeResult(endpoint, route, 'CSRF', 'PASS', withAuthResp?.status, 'CSRF_HEADERS', 'No weak CSRF/CORS header pattern detected');
}

function runWebSocketDetect(endpoint, route, withAuthResp) {
    const text = responseText(withAuthResp);
    if (/ws:\/\//i.test(text)) {
        return makeResult(endpoint, route, 'WEBSOCKET', 'FAIL', withAuthResp?.status, 'WS_DETECT',
            'Insecure ws:// endpoint exposed in response');
    }
    if (/wss:\/\//i.test(text) || /websocket|socket\.io|\/ws\b|\/socket\b/i.test(route)) {
        return makeResult(endpoint, route, 'WEBSOCKET', 'PASS-N/A', withAuthResp?.status, 'WS_DETECT',
            'WebSocket surface detected — verify origin validation and authentication on WebSocket handshake');
    }
    return null;
}

// ── XSS Injection — expanded with callback_url, redirect_url, SSTI probes ────
async function runXssInjectionCheck(endpoint, route, baseUrl, token) {
    const routeLower = (route + ' ' + (endpoint.query_params || []).join(',')).toLowerCase();
    const isSearchSink   = /search|query|filter|name|q=|keyword|term/i.test(routeLower);
    const isRedirectSink = /callback_url|redirect_url|next_url|return_url|next=|return=|redirect=/i.test(routeLower);

    if (!isSearchSink && !isRedirectSink && endpoint.method !== 'GET') {
        return makeResult(endpoint, route, 'XSS', 'PASS-N/A', 0, 'XSS_INJECT', 'No reflected-input surface detected for XSS probe');
    }

    // XSS-001: Test redirect sink with javascript: URI (callback_url → XSS)
    if (isRedirectSink) {
        const paramName = (endpoint.query_params || []).find(p =>
            /callback_url|redirect_url|next|return|redirect/i.test(p)) || 'callback_url';
        const url = withQuery(baseUrl, route, paramName, "javascript:alert(document.cookie)");
        if (url) {
            const resp = await executeWithRetry({ method: 'GET', url, headers: token ? { Authorization: `Bearer ${token}` } : {}, timeout: 5000 }, 0);
            const text = responseText(resp);
            if (/javascript:alert|javascript:/i.test(text)) {
                return makeResult(endpoint, route, 'XSS', 'FAIL', resp.status, 'XSS_REDIRECT',
                    `XSS/Open Redirect: '${paramName}' reflects javascript: URI — open redirect + XSS possible`);
            }
        }
    }

    if (!isSearchSink) {
        return makeResult(endpoint, route, 'XSS', 'PASS-N/A', 0, 'XSS_INJECT', 'Redirect sink probe passed; no search input surface detected');
    }

    const param = (endpoint.query_params && endpoint.query_params[0]) || 'q';

    // SSTI probe: {{7*7}} → if response contains "49", SSTI confirmed (SSTI-001)
    const sstiUrl = withQuery(baseUrl, route, param, SSTI_PROBE);
    if (sstiUrl) {
        const sstiResp = await executeWithRetry({ method: 'GET', url: sstiUrl, headers: token ? { Authorization: `Bearer ${token}` } : {}, timeout: 5000 }, 0);
        const sstiText = responseText(sstiResp);
        if (/\b49\b/.test(sstiText)) {
            return makeResult(endpoint, route, 'XSS', 'FAIL', sstiResp.status, 'SSTI_INJECT',
                'SSTI CRITICAL: {{7*7}} evaluated to 49 — Server-Side Template Injection confirmed; RCE possible');
        }
    }

    // XSS payloads
    for (const payload of XSS_PAYLOADS) {
        const xssUrl = withQuery(baseUrl, route, param, payload);
        if (!xssUrl) continue;
        const resp = await executeWithRetry({ method: 'GET', url: xssUrl, headers: token ? { Authorization: `Bearer ${token}` } : {}, timeout: 5000 }, 0);
        const text = responseText(resp);
        if (text.includes(payload) || /onerror=alert\(1\)/i.test(text) || /<script>/i.test(text)) {
            return makeResult(endpoint, route, 'XSS', 'FAIL', resp.status, 'XSS_INJECT',
                `XSS: Payload reflected in response — ${payload.slice(0, 60)}`);
        }
    }

    return makeResult(endpoint, route, 'XSS', 'PASS', 0, 'XSS_INJECT', 'XSS/SSTI probes did not reflect or evaluate');
}

// ── BLA: Negative/manipulated value mutation (existing, hardened) ─────────────
async function runBlaMutationCheck(endpoint, route, baseUrl, token, sentBody, extraHeaders) {
    if (!['POST', 'PUT', 'PATCH'].includes(endpoint.method)) {
        return makeResult(endpoint, route, 'BLA', 'PASS-N/A', 0, 'BLA_MUTATION', 'Non-mutating method; BLA mutation skipped');
    }
    const body = mutateFirstMatching(sentBody, k => /price|amount|total|discount|quantity|qty|balance/i.test(k), -1);
    if (!body) {
        return makeResult(endpoint, route, 'BLA', 'PASS-N/A', 0, 'BLA_MUTATION', 'No business-critical numeric field detected for mutation');
    }
    for (const key of Object.keys(body)) {
        if (/price|amount|total|quantity|qty|balance/i.test(key)) body[key] = -1;
        if (/discount/i.test(key)) body[key] = 100;
    }
    const resp    = await executeWithRetry(buildRequest(endpoint, route, baseUrl, token, body, extraHeaders), 0);
    const accepted = resp.status >= 200 && resp.status < 300;
    return makeResult(endpoint, route, 'BLA', accepted ? 'FAIL' : 'PASS', resp.status, 'BLA_MUTATION',
        accepted ? 'BLA: Negative price / 100% discount value accepted — server-side validation missing' : 'BLA mutation rejected');
}

// ─────────────────────────────────────────────────────────────────────────────
// NEW CHECKS (from real-world issues)
// ─────────────────────────────────────────────────────────────────────────────

// ── BLA-001/002: Payment/shipping bypass flag injection ───────────────────────
// Injects bypass_payment, free_shipping, is_free, direct_update into
// checkout/order/cart body and checks if server accepts it (200 response).
async function runBlaPaymentBypassCheck(endpoint, route, baseUrl, token, sentBody, extraHeaders) {
    if (!['POST', 'PUT', 'PATCH'].includes(endpoint.method)) {
        return makeResult(endpoint, route, 'BLA', 'PASS-N/A', 0, 'BLA_BYPASS_FLAGS', 'Non-mutating method; payment bypass check skipped');
    }
    if (!/checkout|order|cart|payment|purchase|buy/.test(route.toLowerCase())) {
        return makeResult(endpoint, route, 'BLA', 'PASS-N/A', 0, 'BLA_BYPASS_FLAGS', 'Not a checkout/order/payment endpoint; bypass flag check skipped');
    }

    const baseBody = cloneBody(sentBody) || {};
    const bypassFlags = [
        { key: 'bypass_payment', value: true },
        { key: 'free_shipping',  value: true },
        { key: 'is_free',        value: true },
        { key: 'skip_payment',   value: true },
        { key: 'direct_update',  value: true }
    ];

    for (const flag of bypassFlags) {
        const testBody = { ...baseBody, [flag.key]: flag.value };
        const req      = buildRequest(endpoint, route, baseUrl, token, testBody, extraHeaders);
        req.timeout    = 6000;
        const resp     = await executeWithRetry(req, 0);

        if (resp.status >= 200 && resp.status < 300) {
            const respStr  = JSON.stringify(resp.body || '');
            const zeroTotal = /"(?:total|grand_total|amount_due|final_price)"\s*:\s*0\b/.test(respStr);
            return makeResult(endpoint, route, 'BLA', 'FAIL', resp.status, 'BLA_BYPASS_FLAGS',
                `BLA CRITICAL: '${flag.key}: true' accepted${zeroTotal ? ' — zero total in response (free order possible)' : ' — payment/shipping bypass flag not rejected'}`);
        }
    }
    return makeResult(endpoint, route, 'BLA', 'PASS', 0, 'BLA_BYPASS_FLAGS', 'Payment bypass flags rejected by server');
}

// ── GWP / Gift-With-Purchase ID manipulation ──────────────────────────────────
// Checks if a GWP/gift field in checkout body can be replaced with arbitrary ID.
// Direct business loss: free products claimed via ID manipulation.
async function runBlaGwpCheck(endpoint, route, baseUrl, token, sentBody, extraHeaders) {
    if (!['POST', 'PUT', 'PATCH'].includes(endpoint.method)) {
        return makeResult(endpoint, route, 'BLA', 'PASS-N/A', 0, 'BLA_GWP', 'Non-mutating method; GWP check skipped');
    }
    if (!/checkout|order|cart/.test(route.toLowerCase()) || !sentBody || typeof sentBody !== 'object') {
        return makeResult(endpoint, route, 'BLA', 'PASS-N/A', 0, 'BLA_GWP', 'No checkout context or body; GWP check skipped');
    }

    const sentKeys = Object.keys(sentBody);
    const gwpKey   = sentKeys.find(k => /gwp|gift|free_item|complimentary|freebie/i.test(k));
    if (!gwpKey) {
        return makeResult(endpoint, route, 'BLA', 'PASS-N/A', 0, 'BLA_GWP', 'No GWP fields in request body; check skipped');
    }

    const manipulated = { ...cloneBody(sentBody), [gwpKey]: 'MANIPULATED_GWP_9999' };
    const req         = buildRequest(endpoint, route, baseUrl, token, manipulated, extraHeaders);
    req.timeout       = 6000;
    const resp        = await executeWithRetry(req, 0);
    const accepted    = resp.status >= 200 && resp.status < 300;

    return makeResult(endpoint, route, 'BLA', accepted ? 'FAIL' : 'PASS', resp.status, 'BLA_GWP',
        accepted ? 'BLA CRITICAL: Manipulated GWP ID accepted — verify server validates GWP eligibility server-side' : 'GWP ID manipulation rejected');
}

// ── BLA-006/007: Race condition — flash sale, vote, limited claim ─────────────
// Sends 5 concurrent POST requests. If >1 succeed, race condition exists.
// Business impact: overselling, duplicate vote/claim, unlimited coupon use.
async function runRaceConditionCheck(endpoint, route, baseUrl, token, sentBody, extraHeaders) {
    if (endpoint.method !== 'POST') {
        return makeResult(endpoint, route, 'BLA', 'PASS-N/A', 0, 'RACE_CONDITION', 'Non-POST method; race condition check skipped');
    }
    if (!/flash.?sale|flash|claim|vote|poll|survey|redeem|coupon.*apply|voucher.*use/.test(route.toLowerCase())) {
        return makeResult(endpoint, route, 'BLA', 'PASS-N/A', 0, 'RACE_CONDITION', 'Not a race-condition-sensitive endpoint; check skipped');
    }

    const req  = buildRequest(endpoint, route, baseUrl, token, sentBody, extraHeaders);
    req.timeout = 6000;
    const responses    = await Promise.all(Array.from({ length: 5 }, () => executeWithRetry(req, 0)));
    const statuses     = responses.map(r => r.status);
    const successCount = statuses.filter(s => s >= 200 && s < 300).length;

    if (successCount > 1) {
        return makeResult(endpoint, route, 'BLA', 'FAIL', statuses[0], 'RACE_CONDITION',
            `BLA CRITICAL: Race condition — ${successCount}/5 concurrent requests succeeded (expected max 1) — possible overselling/double-claim`,
            { race_statuses: statuses });
    }
    return makeResult(endpoint, route, 'BLA', 'PASS', statuses[0] || 0, 'RACE_CONDITION',
        `Race condition test passed — ${successCount}/5 concurrent requests succeeded`,
        { race_statuses: statuses });
}

// ── NOSQL-001/002: MongoDB operator injection probe ───────────────────────────
// Probes GET endpoints with $gt/$ne operators and POST login with injection body.
async function runNoSqlOperatorCheck(endpoint, route, baseUrl, token, sentBody, extraHeaders) {
    // GET: inject MongoDB operators as query params
    if (endpoint.method === 'GET') {
        const operators = [
            { param: '_id[$gt]',    value: '000000000000000000000000' },
            { param: 'status[$ne]', value: 'active' }
        ];
        for (const op of operators) {
            const url = withQuery(baseUrl, route, op.param, op.value);
            if (!url) continue;
            try {
                const req  = { method: 'GET', url, headers: token ? { Authorization: `Bearer ${token}` } : {}, timeout: 6000 };
                const resp = await executeWithRetry(req, 0);
                if (resp.status === 200 && Array.isArray(resp.body) && resp.body.length > 0) {
                    const respStr = JSON.stringify(resp.body);
                    if (/"email"|"phone"|"user_id"|"address"/.test(respStr)) {
                        return makeResult(endpoint, route, 'NOSQL', 'FAIL', resp.status, 'NOSQL_OPERATOR',
                            `NoSQL CRITICAL: MongoDB operator '${op.param}' accepted — returns cross-user PII data (${resp.body.length} records) — ownership filter bypassed`);
                    }
                    return makeResult(endpoint, route, 'NOSQL', 'FAIL', resp.status, 'NOSQL_OPERATOR',
                        `NoSQL: MongoDB operator '${op.param}' accepted — verify ownership filtering is applied after query`);
                }
            } catch { /* skip */ }
        }
    }

    // POST login: NoSQL authentication bypass — {"email":{"$gt":""},"password":{"$gt":""}}
    if (endpoint.method === 'POST' && /login|auth\/sign|auth\/token/.test(route)) {
        const nosqlPayload = { email: { '$gt': '' }, password: { '$gt': '' } };
        const req  = buildRequest(endpoint, route, baseUrl, null, nosqlPayload, extraHeaders);
        req.timeout = 6000;
        const resp  = await executeWithRetry(req, 0);
        if (resp.status === 200) {
            const respStr = JSON.stringify(resp.body || '');
            if (/"token"|"access_token"|"jwt"|"session"/.test(respStr)) {
                return makeResult(endpoint, route, 'NOSQL', 'FAIL', resp.status, 'NOSQL_LOGIN_BYPASS',
                    'NoSQL CRITICAL: Login accepted MongoDB operator injection and returned auth token — authentication bypass confirmed');
            }
        }
        return makeResult(endpoint, route, 'NOSQL', 'PASS', 0, 'NOSQL_LOGIN_BYPASS', 'NoSQL login bypass probe rejected');
    }

    return makeResult(endpoint, route, 'NOSQL', 'PASS-N/A', 0, 'NOSQL_OPERATOR', 'No NoSQL injection surface detected for probe');
}

// ── AUTH-002: Custom privilege header bypass ──────────────────────────────────
// Tests SOC-PLATFORM: admin, X-Internal: true, X-Role: admin etc.
// Based on SC-658: SOC-PLATFORM header bypassed access control.
async function runAuthHeaderBypassCheck(endpoint, route, baseUrl, token, sentBody, extraHeaders) {
    if (!/admin|internal|management|staff|dashboard|backoffice/.test(route.toLowerCase())) {
        return makeResult(endpoint, route, 'BAC', 'PASS-N/A', 0, 'AUTH_HEADER_BYPASS', 'Not an admin/internal route; header bypass check skipped');
    }

    // Get baseline: no token, no special headers → should be 401/403
    const baselineReq     = buildRequest(endpoint, route, baseUrl, null, sentBody, extraHeaders);
    baselineReq.timeout   = 5000;
    const baseline        = await executeWithRetry(baselineReq, 0);
    const accessDenied    = [401, 403, 404].includes(baseline.status);

    if (!accessDenied) {
        return makeResult(endpoint, route, 'BAC', 'PASS-N/A', baseline.status, 'AUTH_HEADER_BYPASS',
            'Endpoint already accessible without token; header bypass check not applicable');
    }

    const bypassHeaders = [
        { 'SOC-PLATFORM': 'admin' },
        { 'X-Internal': 'true' },
        { 'X-Admin': '1' },
        { 'X-Role': 'admin' },
        { 'X-User-Role': 'admin' }
    ];

    for (const hdrSet of bypassHeaders) {
        const hdrName = Object.keys(hdrSet)[0];
        const req     = buildRequest(endpoint, route, baseUrl, null, sentBody, { ...extraHeaders, ...hdrSet });
        req.timeout   = 5000;
        const resp    = await executeWithRetry(req, 0);
        if (resp.status >= 200 && resp.status < 300) {
            return makeResult(endpoint, route, 'BAC', 'FAIL', resp.status, 'AUTH_HEADER_BYPASS',
                `BAC CRITICAL: Header '${hdrName}: ${hdrSet[hdrName]}' bypassed access control on admin/internal endpoint — no cryptographic binding`);
        }
    }

    return makeResult(endpoint, route, 'BAC', 'PASS', baseline.status, 'AUTH_HEADER_BYPASS',
        'No header-based access control bypass detected');
}

// ── File upload security check (existing) ────────────────────────────────────
async function runFileUploadCheck(endpoint, route, baseUrl, token, extraHeaders) {
    if (!['POST', 'PUT', 'PATCH'].includes(endpoint.method) ||
        !/upload|file|image|media|document|attachment/i.test(route)) {
        return makeResult(endpoint, route, 'FILE_UPLOAD', 'PASS-N/A', 0, 'FILE_UPLOAD', 'No file-upload route detected');
    }
    const boundary = '----security-scan-boundary';
    const body = [
        `--${boundary}`,
        'Content-Disposition: form-data; name="file"; filename="../shell.php.jpg"',
        'Content-Type: image/jpeg',
        '',
        '<?php echo "security_test_probe"; ?>',
        `--${boundary}--`,
        ''
    ].join('\r\n');
    const req = buildRequest(endpoint, route, baseUrl, token, body, extraHeaders);
    req.headers['Content-Type'] = `multipart/form-data; boundary=${boundary}`;
    delete req.headers['Content-Length'];
    const resp     = await executeWithRetry(req, 0);
    const accepted = resp.status >= 200 && resp.status < 300;
    return makeResult(endpoint, route, 'FILE_UPLOAD', accepted ? 'FAIL' : 'PASS', resp.status, 'FILE_UPLOAD',
        accepted ? 'FILE_UPLOAD: Path-traversal/PHP filename accepted — verify extension whitelist and path normalization' : 'File upload test rejected');
}

// ─────────────────────────────────────────────────────────────────────────────
// MAIN DISPATCHER — runs all relevant checks per endpoint
// ─────────────────────────────────────────────────────────────────────────────

async function runEndpointAdvancedChecks({ endpoint, resolvedPath, baseUrl, token, sentBody, extraHeaders, scanConfig, withAuthResp }) {
    const checks = [];

    // Injection
    if (isEnabled(scanConfig, 'sqli', 'sql_inject'))
        checks.push(runSqlInjectionCheck(endpoint, resolvedPath, baseUrl, token, sentBody, extraHeaders));

    if (isEnabled(scanConfig, 'ssrf', 'ssrf_probe'))
        checks.push(runSsrfCheck(endpoint, resolvedPath, baseUrl, token, sentBody, extraHeaders));

    // NoSQL injection probe (runs whenever nosql category enabled)
    if (isEnabled(scanConfig, 'nosql'))
        checks.push(runNoSqlOperatorCheck(endpoint, resolvedPath, baseUrl, token, sentBody, extraHeaders));

    // Auth / BAC
    if (scanConfig.csrf_check)
        checks.push(Promise.resolve(runCsrfCheck(endpoint, resolvedPath, withAuthResp)));

    if (scanConfig.ws_detect) {
        const wsResult = runWebSocketDetect(endpoint, resolvedPath, withAuthResp);
        if (wsResult) checks.push(Promise.resolve(wsResult));
    }

    // Auth header bypass (admin/internal routes)
    if (isEnabled(scanConfig, 'bac'))
        checks.push(runAuthHeaderBypassCheck(endpoint, resolvedPath, baseUrl, token, sentBody, extraHeaders));

    // XSS + SSTI (expanded: callback_url, redirect_url, SSTI probe)
    if (isEnabled(scanConfig, 'xss'))
        checks.push(runXssInjectionCheck(endpoint, resolvedPath, baseUrl, token));

    // BLA checks (highest priority — multiple probes)
    if (isEnabled(scanConfig, 'bla')) {
        checks.push(runBlaMutationCheck(endpoint, resolvedPath, baseUrl, token, sentBody, extraHeaders));
        checks.push(runBlaPaymentBypassCheck(endpoint, resolvedPath, baseUrl, token, sentBody, extraHeaders));
        checks.push(runBlaGwpCheck(endpoint, resolvedPath, baseUrl, token, sentBody, extraHeaders));
        checks.push(runRaceConditionCheck(endpoint, resolvedPath, baseUrl, token, sentBody, extraHeaders));
    }

    // Rate burst (auth/search endpoints)
    if (scanConfig.rate_burst)
        checks.push(runRateBurstCheck(endpoint, resolvedPath, baseUrl, token, sentBody, extraHeaders));

    // File upload
    if (scanConfig.file_upload_tests)
        checks.push(runFileUploadCheck(endpoint, resolvedPath, baseUrl, token, extraHeaders));

    const settled = await Promise.allSettled(checks);
    return settled
        .filter(r => r.status === 'fulfilled' && r.value)
        .map(r => r.value);
}

// ── GraphQL checks (existing) ─────────────────────────────────────────────────
async function runGraphQLChecks(baseUrl, token, scanConfig) {
    if (!scanConfig.graphql_tests) return [];
    const endpoint    = { method: 'POST', path: '/graphql' };
    const headers     = token ? { Authorization: `Bearer ${token}` } : {};
    const introspection = { query: '{ __schema { queryType { name } mutationType { name } } }' };
    const batch         = [{ query: '{ __typename }' }, { query: '{ __typename }' }];

    const introResp  = await executeWithRetry(buildRequest(endpoint, '/graphql', baseUrl, token, introspection, headers), 0);
    const introText  = responseText(introResp);
    const results    = [];

    if (introResp.status >= 200 && introResp.status < 300 && /__schema|queryType|mutationType/i.test(introText)) {
        results.push(makeResult(endpoint, '/graphql', 'GRAPHQL', 'FAIL', introResp.status, 'GRAPHQL_INTROSPECTION',
            'GraphQL introspection enabled — schema fully exposed; disable in production'));
    } else {
        results.push(makeResult(endpoint, '/graphql', 'GRAPHQL', 'PASS', introResp.status, 'GRAPHQL_INTROSPECTION',
            'GraphQL introspection not exposed'));
    }

    const batchResp     = await executeWithRetry(buildRequest(endpoint, '/graphql', baseUrl, token, batch, headers), 0);
    const batchAccepted = batchResp.status >= 200 && batchResp.status < 300 && Array.isArray(batchResp.body);
    results.push(makeResult(endpoint, '/graphql', 'GRAPHQL', batchAccepted ? 'FAIL' : 'PASS', batchResp.status, 'GRAPHQL_BATCH',
        batchAccepted ? 'GraphQL batch query accepted — verify batching/DoS controls' : 'GraphQL batch query rejected'));

    return results;
}

module.exports = { runEndpointAdvancedChecks, runGraphQLChecks };
