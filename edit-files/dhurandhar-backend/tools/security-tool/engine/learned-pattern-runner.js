'use strict';
/**
 * Executes learned patterns in a controlled way.
 * No random fields are created: mutations are applied only to existing body/query
 * fields, dynamic IDs, or passive response checks that match learned evidence.
 */

const { executeWithRetry, buildRequest } = require('./executor');

async function runLearnedPatternChecks({
    endpoint,
    resolvedPath,
    baseUrl,
    token,
    sentBody,
    extraHeaders,
    scanConfig,
    withAuthResp,
    patterns
}) {
    const active = selectPatterns(endpoint, resolvedPath, sentBody, patterns, scanConfig);
    const results = [];
    for (const pattern of active) {
        const res = await runOne(pattern, { endpoint, resolvedPath, baseUrl, token, sentBody, extraHeaders, withAuthResp });
        if (res) results.push(res);
    }
    return results;
}

function selectPatterns(endpoint, resolvedPath, sentBody, patterns, scanConfig = {}) {
    const mode = String(scanConfig.execution_mode || 'MODERATE').toUpperCase();
    const limit = mode === 'FAST' ? 4 : mode === 'DEEP' ? 16 : 8;
    const enabled = new Set((scanConfig.enabled_categories || []).map(c => String(c).toUpperCase()));
    return (Array.isArray(patterns) ? patterns : [])
        .filter(p => !enabled.size || enabled.has(String(p.category || '').toUpperCase()))
        .map(p => ({ p, score: matchScore(p, endpoint, resolvedPath, sentBody) }))
        .filter(x => x.score >= 0.4)
        .sort((a, b) => (b.score * (b.p.priority || 1) * (b.p.confidence || 0.6)) - (a.score * (a.p.priority || 1) * (a.p.confidence || 0.6)))
        .slice(0, limit)
        .map(x => x.p);
}

function matchScore(pattern, endpoint, resolvedPath, sentBody) {
    const cat = String(pattern.category || '').toUpperCase();
    const hay = `${endpoint.method} ${endpoint.path} ${resolvedPath} ${JSON.stringify(sentBody || {})}`.toLowerCase();
    const hayNorm = normalizeIds(hay);
    let score = 0;
    (pattern.endpoint_hints || []).forEach(rawHint => {
        const hint = String(rawHint).replace(/^(GET|POST|PUT|PATCH|DELETE)\s+/i, '').toLowerCase();
        const hintPath = hint.split('?')[0];
        if (hintPath && (hay.includes(hintPath) || hayNorm.includes(normalizeIds(hintPath)))) score += 0.35;
    });
    if (['PII', 'SDE'].includes(cat)) score += 0.35; // passive response checks are safe
    if (['IDOR', 'BAC', 'AUTH'].includes(cat) && /\/\d+|\/:[a-z_]*id|\bid\b/i.test(resolvedPath + ' ' + endpoint.path)) score += 0.45;
    if (['XSS', 'SQLI', 'NOSQL', 'SSRF', 'JWT', 'BLA', 'MASS', 'FILE_UPLOAD'].includes(cat) && mutableFields(sentBody).length) score += 0.45;
    if (['XSS', 'SQLI', 'NOSQL', 'SSRF'].includes(cat) && /\?|search|filter|query|url|redirect|callback/i.test(resolvedPath)) score += 0.35;
    if (pattern.payload_hints?.length) score += 0.1;
    return Math.min(1, score);
}

async function runOne(pattern, ctx) {
    const cat = String(pattern.category || '').toUpperCase();
    if (['PII', 'SDE'].includes(cat)) return passiveCheck(pattern, ctx);

    const mutation = buildMutation(pattern, ctx);
    if (!mutation) return makeResult(pattern, ctx, 'PASS-N/A', ctx.withAuthResp?.status || 0, 'LEARNED_PATTERN_NA', 'No safe existing field matched this learned pattern');

    const req = buildRequest(ctx.endpoint, mutation.path || ctx.resolvedPath, ctx.baseUrl, ctx.token, mutation.body, ctx.extraHeaders);
    const resp = await executeWithRetry(req, 0);
    const finding = detectFinding(pattern, resp, mutation);
    return makeResult(
        pattern,
        ctx,
        finding.fail ? 'FAIL' : 'PASS',
        resp.status,
        'LEARNED_PATTERN',
        finding.explanation,
        { mutation, response_error: resp.error || null }
    );
}

function passiveCheck(pattern, ctx) {
    const bodyStr = JSON.stringify(ctx.withAuthResp?.body || '');
    const payloadHits = (pattern.payload_hints || []).filter(h => h && bodyStr.includes(String(h)));
    const evidenceHits = (pattern.evidence || []).filter(e => {
        const words = String(e).toLowerCase().match(/[a-z0-9_]{5,}/g) || [];
        return words.slice(0, 5).some(w => bodyStr.toLowerCase().includes(w));
    });
    const fail = payloadHits.length > 0 || evidenceHits.length > 1;
    return makeResult(
        pattern,
        ctx,
        fail ? 'FAIL' : 'PASS',
        ctx.withAuthResp?.status || 0,
        'LEARNED_PATTERN_PASSIVE',
        fail
            ? `Learned ${pattern.category} evidence matched response (${pattern.name})`
            : `Learned ${pattern.category} passive check did not match response`
    );
}

function buildMutation(pattern, ctx) {
    const payload = choosePayload(pattern);
    const cat = String(pattern.category || '').toUpperCase();

    if (withBodyObject(ctx.sentBody)) {
        const fields = mutableFields(ctx.sentBody, cat);
        if (!fields.length) return null;
        const field = fields[0];
        const body = JSON.parse(JSON.stringify(ctx.sentBody));
        setDeep(body, field.path, coercePayload(payload, field.value, cat));
        return { body, field: field.path.join('.'), payload, path: ctx.resolvedPath };
    }

    const queryParam = ctx.resolvedPath.match(/[?&]([^=&]+)=([^&]*)/);
    if (queryParam) {
        const key = queryParam[1];
        const re = new RegExp(`([?&]${escapeRegExp(key)}=)[^&]*`);
        return { body: null, field: key, payload, path: ctx.resolvedPath.replace(re, `$1${encodeURIComponent(payload)}`) };
    }

    if (['IDOR', 'BAC'].includes(cat) && /\/\d+(?=\/|$)/.test(ctx.resolvedPath)) {
        return { body: null, field: 'path_id', payload: '1', path: ctx.resolvedPath.replace(/\/\d+(?=\/|$)/, '/1') };
    }
    return null;
}

function choosePayload(pattern) {
    const cat = String(pattern.category || '').toUpperCase();
    const first = (pattern.payload_hints || []).find(Boolean);
    if (first) return String(first).slice(0, 180);
    const defaults = {
        XSS: '<script>alert(1)</script>',
        SQLI: "' OR '1'='1",
        NOSQL: '{"$ne":null}',
        SSRF: 'http://169.254.169.254/latest/meta-data/',
        JWT: 'alg:none',
        BLA: '-1',
        MASS: 'true',
        FILE_UPLOAD: '../test.php'
    };
    return defaults[cat] || 'learned-test';
}

function detectFinding(pattern, resp, mutation) {
    const cat = String(pattern.category || '').toUpperCase();
    const bodyStr = JSON.stringify(resp?.body || '');
    const status = Number(resp?.status || 0);
    if (resp?.error) return { fail: false, explanation: `Learned pattern request errored safely: ${resp.error}` };
    if (['SQLI'].includes(cat) && /sql syntax|mysql|postgres|sequelize|sqlite|odbc/i.test(bodyStr)) return { fail: true, explanation: `Learned SQLi pattern exposed SQL error after mutating ${mutation.field}` };
    if (['XSS', 'NOSQL', 'SSRF', 'JWT'].includes(cat) && mutation.payload && bodyStr.includes(String(mutation.payload))) return { fail: true, explanation: `Learned ${cat} payload reflected/accepted in response after mutating ${mutation.field}` };
    if (['IDOR', 'BAC', 'BLA', 'MASS', 'FILE_UPLOAD'].includes(cat) && status >= 200 && status < 300) return { fail: true, explanation: `Learned ${cat} mutation accepted with HTTP ${status}; verify server-side control on ${mutation.field}` };
    return { fail: false, explanation: `Learned ${cat} mutation rejected or not evidenced (HTTP ${status})` };
}

function makeResult(pattern, ctx, result, statusCode, testType, explanation, extra = {}) {
    return {
        testId: 0,
        method: ctx.endpoint.method,
        route: ctx.resolvedPath,
        category: String(pattern.category || 'LEARNED').toUpperCase(),
        testType,
        result,
        statusCode: statusCode || 0,
        explanation,
        pattern: pattern.attack_pattern || pattern.name,
        pattern_id: pattern.id,
        pattern_source: 'LEARNED_PATTERN',
        learned_pattern_name: pattern.name,
        learned_confidence: pattern.confidence,
        ...extra
    };
}

function withBodyObject(body) {
    return body && typeof body === 'object' && !Array.isArray(body);
}

function mutableFields(body, cat) {
    if (!withBodyObject(body)) return [];
    const fields = [];
    walk(body, [], fields);
    const c = String(cat || '').toUpperCase();
    if (c === 'SSRF') return fields.filter(f => /url|uri|redirect|callback|image|avatar|link/i.test(f.path.join('.')));
    if (c === 'JWT') return fields.filter(f => /token|jwt|authorization/i.test(f.path.join('.')));
    if (c === 'BLA') return fields.filter(f => /price|amount|total|discount|qty|quantity|status/i.test(f.path.join('.')));
    if (c === 'MASS') return fields.filter(f => /role|admin|permission|balance|points|status/i.test(f.path.join('.')));
    return fields.filter(f => ['string', 'number', 'boolean'].includes(typeof f.value));
}

function walk(obj, path, out) {
    Object.entries(obj || {}).forEach(([k, v]) => {
        const next = [...path, k];
        if (v && typeof v === 'object' && !Array.isArray(v)) walk(v, next, out);
        else out.push({ path: next, value: v });
    });
}

function setDeep(obj, path, value) {
    let cur = obj;
    path.slice(0, -1).forEach(k => { cur = cur[k]; });
    cur[path[path.length - 1]] = value;
}

function coercePayload(payload, oldValue, cat) {
    if (typeof oldValue === 'number') {
        const n = Number(payload);
        return Number.isFinite(n) ? n : (cat === 'BLA' ? -1 : 1);
    }
    if (typeof oldValue === 'boolean') return /true|1|admin|yes/i.test(String(payload));
    return String(payload);
}

function normalizeIds(value) {
    return String(value || '').replace(/\/[0-9a-f]{8,}(?=\/|$|\?)/gi, '/:id').replace(/\/\d+(?=\/|$|\?)/g, '/:id');
}

function escapeRegExp(value) {
    return String(value || '').replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
}

module.exports = { runLearnedPatternChecks };
