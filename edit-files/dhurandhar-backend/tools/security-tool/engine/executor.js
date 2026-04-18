'use strict';
/**
 * PART 7 + PART 8 — HTTP Executor
 * Makes real HTTP requests with retry, timeout, decompression.
 * All requests go through Node.js — zero CORS issues.
 */

const http  = require('http');
const https = require('https');
const zlib  = require('zlib');
const { URL } = require('url');

const DEFAULT_TIMEOUT = 8000;    // 8s per request (was 15s — caused multi-hour hangs on slow APIs)
const MAX_BODY_SIZE   = 1024 * 512; // 512 KB max response body

/**
 * Execute a single HTTP request.
 *
 * @param {object} req
 *   method, url, headers, body, timeout
 * @returns {Promise<{ status, headers, body, duration_ms, error }>}
 */
function executeRequest(req) {
    return new Promise(resolve => {
        const t0 = process.hrtime.bigint();

        let parsedUrl;
        try { parsedUrl = new URL(req.url); }
        catch (e) {
            return resolve({ status: 0, headers: {}, body: null, duration_ms: 0, error: `Invalid URL: ${req.url}` });
        }

        const lib  = parsedUrl.protocol === 'https:' ? https : http;
        const body = req.body ? (typeof req.body === 'string' ? req.body : JSON.stringify(req.body)) : null;

        const options = {
            hostname: parsedUrl.hostname,
            port:     parsedUrl.port || (parsedUrl.protocol === 'https:' ? 443 : 80),
            path:     parsedUrl.pathname + parsedUrl.search,
            method:   (req.method || 'GET').toUpperCase(),
            headers:  { ...(req.headers || {}) },
            timeout:  req.timeout || DEFAULT_TIMEOUT,
            agent:    false
        };

        if (body) {
            options.headers['Content-Type']   = options.headers['Content-Type'] || 'application/json';
            options.headers['Content-Length'] = Buffer.byteLength(body);
        }
        options.headers['Accept'] = options.headers['Accept'] || 'application/json';

        const httpReq = lib.request(options, res => {
            const enc    = (res.headers['content-encoding'] || '').toLowerCase();
            const stream = enc === 'gzip'    ? res.pipe(zlib.createGunzip())
                         : enc === 'deflate' ? res.pipe(zlib.createInflate())
                         : enc === 'br'      ? res.pipe(zlib.createBrotliDecompress())
                         : res;

            const chunks = [];
            let total    = 0;

            stream.on('data', chunk => {
                if (total < MAX_BODY_SIZE) {
                    chunks.push(chunk);
                    total += chunk.length;
                }
            });
            stream.on('end', () => {
                const ms   = Number(process.hrtime.bigint() - t0) / 1_000_000;
                const raw  = chunks.length ? Buffer.concat(chunks).toString('utf8') : null;
                let parsed = null;
                if (raw) {
                    try { parsed = JSON.parse(raw); } catch { parsed = raw; }
                }
                resolve({
                    status:      res.statusCode,
                    headers:     res.headers,
                    body:        parsed,
                    body_raw:    raw ? raw.slice(0, 8192) : null, // keep first 8KB for reports
                    duration_ms: Math.round(ms),
                    error:       null
                });
            });
            stream.on('error', err => {
                const ms = Number(process.hrtime.bigint() - t0) / 1_000_000;
                resolve({ status: res.statusCode || 0, headers: res.headers || {}, body: null, body_raw: null, duration_ms: Math.round(ms), error: err.message });
            });
        });

        httpReq.on('timeout', () => {
            httpReq.destroy();
            const ms = Number(process.hrtime.bigint() - t0) / 1_000_000;
            resolve({ status: 0, headers: {}, body: null, body_raw: null, duration_ms: Math.round(ms), error: 'TIMEOUT' });
        });
        httpReq.on('error', err => {
            const ms = Number(process.hrtime.bigint() - t0) / 1_000_000;
            resolve({ status: 0, headers: {}, body: null, body_raw: null, duration_ms: Math.round(ms), error: err.message });
        });

        if (body) httpReq.write(body);
        httpReq.end();
    });
}

/**
 * Execute with retry and exponential backoff.
 *
 * @param {object} req
 * @param {number} retries  - max retries (default 2)
 * @param {number} baseDelay - ms (default 500)
 */
async function executeWithRetry(req, retries = 1, baseDelay = 400) {
    // Default retries reduced from 2 → 1 (saves up to 8s per failed endpoint)
    // For a 773-endpoint scan, this alone saves ~50 minutes worst case
    let lastResult;
    for (let attempt = 0; attempt <= retries; attempt++) {
        lastResult = await executeRequest(req);
        // Retry only on network errors (status 0), not on HTTP errors
        if (lastResult.status !== 0 || attempt === retries) break;
        await sleep(baseDelay * Math.pow(2, attempt)); // exponential backoff: 400ms, 800ms
    }
    return lastResult;
}

/**
 * Build a request object from endpoint + resolved params + token.
 *
 * @param {object} endpoint     - normalized endpoint
 * @param {string} resolvedPath - path with params filled in
 * @param {string} baseUrl      - base URL
 * @param {string|null} token   - bearer token or null
 * @param {object|null} body    - request body
 * @param {object} extraHeaders - additional headers
 */
function buildRequest(endpoint, resolvedPath, baseUrl, token, body, extraHeaders = {}) {
    const url = baseUrl.replace(/\/$/, '') + resolvedPath;

    // extraHeaders may contain per-endpoint keyed sub-objects (e.g. "PUT /address/:id" → {...})
    // from repo-scanner. Extract: (1) flat valid headers, (2) headers for this specific endpoint.
    const epKey        = `${endpoint.method} ${endpoint.path}`;
    const epKeyResolved = `${endpoint.method} ${resolvedPath}`;
    const VALID_HEADER = /^[a-zA-Z0-9\-_]+$/;  // valid HTTP header token characters

    const headers = {};
    for (const [k, v] of Object.entries(extraHeaders || {})) {
        if (!VALID_HEADER.test(k)) {
            // This key looks like an endpoint key ("PUT /address/:id/default") — skip as header name.
            // But if it matches the current endpoint, merge its sub-headers in.
            if (k === epKey || k === epKeyResolved) {
                if (v && typeof v === 'object') Object.assign(headers, v);
            }
        } else {
            headers[k] = v;
        }
    }

    if (token) headers['Authorization'] = `Bearer ${token}`;

    return {
        method:  endpoint.method,
        url,
        headers,
        body:    body || null,
        timeout: DEFAULT_TIMEOUT
    };
}

/**
 * Build a cURL command from a request + response for reports.
 * Replaces localhost with UAT URL.
 */
function toCurl(req, uatUrl) {
    const displayUrl = uatUrl
        ? req.url.replace(/https?:\/\/localhost(:\d+)?/, uatUrl.replace(/\/$/, ''))
        : req.url;

    const parts = [`curl -X ${req.method} '${displayUrl}'`];

    Object.entries(req.headers || {}).forEach(([k, v]) => {
        parts.push(`  -H '${k}: ${v}'`);
    });

    if (req.body) {
        const bodyStr = typeof req.body === 'string' ? req.body : JSON.stringify(req.body);
        parts.push(`  -d '${bodyStr}'`);
    }

    return parts.join(' \\\n');
}

function sleep(ms) { return new Promise(r => setTimeout(r, ms)); }

module.exports = { executeRequest, executeWithRetry, buildRequest, toCurl, sleep };
