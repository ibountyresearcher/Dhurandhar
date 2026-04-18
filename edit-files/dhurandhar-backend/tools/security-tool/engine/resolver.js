'use strict';
/**
 * PART 3 + PART 4 — Path Param & Payload Resolver
 * Priority chain for resolving runtime inputs with ZERO guessing.
 */

// ── Lightweight JSONPath evaluator (no external deps) ────────────────────────
function jsonPath(obj, selector) {
    if (!selector || !obj) return undefined;
    // Normalize: $.data[0].id  →  ['data', '0', 'id']
    const path = selector
        .replace(/^\$\.?/, '')          // strip leading $. or $
        .replace(/\[(\d+)\]/g, '.$1')   // [0] → .0
        .split('.')
        .filter(Boolean);

    let cur = obj;
    for (const key of path) {
        if (cur === null || cur === undefined) return undefined;
        if (Array.isArray(cur)) {
            const idx = parseInt(key, 10);
            cur = isNaN(idx) ? cur.map(item => item[key]).filter(x => x !== undefined)[0] : cur[idx];
        } else {
            cur = cur[key];
        }
    }
    return cur;
}

// ── Context store: holds extracted values from previous responses ─────────────
class Context {
    constructor(userValues = {}) {
        this._store    = { ...userValues };
        this._responses = {}; // endpoint_key → { status, body, headers }
    }

    set(key, value)    { this._store[key] = value; }
    get(key)           { return this._store[key]; }
    has(key)           { return this._store[key] !== undefined; }

    setResponse(endpointKey, response) { this._responses[endpointKey] = response; }
    getResponse(endpointKey)           { return this._responses[endpointKey]; }

    // Extract a value from a stored response using JSONPath
    extractFrom(endpointKey, selector) {
        const resp = this._responses[endpointKey];
        if (!resp) return undefined;
        let body = resp.body;
        if (typeof body === 'string') {
            try { body = JSON.parse(body); } catch { return undefined; }
        }
        return jsonPath(body, selector);
    }

    dump() { return { ...this._store }; }
}

/**
 * PART 3 — Resolve path parameters using 6-priority chain.
 *
 * Priority:
 *   1. User-provided value (manual_values)
 *   2. Extract from previous API response (response_extract)
 *   3. Extract from POST response of creator endpoint
 *   4. Heuristic scan of all stored responses
 *   5. Static fallback value
 *   6. Unresolved → null (caller marks as PASS-N/A)
 *
 * @param {object}   endpoint  - normalized endpoint object
 * @param {object}   profile   - execution profile with resolver hints
 * @param {Context}  context   - shared context store
 * @returns {{ resolved_path: string, unresolved: string[], resolution_log: object[] }}
 */
function resolvePathParams(endpoint, profile, context) {
    let path            = endpoint.path;
    const unresolved    = [];
    const resolution_log = [];

    for (const param of (endpoint.path_params || [])) {
        let value  = null;
        let source = null;

        const hint = (profile.path_params || {})[param] || {};

        // Priority 1 — User-provided
        if (hint.resolver_type === 'manual' && hint.value !== undefined) {
            value  = String(hint.value);
            source = 'manual';
        }

        // Priority 2 — Response extract (explicit hint)
        if (!value && hint.resolver_type === 'response_extract' && hint.source_endpoint && hint.selector) {
            const extracted = context.extractFrom(hint.source_endpoint, hint.selector);
            if (extracted !== undefined) {
                value  = String(extracted);
                source = `response_extract:${hint.source_endpoint}:${hint.selector}`;
            }
        }

        // Priority 3 — Context store: resource-specific key first, then plain param.
        // /users/:id → checks 'users:id' before 'id' to avoid cross-resource reuse.
        if (!value) {
            const pathParts   = (endpoint.path || '').split('/');
            const paramIdx    = pathParts.indexOf(`:${param}`);
            const prevSegment = paramIdx > 0 ? pathParts[paramIdx - 1] : null;
            const resourceKey = prevSegment && !prevSegment.startsWith(':') ? `${prevSegment}:${param}` : null;

            if (resourceKey && context.has(resourceKey)) {
                value  = String(context.get(resourceKey));
                source = `context_store:${resourceKey}`;
            } else if (context.has(param)) {
                value  = String(context.get(param));
                source = 'context_store';
            }
        }

        // Priority 4 — Heuristic: scan all stored responses for common id fields
        if (!value) {
            const candidates = [`${param}`, 'id', `${param}_id`, 'data.id', 'data[0].id', 'result.id'];
            for (const selector of candidates) {
                // Try all stored responses
                const respKeys = Object.keys(context._responses);
                for (const key of respKeys) {
                    const extracted = context.extractFrom(key, selector);
                    if (extracted !== undefined && extracted !== null) {
                        value  = String(extracted);
                        source = `heuristic:${key}:${selector}`;
                        break;
                    }
                }
                if (value) break;
            }
        }

        // Priority 5 — Static fallback from profile
        if (!value && hint.fallback !== undefined) {
            value  = String(hint.fallback);
            source = 'static_fallback';
        }

        // Priority 6 — Unresolved
        if (!value) {
            unresolved.push(param);
            resolution_log.push({ param, resolved: false, reason: 'no_value_found' });
            continue;
        }

        // Replace :param and {param} in path
        path = path.replace(new RegExp(`:${param}(?=/|$)`, 'g'), value);
        path = path.replace(new RegExp(`\\{${param}\\}`, 'g'), value);
        resolution_log.push({ param, resolved: true, value, source });
    }

    return { resolved_path: path, unresolved, resolution_log };
}

/**
 * PART 4 — Resolve payload for POST/PUT endpoints.
 *
 * Priority:
 *   1. Manual payload (direct from profile)
 *   2. Parsed from OpenAPI / Swagger / Postman
 *   3. HAR / curl captured payload
 *   4. Inferred from GET response structure
 *   5. Adaptive: analyze 400/422 error messages for field hints
 *   6. null → no body sent
 *
 * @param {object}  endpoint
 * @param {object}  profile
 * @param {Context} context
 * @param {object}  sources  - { openapi, postman, har, curl } parsed payloads
 * @returns {{ body: object|null, source: string }}
 */
function resolvePayload(endpoint, profile, context, sources = {}) {
    if (!endpoint.requires_body) return { body: null, source: 'not_required' };

    const key = `${endpoint.method} ${endpoint.path}`;

    // Priority 1 — Manual template OR memory-injected payload (memory source must be checked here
    // or it falls through to OpenAPI/inference and is silently ignored)
    if (profile.body && profile.body.template &&
        (profile.body.source === 'manual_template' || profile.body.source === 'memory')) {
        return { body: profile.body.template, source: profile.body.source };
    }

    // Priority 2 — OpenAPI/Swagger/Postman parsed payloads
    if (sources.openapi && sources.openapi[key]) {
        return { body: sources.openapi[key], source: 'openapi' };
    }
    if (sources.postman && sources.postman[key]) {
        return { body: sources.postman[key], source: 'postman' };
    }

    // Priority 3 — HAR / curl
    if (sources.har && sources.har[key]) {
        return { body: sources.har[key], source: 'har' };
    }
    if (sources.curl && sources.curl[key]) {
        return { body: sources.curl[key], source: 'curl' };
    }

    // Priority 4 — Infer from GET response of same resource
    const resourcePath = endpoint.path.replace(/:[^/]+/g, '*').replace(/\*$/, '');
    const getKey       = `GET ${resourcePath}`;
    const getResp      = context.getResponse(getKey);
    if (getResp) {
        let body = getResp.body;
        if (typeof body === 'string') { try { body = JSON.parse(body); } catch { body = null; } }
        if (body) {
            const inferred = inferPayloadFromResponse(body);
            if (Object.keys(inferred).length > 0) {
                return { body: inferred, source: 'response_inference' };
            }
        }
    }

    // Priority 5 — Adaptive: check context for validation hints
    const errorHints = context.get(`${key}:validation_errors`);
    if (errorHints) {
        const adaptive = buildAdaptivePayload(errorHints);
        if (Object.keys(adaptive).length > 0) {
            return { body: adaptive, source: 'adaptive_learning' };
        }
    }

    // Priority 6 — No body
    return { body: null, source: 'unresolved' };
}

/**
 * Infer a minimal payload from a GET response object.
 * Picks writable-looking fields (strings, numbers) and sets placeholder values.
 */
function inferPayloadFromResponse(data) {
    const result = {};
    const obj    = Array.isArray(data) ? (data[0] || {}) : (data.data ? (Array.isArray(data.data) ? data.data[0] : data.data) : data);

    const SKIP = new Set(['id','_id','created_at','updated_at','created_by','deleted_at','__v']);

    if (typeof obj === 'object' && obj !== null) {
        Object.entries(obj).forEach(([k, v]) => {
            if (SKIP.has(k)) return;
            if (typeof v === 'string')  result[k] = `test_${k}`;
            if (typeof v === 'number')  result[k] = v;
            if (typeof v === 'boolean') result[k] = v;
        });
    }
    return result;
}

/**
 * Build payload from 400/422 validation error messages.
 * e.g. "field 'email' is required" → { email: "test@example.com" }
 */
function buildAdaptivePayload(errors) {
    const result  = {};
    const errStr  = JSON.stringify(errors).toLowerCase();

    const fieldMatches = errStr.match(/"(\w+)"\s*(is required|required|missing)/g) || [];
    fieldMatches.forEach(m => {
        const field = m.match(/"(\w+)"/)?.[1];
        if (field) {
            if (/email/.test(field))    result[field] = 'test@example.com';
            else if (/phone/.test(field)) result[field] = '+6281234567890';
            else if (/name/.test(field))  result[field] = 'Test User';
            else if (/id/.test(field))    result[field] = 1;
            else                          result[field] = `test_${field}`;
        }
    });
    return result;
}

module.exports = { Context, resolvePathParams, resolvePayload, jsonPath, inferPayloadFromResponse };
