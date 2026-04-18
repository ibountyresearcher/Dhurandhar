'use strict';
/**
 * PART 1 — Endpoint Normalizer
 * Converts raw endpoint strings into structured objects.
 * Input:  "POST /users/:id/orders?include=items"
 * Output: { method, path, path_params, query_params, requires_auth, requires_body, raw }
 */

const METHODS_WITH_BODY = new Set(['POST', 'PUT', 'PATCH']);
const PUBLIC_PATTERNS   = [/\/public\//i, /\/health$/i, /\/ping$/i, /\/status$/i, /\/version$/i];

/**
 * Normalize a single endpoint string.
 * @param {string} raw - e.g. "GET /users/:id" or "POST /orders"
 * @returns {object} normalized endpoint
 */
function normalizeOne(raw) {
    const str    = (raw || '').trim();
    if (!str) return null;

    // Support  "GET /path"  or  "/path"  (default GET)
    const parts  = str.split(/\s+/);
    let method, path;

    if (parts.length >= 2 && ['GET','POST','PUT','DELETE','PATCH','HEAD','OPTIONS'].includes(parts[0].toUpperCase())) {
        method = parts[0].toUpperCase();
        path   = parts.slice(1).join('');
    } else {
        method = 'GET';
        path   = parts[0];
    }

    // Strip query string from path
    const [cleanPath, queryStr] = path.split('?');

    // Extract :param and {param} style path parameters
    const path_params = [];
    const paramRegex  = /:([a-zA-Z_][a-zA-Z0-9_]*)|{([a-zA-Z_][a-zA-Z0-9_]*)}/g;
    let match;
    while ((match = paramRegex.exec(cleanPath)) !== null) {
        path_params.push(match[1] || match[2]);
    }

    // Extract query parameter names
    const query_params = [];
    if (queryStr) {
        queryStr.split('&').forEach(p => {
            const key = p.split('=')[0];
            if (key) query_params.push(key);
        });
    }

    // Heuristic: is auth required?
    const requires_auth = !PUBLIC_PATTERNS.some(r => r.test(cleanPath));

    // Does this method typically require a body?
    const requires_body = METHODS_WITH_BODY.has(method);

    return {
        method,
        path:         cleanPath,
        path_params,
        query_params,
        requires_auth,
        requires_body,
        raw:          str
    };
}

/**
 * Normalize an array of raw endpoint strings.
 * Skips blank lines and comment lines (#).
 * @param {string|string[]} input
 * @returns {object[]} array of normalized endpoints
 */
function normalize(input) {
    const lines = Array.isArray(input)
        ? input
        : String(input).split('\n');

    return lines
        .map(l => l.trim())
        .filter(l => l && !l.startsWith('#'))
        .map(normalizeOne)
        .filter(Boolean);
}

/**
 * Infer which path_params an endpoint *provides* to others.
 * e.g. POST /users  → provides "user.id", "id"
 * @param {object} ep - normalized endpoint
 * @returns {string[]} provided variable names
 */
function inferProvides(ep) {
    const provides = [];
    // POST endpoints often create resources → provide id from response
    if (ep.method === 'POST') {
        const resource = ep.path.split('/').filter(Boolean).pop();
        if (resource && !resource.startsWith(':')) {
            provides.push(`${resource}.id`);
            provides.push('id');
        }
    }
    // GET list endpoints provide ids too
    if (ep.method === 'GET' && ep.path_params.length === 0) {
        const resource = ep.path.split('/').filter(Boolean).pop();
        if (resource) {
            provides.push(`${resource}.id`);
            provides.push('id');
        }
    }
    return [...new Set(provides)];
}

/**
 * Infer which variables an endpoint *requires*.
 * @param {object} ep - normalized endpoint
 * @returns {string[]} required variable names
 */
function inferRequires(ep) {
    return ep.path_params.map(p => p);
}

module.exports = { normalize, normalizeOne, inferProvides, inferRequires };
