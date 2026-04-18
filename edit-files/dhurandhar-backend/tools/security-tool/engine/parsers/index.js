'use strict';
/**
 * PART 2 — Input Parsers
 * Parse OpenAPI/Swagger, Postman Collection v2, HAR, and cURL into
 * a unified format that the resolver can consume.
 * Zero external dependencies.
 */

// ── OPENAPI / SWAGGER PARSER ─────────────────────────────────────────────────

/**
 * Parse OpenAPI 2.x (Swagger) or 3.x JSON/object.
 * Returns:
 *   - endpoints: normalized endpoint strings ["GET /users/:id", ...]
 *   - payloads:  { "POST /users": { ...example_body } }
 */
function parseOpenAPI(doc) {
    if (!doc) return { endpoints: [], payloads: {} };
    if (typeof doc === 'string') { try { doc = JSON.parse(doc); } catch { return { endpoints: [], payloads: {} }; } }
    if (typeof doc !== 'object') return { endpoints: [], payloads: {} };

    const endpoints = [];
    const payloads  = {};
    const basePath  = doc.basePath || '';  // Swagger 2.x
    const servers   = doc.servers || [];
    const paths     = doc.paths || {};

    Object.entries(paths).forEach(([rawPath, pathItem]) => {
        // Convert OpenAPI {param} to :param style
        const path = (basePath + rawPath).replace(/\{([^}]+)\}/g, ':$1');

        ['get','post','put','patch','delete','head','options'].forEach(method => {
            const op = pathItem[method];
            if (!op) return;

            endpoints.push(`${method.toUpperCase()} ${path}`);

            // Extract example request body
            const body = extractOpenAPIBody(op, doc);
            if (body) {
                payloads[`${method.toUpperCase()} ${path}`] = body;
            }
        });
    });

    return { endpoints, payloads };
}

function extractOpenAPIBody(operation, doc) {
    // OpenAPI 3.x
    if (operation.requestBody) {
        const content = operation.requestBody.content || {};
        const jsonContent = content['application/json'] || content['*/*'] || Object.values(content)[0];
        if (jsonContent) {
            if (jsonContent.example) return jsonContent.example;
            if (jsonContent.schema)  return schemaToExample(jsonContent.schema, doc);
        }
    }

    // Swagger 2.x: body parameter
    const bodyParam = (operation.parameters || []).find(p => p.in === 'body');
    if (bodyParam) {
        if (bodyParam.schema) return schemaToExample(bodyParam.schema, doc);
    }

    return null;
}

/**
 * Generate a minimal example object from a JSON Schema.
 * Supports $ref resolution (single level).
 */
function schemaToExample(schema, doc) {
    if (!schema || typeof schema !== 'object') return null;

    // Resolve $ref
    if (schema.$ref) {
        schema = resolveRef(schema.$ref, doc);
        if (!schema) return null;
    }

    if (schema.example !== undefined) return schema.example;

    if (schema.type === 'object' || schema.properties) {
        const result = {};
        Object.entries(schema.properties || {}).forEach(([key, prop]) => {
            const resolvedProp = prop.$ref ? resolveRef(prop.$ref, doc) : prop;
            if (!resolvedProp) return;
            if (resolvedProp.example !== undefined) result[key] = resolvedProp.example;
            else if (resolvedProp.default !== undefined) result[key] = resolvedProp.default;
            else result[key] = typeDefault(resolvedProp.type, resolvedProp.format, key);
        });
        return Object.keys(result).length > 0 ? result : null;
    }

    if (schema.type === 'array' && schema.items) {
        const item = schemaToExample(schema.items, doc);
        return item ? [item] : [];
    }

    return typeDefault(schema.type, schema.format, '');
}

function resolveRef(ref, doc) {
    // Handle "#/definitions/Foo" and "#/components/schemas/Foo"
    const parts = ref.replace(/^#\//, '').split('/');
    let cur = doc;
    for (const p of parts) {
        if (!cur) return null;
        cur = cur[p];
    }
    return cur || null;
}

function typeDefault(type, format, key) {
    if (type === 'string') {
        if (format === 'email')    return 'test@example.com';
        if (format === 'date')     return '2024-01-01';
        if (format === 'date-time') return '2024-01-01T00:00:00Z';
        if (/phone|mobile/.test(key)) return '+6281234567890';
        if (/name/.test(key))     return 'Test User';
        return `test_${key || 'value'}`;
    }
    if (type === 'integer' || type === 'number') return 1;
    if (type === 'boolean') return true;
    if (type === 'array')   return [];
    if (type === 'object')  return {};
    return null;
}

// ── POSTMAN COLLECTION v2 PARSER ─────────────────────────────────────────────

/**
 * Parse Postman Collection v2 / v2.1 JSON.
 * Returns: { endpoints, payloads }
 */
function parsePostman(collection) {
    if (!collection) return { endpoints: [], payloads: {} };
    if (typeof collection === 'string') { try { collection = JSON.parse(collection); } catch { return { endpoints: [], payloads: {} }; } }
    if (!collection.item) return { endpoints: [], payloads: {} };

    const endpoints = [];
    const payloads  = {};

    function processItems(items, prefix = '') {
        (items || []).forEach(item => {
            // Folder
            if (item.item) {
                processItems(item.item, prefix);
                return;
            }
            // Request
            const req = item.request;
            if (!req) return;

            const method = (req.method || 'GET').toUpperCase();
            const rawUrl = typeof req.url === 'string' ? req.url : (req.url && req.url.raw) || '';
            const path   = postmanUrlToPath(rawUrl);

            if (!path) return;
            endpoints.push(`${method} ${path}`);

            // Body
            if (req.body) {
                const body = parsePostmanBody(req.body);
                if (body) payloads[`${method} ${path}`] = body;
            }
        });
    }

    processItems(collection.item);
    return { endpoints, payloads };
}

function postmanUrlToPath(raw) {
    try {
        // Strip {{variable}} base URLs
        const withoutBase = raw.replace(/^\{\{[^}]+\}\}/, '').replace(/^https?:\/\/[^/]+/, '');
        // Convert :param style (already correct) or {{param}} to :param
        const path = withoutBase.replace(/\{\{([^}]+)\}\}/g, ':$1').split('?')[0];
        return path.startsWith('/') ? path : '/' + path;
    } catch { return null; }
}

function parsePostmanBody(body) {
    if (!body || !body.mode) return null;
    try {
        if (body.mode === 'raw' && body.raw) {
            return JSON.parse(body.raw);
        }
        if (body.mode === 'urlencoded') {
            const result = {};
            (body.urlencoded || []).forEach(p => { result[p.key] = p.value; });
            return Object.keys(result).length ? result : null;
        }
    } catch { return null; }
    return null;
}

// ── HAR PARSER ───────────────────────────────────────────────────────────────

/**
 * Parse HTTP Archive (HAR) format.
 * Returns: { endpoints, payloads }
 */
function parseHAR(har) {
    if (!har) return { endpoints: [], payloads: {} };
    if (typeof har === 'string') { try { har = JSON.parse(har); } catch { return { endpoints: [], payloads: {} }; } }
    if (!har.log || !har.log.entries) return { endpoints: [], payloads: {} };

    const endpoints = [];
    const payloads  = {};
    const seen      = new Set();

    har.log.entries.forEach(entry => {
        const req  = entry.request;
        if (!req) return;

        const method = (req.method || 'GET').toUpperCase();
        let path;
        try {
            const u = new URL(req.url);
            path = u.pathname + u.search;
        } catch { return; }

        // Normalize dynamic segments (numeric IDs → :id)
        const normPath = normalizePath(path);
        const key      = `${method} ${normPath}`;
        if (seen.has(key)) return;
        seen.add(key);

        endpoints.push(key);

        // Body
        if (req.postData && req.postData.text) {
            try {
                const body = JSON.parse(req.postData.text);
                payloads[key] = body;
            } catch { /* not JSON */ }
        }
    });

    return { endpoints, payloads };
}

function normalizePath(path) {
    return path
        .split('?')[0]                              // remove query string
        .replace(/\/\d+/g, '/:id')                 // /123 → /:id
        .replace(/\/[0-9a-f]{24}/g, '/:id')        // /mongodb-objectid → /:id
        .replace(/\/[0-9a-f-]{36}/g, '/:id');      // /uuid → /:id
}

// ── CURL PARSER ───────────────────────────────────────────────────────────────

/**
 * Parse a cURL command string into an endpoint + payload.
 * Returns: { endpoints, payloads, headers }
 *
 * Supports: -X METHOD, -H 'Header: Value', -d 'body', --data, --data-raw, URL
 */
function parseCURL(curlStr) {
    if (!curlStr || typeof curlStr !== 'string') return { endpoints: [], payloads: {}, headers: {} };

    const endpoints = [];
    const payloads  = {};
    const headers   = {};
    let method      = 'GET';
    let url         = null;
    let bodyStr     = null;

    // Tokenize (handle quoted args)
    const tokens = tokenizeCurl(curlStr);
    let i        = 0;

    while (i < tokens.length) {
        const t = tokens[i];

        if (t === 'curl') { i++; continue; }

        // Method
        if (t === '-X' || t === '--request') {
            method = (tokens[++i] || 'GET').toUpperCase();
            i++; continue;
        }

        // Header
        if (t === '-H' || t === '--header') {
            const h = tokens[++i] || '';
            const colon = h.indexOf(':');
            if (colon > 0) {
                headers[h.slice(0, colon).trim()] = h.slice(colon + 1).trim();
            }
            i++; continue;
        }

        // Body
        if (t === '-d' || t === '--data' || t === '--data-raw' || t === '--data-binary') {
            bodyStr = tokens[++i] || null;
            if (method === 'GET') method = 'POST'; // implies POST
            i++; continue;
        }

        // Skip flags without arguments we don't care about
        if (t.startsWith('-')) { i++; continue; }

        // URL — first non-flag token
        if (!url && (t.startsWith('http://') || t.startsWith('https://'))) {
            url = t;
        }

        i++;
    }

    if (!url) return { endpoints: [], payloads: {}, headers: {} };

    try {
        const u    = new URL(url);
        const path = u.pathname + u.search;
        const key  = `${method} ${path}`;
        endpoints.push(key);

        if (bodyStr) {
            try { payloads[key] = JSON.parse(bodyStr); } catch { /* not JSON */ }
        }

        return { endpoints, payloads, headers };
    } catch { return { endpoints: [], payloads: {}, headers: {} }; }
}

function tokenizeCurl(str) {
    const tokens = [];
    let   buf    = '';
    let   quote  = null;

    for (let i = 0; i < str.length; i++) {
        const ch = str[i];
        if (quote) {
            if (ch === quote && str[i - 1] !== '\\') {
                tokens.push(buf);
                buf   = '';
                quote = null;
            } else {
                buf += ch;
            }
        } else if (ch === '"' || ch === "'") {
            quote = ch;
        } else if (ch === ' ' || ch === '\t' || ch === '\n' || ch === '\\') {
            if (buf) { tokens.push(buf); buf = ''; }
        } else {
            buf += ch;
        }
    }
    if (buf) tokens.push(buf);
    return tokens;
}

// ── UNIFIED PARSE ────────────────────────────────────────────────────────────

/**
 * Parse all available sources and return a merged sources object.
 * @param {object} input  - { openapi?, postman?, har?, curl? }  (all optional, raw parsed JSON or string)
 * @returns {object} { endpoints, openapi, postman, har, curl, headers }
 */
function parseAll(input = {}) {
    if (!input || typeof input !== 'object') input = {};
    const result = {
        endpoints: [],
        openapi:   {},
        postman:   {},
        har:       {},
        curl:      {},
        headers:   {}
    };

    if (input.openapi) {
        const p = parseOpenAPI(input.openapi);
        result.endpoints.push(...p.endpoints);
        Object.assign(result.openapi, p.payloads);
    }

    if (input.postman) {
        const p = parsePostman(input.postman);
        result.endpoints.push(...p.endpoints);
        Object.assign(result.postman, p.payloads);
    }

    if (input.har) {
        const p = parseHAR(input.har);
        result.endpoints.push(...p.endpoints);
        Object.assign(result.har, p.payloads);
    }

    if (input.curl) {
        const p = parseCURL(input.curl);
        result.endpoints.push(...p.endpoints);
        Object.assign(result.curl, p.payloads);
        Object.assign(result.headers, p.headers);
    }

    // Deduplicate endpoints
    result.endpoints = [...new Set(result.endpoints)];

    return result;
}

module.exports = { parseOpenAPI, parsePostman, parseHAR, parseCURL, parseAll };
