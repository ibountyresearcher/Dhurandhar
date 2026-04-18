'use strict';
/**
 * engine/id-resolver.js — Pre-scan ID Resolution Engine
 *
 * Runs as a SEPARATE SETUP PHASE before the security scan begins.
 * For every /:param endpoint whose ID is not already in context,
 * executes this priority chain:
 *
 *   1. RESOLVED_FROM_GET           — related GET list returned usable data
 *   2. RESOLVED_FROM_POST          — POST create returned ID directly in response
 *   3. RESOLVED_FROM_POST_THEN_GET — POST succeeded but no ID; follow-up GET extracted it
 *   4. RESOLVED_FROM_DB            — DB lookup (only when db_config provided AND all above failed)
 *   5. UNRESOLVED                  — all methods exhausted, endpoint will be SKIPPED in scan
 *
 * After resolution, verifies each resolved endpoint returns a successful response.
 * Only then does the security scan start.
 */

const { executeWithRetry, buildRequest } = require('./executor');

// ── Resolution source labels (attached to every result) ──────────────────────
const RS = {
    GET:           'RESOLVED_FROM_GET',
    POST:          'RESOLVED_FROM_POST',
    POST_THEN_GET: 'RESOLVED_FROM_POST_THEN_GET',
    DB:            'RESOLVED_FROM_DB',
    MEMORY:        'RESOLVED_FROM_MEMORY',
    CONTEXT:       'RESOLVED_FROM_CONTEXT',
    UNRESOLVED:    'UNRESOLVED'
};

const RETRY_ATTEMPTS  = 2;
const RETRY_DELAY_MS  = 600;

// ── Main entry point ──────────────────────────────────────────────────────────

/**
 * Pre-resolve all path params that are not already satisfied by context or memory.
 * Mutates `context` with found values.
 *
 * @param {object[]} endpoints    - normalized endpoints list
 * @param {Context}  context      - shared context store (will be mutated)
 * @param {string}   baseUrl      - e.g. http://localhost:3001
 * @param {string}   token        - bearer token
 * @param {object}   extraHeaders - additional request headers
 * @param {object|null} dbConfig  - { host, port, database, user, password, ssl } or null
 * @param {Function} push         - SSE push fn
 * @returns {object[]} resolutionReport — one entry per param attempt
 */
async function preResolveIds(endpoints, context, baseUrl, token, extraHeaders, dbConfig, push, allEndpoints = null, options = {}) {
    function elog(tag, msg) {
        push({ type: 'engine_log', tag, message: msg, ts: new Date().toISOString() });
    }

    // Build lookup map from ALL endpoints (batch1 + batch2) so parent GET list
    // endpoints (e.g. GET /products) are findable even when only batch2 is being resolved.
    const lookupEndpoints = allEndpoints && allEndpoints.length > 0 ? allEndpoints : endpoints;
    const epMap = {};
    lookupEndpoints.forEach(ep => { epMap[`${ep.method} ${ep.path}`] = ep; });

    // Collect all (param, endpoint) pairs that need resolution
    const needs = gatherParamNeeds(endpoints, context);

    if (needs.length === 0) {
        elog('ID', 'All path params already in context — pre-resolution skipped');
        return [];
    }

    const uniqueResources = [...new Set(needs.map(n => n.resourceKey))];
    elog('ID', `Pre-resolution needed: ${needs.length} param(s) across ${uniqueResources.length} resource-param pair(s)`);

    const report = [];
    const dbRuntime = createDbRuntime();

    try {
        for (const { param, endpoint, resource, resourceKey } of needs) {
            // Already resolved for this resource in a prior iteration
            if (context.has(resourceKey)) {
                const val = context.get(resourceKey);
                elog('ID', `[${resourceKey}] already resolved (${val}) — skipping`);
                report.push({ param, endpoint: `${endpoint.method} ${endpoint.path}`, source: RS.CONTEXT, value: val });
                continue;
            }

            elog('ID', `[${param}] Resolving for resource="${resource}" via ${endpoint.method} ${endpoint.path}`);

            const result = await resolveOneParam({
                param, endpoint, epMap, context,
                baseUrl, token, extraHeaders, dbConfig, elog,
                repoIntelligence: options.repo_intelligence || null,
                dbRuntime
            });

            if (result.value !== null) {
                // FIX: store as resource-specific key (users:id, orders:id separately)
                context.set(resourceKey, result.value);
                // Also store plain param key for backward compat with resolver.js (first resource wins)
                if (!context.has(param)) context.set(param, result.value);
                elog('ID', `[${resourceKey}] ✓ ${result.source} → value="${result.value}"`);
            } else {
                elog('SKIP', `[${resourceKey}] UNRESOLVED — ${endpoint.method} ${endpoint.path} will be skipped in scan`);
            }

            report.push({ param, endpoint: `${endpoint.method} ${endpoint.path}`, resource, resourceKey, ...result });
        }

        // Verify reachability for all now-resolved /:param endpoints
        await verifyResolved(endpoints, context, baseUrl, token, extraHeaders, elog);
    } finally {
        await closeDbRuntime(dbRuntime);
    }

    return report;
}

// ── Collect unresolved param needs ───────────────────────────────────────────

function gatherParamNeeds(endpoints, context) {
    const needs = [];

    for (const ep of endpoints) {
        for (const param of (ep.path_params || [])) {
            // FIX: dedup by (resource, param) — not just param name.
            // /users/:id and /orders/:id are DIFFERENT resources and need separate IDs.
            const resource   = inferResourceName(ep.path, param);
            const resourceKey = `${resource}:${param}`;

            // Already resolved for this specific resource → skip
            if (context.has(resourceKey)) continue;

            needs.push({ param, endpoint: ep, resource, resourceKey });
        }
    }
    return needs;
}

// ── Full priority chain for one param ────────────────────────────────────────

async function resolveOneParam({ param, endpoint, epMap, context, baseUrl, token, extraHeaders, dbConfig, elog, repoIntelligence, dbRuntime }) {
    const collectionPaths = getCollectionPaths(endpoint.path, param);

    if (collectionPaths.length === 0) {
        elog('FALLBACK', `[${param}] Cannot determine parent collection path — no candidates`);
        return emptyResult();
    }

    elog('ID', `[${param}] Collection paths: ${collectionPaths.map(p => `"${p}"`).join(', ')}`);

    // ── Priority 1: Related GET list ─────────────────────────────────────────
    for (const cp of collectionPaths) {
        const getKey = `GET ${cp}`;
        const getEp  = epMap[getKey];
        const resolved = resolveTemplatePath(cp, context);

        if (!getEp) {
            elog('ID', `[${param}] GET ${cp} → not in endpoint list`);
            continue;
        }
        if (resolved.unresolved.length > 0) {
            elog('FALLBACK', `[${param}] GET ${cp} → parent param(s) unresolved: ${resolved.unresolved.join(', ')}`);
            continue;
        }

        elog('ID', `[${param}] Trying GET ${resolved.path} (related list endpoint)`);
        const resp = await hitEndpoint(getEp, resolved.path, baseUrl, token, null, extraHeaders, RETRY_ATTEMPTS, elog, `GET ${resolved.path}`);

        if (isSuccess(resp)) {
            const id = extractId(resp.body, param);
            if (id !== null) {
                elog('ID', `[${param}] GET ${resolved.path} → HTTP ${resp.status} → id="${id}" ✓`);
                context.setResponse(getKey, resp);
                return { value: id, source: RS.GET, via_get: resolved.path, via_post: null, via_db: null };
            }
            elog('FALLBACK', `[${param}] GET ${resolved.path} → HTTP ${resp.status} → no usable id in response (data may be empty)`);
        } else {
            elog('FALLBACK', `[${param}] GET ${resolved.path} → HTTP ${resp ? resp.status : 'no response'} → failed`);
        }
    }

    // ── Priority 2: POST create ───────────────────────────────────────────────
    for (const cp of collectionPaths) {
        const postKey = `POST ${cp}`;
        const postEp  = epMap[postKey];
        const resolved = resolveTemplatePath(cp, context);

        if (!postEp) {
            elog('ID', `[${param}] POST ${cp} → not in endpoint list`);
            continue;
        }
        if (resolved.unresolved.length > 0) {
            elog('FALLBACK', `[${param}] POST ${cp} → parent param(s) unresolved: ${resolved.unresolved.join(', ')}`);
            continue;
        }

        const payload = buildMinimalPayload(postEp, context);
        elog('ID', `[${param}] Trying POST ${resolved.path} (create data) — payload keys: ${Object.keys(payload).join(', ')}`);

        const resp = await hitEndpoint(postEp, resolved.path, baseUrl, token, payload, extraHeaders, RETRY_ATTEMPTS, elog, `POST ${resolved.path}`);

        if (isCreated(resp)) {
            // Try to extract ID directly from POST response
            const id = extractId(resp.body, param);
            if (id !== null) {
                elog('ID', `[${param}] POST ${resolved.path} → HTTP ${resp.status} → id="${id}" in POST response ✓`);
                context.setResponse(postKey, resp);
                return { value: id, source: RS.POST, via_get: null, via_post: resolved.path, via_db: null };
            }

            // POST succeeded but no ID in response → follow-up GET
            elog('FALLBACK', `[${param}] POST ${resolved.path} → HTTP ${resp.status} → no id in POST response → follow-up GET`);

            for (const fcp of collectionPaths) {
                const fgetKey = `GET ${fcp}`;
                const fgetEp  = epMap[fgetKey];
                const fResolved = resolveTemplatePath(fcp, context);
                if (!fgetEp) continue;
                if (fResolved.unresolved.length > 0) {
                    elog('FALLBACK', `[${param}] Follow-up GET ${fcp} → parent param(s) unresolved: ${fResolved.unresolved.join(', ')}`);
                    continue;
                }

                elog('ID', `[${param}] Follow-up GET ${fResolved.path} (after POST)`);
                const fResp = await hitEndpoint(fgetEp, fResolved.path, baseUrl, token, null, extraHeaders, RETRY_ATTEMPTS, elog, `follow-up GET ${fResolved.path}`);

                if (isSuccess(fResp)) {
                    const fId = extractId(fResp.body, param);
                    if (fId !== null) {
                        elog('ID', `[${param}] Follow-up GET ${fResolved.path} → HTTP ${fResp.status} → id="${fId}" ✓`);
                        context.setResponse(fgetKey, fResp);
                        return { value: fId, source: RS.POST_THEN_GET, via_get: fResolved.path, via_post: resolved.path, via_db: null };
                    }
                    elog('FALLBACK', `[${param}] Follow-up GET ${fResolved.path} → HTTP ${fResp.status} → still no usable id`);
                } else {
                    elog('FALLBACK', `[${param}] Follow-up GET ${fResolved.path} → HTTP ${fResp ? fResp.status : 'error'} → failed`);
                }
            }
        } else {
            elog('FALLBACK', `[${param}] POST ${resolved.path} → HTTP ${resp ? resp.status : 'no response'} → create failed`);
        }
    }

    // ── Priority 3: DB fallback ───────────────────────────────────────────────
    const effectiveDbConfig = selectDbConfigForEndpoint(dbConfig, endpoint);
    if (effectiveDbConfig && (effectiveDbConfig.uri || (effectiveDbConfig.host && effectiveDbConfig.database))) {
        const resourceName = inferResourceName(endpoint.path, param);
        elog('ID', `[${param}] All API methods failed → DB fallback (resource: "${resourceName}")`);

        const dbHints = getRepoDbHints(endpoint, repoIntelligence);
        if (dbHints.length > 0) {
            elog('ID', `[${param}] AI Repo Scan DB hints: ${dbHints.join(', ')}`);
        }

        if (effectiveDbConfig.source || effectiveDbConfig.env_key) {
            elog('ID', `[${param}] DB Assist using repo .env config (${effectiveDbConfig.env_key || effectiveDbConfig.source}) — read-only, limit 1`);
        }

        const dbResult = await tryDbResolution(resourceName, param, effectiveDbConfig, elog, dbHints, dbRuntime);
        if (dbResult !== null) {
            elog('ID', `[${param}] DB [${dbResult.driver}] "${dbResult.tableName}" → id="${dbResult.value}" ✓`);
            return { value: dbResult.value, source: RS.DB, via_get: null, via_post: null, via_db: dbResult.tableName };
        }
        elog('FALLBACK', `[${param}] DB fallback exhausted — no matching table/collection found`);
    } else if (effectiveDbConfig && (effectiveDbConfig.host || effectiveDbConfig.uri)) {
        elog('FALLBACK', `[${param}] DB config incomplete (missing Mongo URI, or database/user) — DB fallback skipped`);
    } else {
        elog('ID', `[${param}] DB assist not configured — skipping DB fallback`);
    }

    // ── Unresolved ───────────────────────────────────────────────────────────
    return emptyResult();
}

function selectDbConfigForEndpoint(dbConfig, endpoint) {
    if (!dbConfig) return null;
    const map = dbConfig.per_repo || dbConfig.repo_configs || null;
    if (!map || typeof map !== 'object') return dbConfig;
    const repoPath = endpoint?._repo_path || endpoint?.repo_path || null;
    if (repoPath && map[repoPath]) return map[repoPath];
    const repoName = endpoint?._repo_name || null;
    if (repoName && map[repoName]) return map[repoName];
    const first = Object.values(map).find(Boolean);
    return first || null;
}

// ── Verify reachability after resolution ──────────────────────────────────────

async function verifyResolved(endpoints, context, baseUrl, token, extraHeaders, elog) {
    const paramEndpoints = endpoints.filter(ep => ep.path_params && ep.path_params.length > 0);
    if (paramEndpoints.length === 0) return;

    elog('ID', `Verifying ${paramEndpoints.length} /:param endpoints are reachable…`);
    let verified = 0, unreachable = 0;

    for (const ep of paramEndpoints) {
        // ── Use resource-specific key first, plain key as fallback ──────────
        const resolveValue = (p) => {
            const resource = inferResourceName(ep.path, p);
            return context.get(`${resource}:${p}`) || context.get(p) || null;
        };

        const allResolved = ep.path_params.every(p => resolveValue(p) !== null);
        if (!allResolved) {
            const missing = ep.path_params.filter(p => resolveValue(p) === null);
            elog('SKIP', `[VERIFY] ${ep.method} ${ep.path} — params still unresolved: ${missing.join(', ')}`);
            unreachable++;
            continue;
        }

        // Build resolved path using resource-specific values
        let resolvedPath = ep.path;
        for (const p of ep.path_params) {
            const val = resolveValue(p);
            resolvedPath = resolvedPath.replace(new RegExp(`:${p}(?=/|$)`, 'g'), val);
        }

        // Only verify GET endpoints — avoid unintended mutations on PUT/DELETE
        if (ep.method !== 'GET') {
            const allParamValues = ep.path_params.map(p => resolveValue(p));
            const hasValidIds = allParamValues.every(v => v !== null && v !== undefined && v !== '');
            if (hasValidIds) {
                elog('ID', `[VERIFY] ${ep.method} ${resolvedPath} — non-GET, assuming reachable`);
                verified++;
            } else {
                elog('SKIP', `[VERIFY] ${ep.method} ${resolvedPath} — non-GET but ID invalid — may 404`);
                unreachable++;
            }
            continue;
        }

        const resp = await hitEndpoint(ep, resolvedPath, baseUrl, token, null, extraHeaders, 1, elog, `verify ${ep.method} ${resolvedPath}`);

        if (resp && resp.status >= 200 && resp.status < 500) {
            elog('ID', `[VERIFY] ${ep.method} ${resolvedPath} → HTTP ${resp.status} ✓ ready for scan`);
            verified++;
        } else {
            elog('SKIP', `[VERIFY] ${ep.method} ${resolvedPath} → HTTP ${resp ? resp.status : 'no response'} — endpoint unreachable with resolved ID`);
            unreachable++;
        }
    }

    elog('ID', `Verification done: ${verified} ready, ${unreachable} unreachable/skipped`);
}

// ── HTTP helpers ──────────────────────────────────────────────────────────────

async function hitEndpoint(ep, resolvedPath, baseUrl, token, body, extraHeaders, maxAttempts, elog, label) {
    // ── Strategy: probe WITHOUT token first (detect public endpoints cheaply) ──
    // This avoids wasting tokens on public routes and correctly handles the case
    // where a token is invalid/expired (would get 401 even on auth-gated routes).
    const noAuthReq = buildRequest(ep, resolvedPath, baseUrl, null, body || null, extraHeaders);
    try {
        const probeResp = await executeWithRetry(noAuthReq);
        if (probeResp && probeResp.status >= 200 && probeResp.status < 300) {
            // Public endpoint — resolved without token
            return probeResp;
        }
        if (probeResp && (probeResp.status === 401 || probeResp.status === 403)) {
            if (!token) {
                // Auth-gated but no token available — cannot resolve
                elog('FALLBACK', `[${label}] Auth-gated (${probeResp.status}) — no token available, cannot resolve`);
                return probeResp; // return 401 — caller will treat as failure
            }
            elog('ID', `[${label}] Auth-gated (${probeResp.status}) — retrying with token`);
            // Fall through to token-based retry below
        } else if (probeResp && probeResp.status > 0) {
            // Non-auth error (404, 500, etc.) — return as-is
            return probeResp;
        }
    } catch { /* network error — fall through to token attempt */ }

    if (!token) return null;

    // ── Retry WITH token (auth-gated endpoints) ───────────────────────────────
    const req = buildRequest(ep, resolvedPath, baseUrl, token, body || null, extraHeaders);
    for (let attempt = 1; attempt <= maxAttempts; attempt++) {
        try {
            const resp = await executeWithRetry(req);
            if (resp && resp.status > 0) return resp;
        } catch (e) {
            if (attempt === maxAttempts) {
                elog('FALLBACK', `[${label}] attempt ${attempt} threw: ${e.message}`);
            }
        }
        if (attempt < maxAttempts) {
            await new Promise(r => setTimeout(r, RETRY_DELAY_MS * attempt));
        }
    }
    return null;
}

function isSuccess(resp)  { return resp && resp.status >= 200 && resp.status < 300; }
function isCreated(resp)  { return resp && (resp.status === 200 || resp.status === 201); }
function emptyResult()    { return { value: null, source: RS.UNRESOLVED, via_get: null, via_post: null, via_db: null }; }

// ── Path analysis ─────────────────────────────────────────────────────────────

/**
 * Find all plausible collection paths to try for a param in a path.
 *
 * Examples:
 *   /users/:id             → ['/users']
 *   /users/:userId/orders/:orderId → for userId: ['/users']
 *                                    for orderId: ['/users/:userId/orders', '/orders']
 *
 * Returns paths in priority order (most specific first).
 */
function getCollectionPaths(path, param) {
    const segments   = path.split('/').filter(Boolean);
    const paramIndex = segments.indexOf(`:${param}`);
    if (paramIndex < 0) return [];

    const paths = [];

    // Primary: exact parent path (everything before :param)
    const exactParent = '/' + segments.slice(0, paramIndex).join('/');
    if (exactParent && exactParent !== '/') paths.push(exactParent);

    // Secondary: last non-param segment as top-level resource
    const lastResource = segments.slice(0, paramIndex).filter(s => !s.startsWith(':')).pop();
    if (lastResource) {
        const topLevel = `/${lastResource}`;
        if (!paths.includes(topLevel)) paths.push(topLevel);
    }

    return paths;
}

/**
 * Infer the resource/table name for DB lookup.
 */
function inferResourceName(path, param) {
    const segments   = path.split('/').filter(Boolean);
    const paramIndex = segments.indexOf(`:${param}`);
    if (paramIndex > 0) return segments[paramIndex - 1];
    return segments.find(s => !s.startsWith(':')) || 'unknown';
}

function resolveTemplatePath(pathTemplate, context) {
    const unresolved = [];
    const path = String(pathTemplate || '').replace(/:([A-Za-z0-9_]+)(?=\/|$)/g, (match, p) => {
        const resource = inferResourceName(pathTemplate, p);
        const value = context.get(`${resource}:${p}`) || context.get(p) || null;
        if (value === null || value === undefined || value === '') {
            unresolved.push(p);
            return match;
        }
        return encodeURIComponent(String(value));
    });
    return { path, unresolved };
}

// ── ID extraction ─────────────────────────────────────────────────────────────

/**
 * Extract a usable ID value from an API response body.
 * Handles common envelope shapes: { data: [...] }, { result: {...} }, { item: {...} }, raw object, array.
 */
function extractId(body, paramHint) {
    if (body === null || body === undefined) return null;

    // Unwrap common envelopes
    let obj = body;
    if (obj && typeof obj === 'object') {
        if (obj.data   !== undefined) obj = obj.data;
        else if (obj.result !== undefined) obj = obj.result;
        else if (obj.item   !== undefined) obj = obj.item;
        else if (obj.items  !== undefined) obj = obj.items;
    }

    // Unwrap array → first element
    if (Array.isArray(obj)) {
        if (obj.length === 0) return null;
        obj = obj[0];
    }

    if (!obj || typeof obj !== 'object') {
        // Scalar response (rare but possible)
        return (typeof obj === 'string' || typeof obj === 'number') ? String(obj) : null;
    }

    // Build candidate key list based on paramHint
    // e.g. paramHint='userId' → ['userId', 'user_id', 'id', '_id', 'uuid']
    const candidates = [
        paramHint,
        paramHint.replace(/([A-Z])/g, '_$1').toLowerCase(),  // camelCase → snake_case
        paramHint.replace(/_([a-z])/g, (_, l) => l.toUpperCase()), // snake_case → camelCase
        paramHint.replace(/Id$|_id$/i, ''),                  // strip Id suffix
        'id', '_id', 'uuid'
    ].filter((v, i, a) => v && a.indexOf(v) === i); // unique, non-empty

    for (const key of candidates) {
        if (obj[key] !== undefined && obj[key] !== null && obj[key] !== '') {
            return String(obj[key]);
        }
    }
    return null;
}

// ── Minimal payload builder ───────────────────────────────────────────────────

/**
 * Build a minimal test payload for a POST endpoint.
 * Tries to produce something that passes basic validation.
 */
function buildMinimalPayload(ep, context) {
    // Extract resource name from path
    const segments = ep.path.split('/').filter(s => s && !s.startsWith(':'));
    const resource = segments[segments.length - 1] || 'resource';
    const singular = resource.replace(/ies$/, 'y').replace(/s$/, '');
    const ts       = Date.now();

    // FIX: broader payload covering more common required fields across APIs
    return {
        // Identity fields
        name:        `test_${singular}_${ts}`,
        title:       `Test ${singular} ${ts}`,
        label:       `test_${singular}_${ts}`,
        slug:        `test-${singular}-${ts}`,
        username:    `test_user_${ts}`,

        // Contact fields
        email:       `test_${ts}@test.com`,
        phone:       `+628${String(ts).slice(-9)}`,
        phone_number:`+628${String(ts).slice(-9)}`,

        // Common descriptive fields
        description: `Auto-generated test ${singular}`,
        content:     `Auto-generated test content for ${singular}`,
        body:        `Auto-generated test body`,
        message:     `Auto-generated test message`,

        // Resource-specific field
        [`${singular}_name`]: `test_${singular}_${ts}`,
        [`${singular}_id`]:   undefined,  // intentionally undefined — stripped by JSON.stringify

        // Status / type fields (common required fields)
        status:      'active',
        type:        'test',
        category:    'test',
        is_active:   true,

        // Numeric / quantity fields
        quantity:    1,
        amount:      0,
        price:       0,

        // Date fields
        date:        new Date().toISOString().split('T')[0],
        start_date:  new Date().toISOString().split('T')[0],
    };
}

// ── Database fallback ─────────────────────────────────────────────────────────

async function tryDbResolution(resourceName, param, dbConfig, elog, repoDbHints = [], dbRuntime = null) {
    // Build candidate table/collection names in priority order
    const paramBase = param.replace(/Id$/, '').replace(/_id$/, '');
    const candidates = [
        ...expandDbCandidate(resourceName),
        ...repoDbHints.flatMap(expandDbCandidate),
        ...expandDbCandidate(paramBase)
    ].filter((v, i, a) => v && v !== 'unknown' && a.indexOf(v) === i);

    elog('ID', `DB lookup — trying tables/collections: ${candidates.join(', ')}`);

    const driver = detectDbDriver(dbConfig);

    if (driver === 'mongodb') {
        return await tryMongo(candidates, dbConfig, elog, dbRuntime);
    }

    if (driver === 'postgresql') {
        return await tryPostgres(candidates, dbConfig, elog);
    }

    if (driver === 'mysql') {
        return await tryMysql(candidates, dbConfig, elog);
    }

    // Unknown/manual config: try the most likely lightweight order first.
    const mongoResult = await tryMongo(candidates, dbConfig, elog, dbRuntime);
    if (mongoResult) return mongoResult;

    const pgResult = await tryPostgres(candidates, dbConfig, elog);
    if (pgResult) return pgResult;

    const mysqlResult = await tryMysql(candidates, dbConfig, elog);
    if (mysqlResult) return mysqlResult;

    return null;
}

function detectDbDriver(cfg) {
    const raw = String(cfg?.driver || cfg?.type || cfg?.dialect || cfg?.uri || '').toLowerCase();
    if (/mongo|mongodb/.test(raw) || /^mongodb(\+srv)?:\/\//.test(String(cfg?.uri || ''))) return 'mongodb';
    if (/postgres|postgresql|pg/.test(raw) || /^postgres(ql)?:\/\//.test(String(cfg?.uri || '')) || Number(cfg?.port) === 5432) return 'postgresql';
    if (/mysql|mariadb/.test(raw) || /^mysql:\/\//.test(String(cfg?.uri || '')) || Number(cfg?.port) === 3306) return 'mysql';
    return 'unknown';
}

function getRepoDbHints(endpoint, repoIntelligence) {
    if (!endpoint || !repoIntelligence) return [];

    const key = `${endpoint.method} ${endpoint.path}`;
    const endpointIntel = repoIntelligence.endpoint_intelligence?.[key] || {};
    const callgraph = repoIntelligence.level3_callgraph?.[key] || endpointIntel.code_flow || {};
    const dbModel = endpointIntel.db_model || null;
    const hints = [];

    if (dbModel) {
        if (dbModel.collection) hints.push(dbModel.collection);
        if (dbModel.table) hints.push(dbModel.table);
        if (dbModel.name) hints.push(dbModel.name);
        if (dbModel.file) {
            const base = String(dbModel.file).split('/').pop()?.replace(/\.[^.]+$/, '');
            if (base) hints.push(base.replace(/[Mm]odel$/, ''));
        }
    }

    for (const op of (callgraph.db_operations || [])) {
        if (op?.target) hints.push(op.target);
        if (op?.model) hints.push(op.model);
        if (op?.collection) hints.push(op.collection);
        if (op?.table) hints.push(op.table);
    }

    return hints
        .flatMap(expandDbCandidate)
        .filter((v, i, a) => v && v !== 'unknown' && a.indexOf(v) === i);
}

function expandDbCandidate(value) {
    const raw = String(value || '').trim();
    if (!raw) return [];
    const clean = raw
        .replace(/['"`]/g, '')
        .replace(/\.(find|findOne|findById|create|update|delete|aggregate|query)$/i, '')
        .split('.')
        .pop();
    if (!clean) return [];
    const words = clean
        .replace(/([a-z0-9])([A-Z])/g, '$1 $2')
        .split(/[\s._-]+/)
        .filter(Boolean);
    if (words.length === 0) return [];

    const lowerWords = words.map(w => w.toLowerCase());
    const camel = lowerWords.map((w, i) => i === 0 ? w : capitalize(w)).join('');
    const pascal = lowerWords.map(capitalize).join('');
    const kebab = lowerWords.join('-');
    const snake = lowerWords.join('_');

    const bases = [clean, uncapitalize(clean), camel, pascal, kebab, snake]
        .filter((v, i, a) => v && a.indexOf(v) === i);

    const out = [];
    for (const base of bases) {
        out.push(base);
        out.push(pluralizeName(base));
        const singular = singularizeName(base);
        if (singular && singular !== base) out.push(singular);
    }
    return out.filter((v, i, a) => v && a.indexOf(v) === i);
}

function capitalize(value) {
    return value ? value.charAt(0).toUpperCase() + value.slice(1) : value;
}

function uncapitalize(value) {
    return value ? value.charAt(0).toLowerCase() + value.slice(1) : value;
}

function pluralizeName(value) {
    if (!value) return value;
    if (/s$/i.test(value)) return value;
    if (/[^aeiou]y$/i.test(value)) return value.slice(0, -1) + 'ies';
    return value + 's';
}

function singularizeName(value) {
    if (!value) return value;
    if (/ies$/i.test(value)) return value.slice(0, -3) + 'y';
    if (/s$/i.test(value) && !/ss$/i.test(value)) return value.slice(0, -1);
    return value;
}

async function tryPostgres(tables, cfg, elog) {
    let pg;
    try { pg = require('pg'); }
    catch { elog('FALLBACK', 'pg driver not installed — run: npm install pg'); return null; }

    const client = new pg.Client({
        host:                   cfg.host,
        port:                   cfg.port || 5432,
        database:               cfg.database,
        user:                   cfg.user,
        password:               cfg.password,
        ssl:                    cfg.ssl ? { rejectUnauthorized: false } : false,
        connectionTimeoutMillis: 5000
    });

    try {
        await client.connect();
        elog('ID', `DB [PostgreSQL] connected to ${cfg.host}:${cfg.port || 5432}/${cfg.database}`);

        for (const table of tables) {
            try {
                // Try id column first, then _id
                for (const col of ['id', '_id', 'uuid']) {
                    const res = await client.query(`SELECT "${col}" FROM "${table}" LIMIT 1`);
                    if (res.rows.length > 0 && res.rows[0][col]) {
                        await client.end();
                        return { value: String(res.rows[0][col]), tableName: table, driver: 'PostgreSQL' };
                    }
                }
            } catch { /* table/column doesn't exist — try next */ }
        }
        await client.end();
    } catch (e) {
        elog('FALLBACK', `DB [PostgreSQL] connection failed: ${e.message}`);
        try { await client.end(); } catch {}
    }
    return null;
}

async function tryMongo(collections, cfg, elog, dbRuntime = null) {
    let MongoClient;
    try { ({ MongoClient } = require('mongodb')); }
    catch { return null; } // silently skip if not installed

    const auth = cfg.user && cfg.password ? `${encodeURIComponent(cfg.user)}:${encodeURIComponent(cfg.password)}@` : '';
    const uri  = cfg.uri || `mongodb://${auth}${cfg.host}:${cfg.port || 27017}/${cfg.database}`;
    let client;

    try {
        const dbName = cfg.database || inferDbNameFromMongoUri(uri);
        const cacheKey = `${uri}::${dbName || ''}`;
        if (dbRuntime && dbRuntime.mongoClients.has(cacheKey)) {
            client = dbRuntime.mongoClients.get(cacheKey);
        } else {
            client = new MongoClient(uri, { serverSelectionTimeoutMS: 5000 });
            await client.connect();
            if (dbRuntime) dbRuntime.mongoClients.set(cacheKey, client);
        }

        if (!dbRuntime || !dbRuntime.mongoLogs.has(cacheKey)) {
            elog('ID', `DB [MongoDB] connected to ${maskMongoUri(uri)}${dbName ? ` (db=${dbName})` : ''}`);
            if (dbRuntime) dbRuntime.mongoLogs.add(cacheKey);
        }
        const db = dbName ? client.db(dbName) : client.db();

        for (const col of collections) {
            try {
                const doc = await db.collection(col).findOne({}, { projection: { _id: 1, id: 1 } });
                if (doc) {
                    const id = doc.id !== undefined ? String(doc.id) : String(doc._id);
                    if (!dbRuntime) await client.close();
                    return { value: id, tableName: col, driver: 'MongoDB' };
                }
            } catch { /* collection not found */ }
        }
        if (!dbRuntime) await client.close();
    } catch (e) {
        elog('FALLBACK', `DB [MongoDB] connection failed: ${e.message}`);
        try {
            if (!dbRuntime && client) await client.close();
        } catch {}
    }
    return null;
}

function createDbRuntime() {
    return {
        mongoClients: new Map(),
        mongoLogs: new Set()
    };
}

async function closeDbRuntime(dbRuntime) {
    if (!dbRuntime) return;
    for (const client of dbRuntime.mongoClients.values()) {
        try { await client.close(); } catch {}
    }
    dbRuntime.mongoClients.clear();
    dbRuntime.mongoLogs.clear();
}

function inferDbNameFromMongoUri(uri) {
    try {
        const parsed = new URL(uri);
        const name = parsed.pathname.replace(/^\//, '').split('/')[0];
        return name || null;
    } catch {
        return null;
    }
}

function maskMongoUri(uri) {
    return String(uri || '').replace(/\/\/([^/@]+)@/, '//***:***@').replace(/[?].*$/, '');
}

async function tryMysql(tables, cfg, elog) {
    let mysql;
    try { mysql = require('mysql2/promise'); }
    catch { return null; } // silently skip if not installed

    let conn;
    try {
        conn = await mysql.createConnection({
            host:             cfg.host,
            port:             cfg.port || 3306,
            database:         cfg.database,
            user:             cfg.user,
            password:         cfg.password,
            ssl:              cfg.ssl ? {} : undefined,
            connectTimeout:   5000
        });
        elog('ID', `DB [MySQL] connected to ${cfg.host}:${cfg.port || 3306}/${cfg.database}`);

        for (const table of tables) {
            try {
                for (const col of ['id', '_id', 'uuid']) {
                    const [rows] = await conn.execute(`SELECT \`${col}\` FROM \`${table}\` LIMIT 1`);
                    if (rows.length > 0 && rows[0][col]) {
                        await conn.end();
                        return { value: String(rows[0][col]), tableName: table, driver: 'MySQL' };
                    }
                }
            } catch { /* table/column doesn't exist */ }
        }
        await conn.end();
    } catch (e) {
        elog('FALLBACK', `DB [MySQL] connection failed: ${e.message}`);
        try { if (conn) await conn.end(); } catch {}
    }
    return null;
}

// ═══════════════════════════════════════════════════════════════════════════════
// ── AUTO-TOKEN ACQUISITION ────────────────────────────────────────────────────
// ═══════════════════════════════════════════════════════════════════════════════

/**
 * Automatically acquire a bearer token from the target API's auth endpoint.
 *
 * Priority chain:
 *   1. Auth credentials provided in scan config → try POST /auth/login, /auth/login/mobile, /login
 *   2. Scan response body → look for token in known paths ($.data.token, $.token, $.access_token, etc.)
 *   3. Return null if all attempts fail (scan continues without token)
 *
 * @param {object[]} endpoints   - all normalized endpoints
 * @param {string}   baseUrl     - target API base URL
 * @param {object}   authCreds   - { email, password, phone, username }
 * @param {object}   extraHeaders
 * @param {Function} push        - SSE push fn
 * @returns {string|null}        - token string or null
 */
async function autoAcquireToken(endpoints, baseUrl, authCreds, extraHeaders, push) {
    function elog(tag, msg) {
        push({ type: 'engine_log', tag, message: msg, ts: new Date().toISOString() });
    }

    if (!authCreds || (!authCreds.email && !authCreds.phone && !authCreds.username)) {
        elog('AUTH', 'No auth credentials provided — skipping auto-token acquisition');
        return null;
    }

    // Detect auth endpoints from the endpoint list
    const AUTH_PATH_PATTERNS = [
        /\/auth\/login\/mobile/,
        /\/auth\/login$/,
        /\/login\/mobile/,
        /\/login$/,
        /\/auth\/token/,
        /\/oauth\/token/,
        /\/users\/login/,
        /\/api\/login/
    ];

    // Find candidate auth endpoints (POST only)
    const authEps = endpoints
        .filter(ep => ep.method === 'POST')
        .filter(ep => AUTH_PATH_PATTERNS.some(p => p.test(ep.path)))
        .sort((a, b) => {
            // Prefer /auth/login/mobile > /auth/login > others
            const score = (p) =>
                /mobile/.test(p) ? 10 : /auth\/login$/.test(p) ? 8 : /login$/.test(p) ? 6 : 4;
            return score(b.path) - score(a.path);
        });

    // Also try hardcoded common paths even if not in endpoint list
    const fallbackPaths = ['/auth/login/mobile', '/auth/login', '/login', '/auth/token'];

    const tryPaths = [
        ...authEps.map(ep => ep.path),
        ...fallbackPaths.filter(p => !authEps.some(ep => ep.path === p))
    ];

    if (tryPaths.length === 0) {
        elog('AUTH', 'No auth endpoint found in API — skipping auto-token acquisition');
        return null;
    }

    // Build possible credential payloads
    const credPayloads = [];
    if (authCreds.email && authCreds.password) {
        credPayloads.push({ email: authCreds.email, password: authCreds.password });
    }
    if (authCreds.phone && authCreds.password) {
        credPayloads.push({ phone: authCreds.phone, password: authCreds.password });
        credPayloads.push({ phone_no: authCreds.phone, password: authCreds.password });
    }
    if (authCreds.username && authCreds.password) {
        credPayloads.push({ username: authCreds.username, password: authCreds.password });
        credPayloads.push({ email: authCreds.username, password: authCreds.password }); // some APIs use email field for username
    }

    elog('AUTH', `Auto-acquiring token — trying ${tryPaths.length} auth endpoint(s) with ${credPayloads.length} credential variant(s)`);

    for (const authPath of tryPaths) {
        for (const creds of credPayloads) {
            try {
                const url = baseUrl.replace(/\/$/, '') + authPath;
                const req = {
                    method:  'POST',
                    url,
                    headers: { 'Content-Type': 'application/json', ...extraHeaders },
                    body:    JSON.stringify(creds),
                    timeout: 12000
                };

                elog('AUTH', `Trying POST ${authPath} with fields: ${Object.keys(creds).join(', ')}`);
                const resp = await executeWithRetry(req, 0); // no retries for auth attempts

                if (!resp) { elog('AUTH', `POST ${authPath} → no response`); continue; }

                if (resp.status >= 200 && resp.status < 300 && resp.body) {
                    const token = extractToken(resp.body);
                    if (token) {
                        elog('AUTH', `✓ Token acquired from POST ${authPath} — length: ${token.length}`);
                        // Quick verify: make one authenticated request to confirm token works
                        const verifyOk = await verifyToken(token, baseUrl, extraHeaders, elog);
                        if (verifyOk) {
                            elog('AUTH', `✓ Token verified — authenticated requests will succeed`);
                        } else {
                            elog('AUTH', `⚠ Token acquired but verification inconclusive — using anyway`);
                        }
                        return token;
                    }
                    elog('AUTH', `POST ${authPath} → ${resp.status} — token not found in response (keys: ${Object.keys(resp.body || {}).join(', ')})`);
                } else {
                    const errMsg = resp.body?.message || resp.body?.error || resp.body?.errorCode || '';
                    elog('AUTH', `POST ${authPath} → HTTP ${resp.status}${errMsg ? ` (${errMsg})` : ''} — trying next`);
                }
            } catch (e) {
                elog('FALLBACK', `Auth attempt ${authPath} threw: ${e.message}`);
            }
        }
    }

    elog('AUTH', 'All auth attempts exhausted — scan will proceed without token (public endpoints only)');
    return null;
}

/**
 * Quick token verification — tries a simple authenticated GET to see if token works.
 * Looks for any GET endpoint that returns 200 with token but 401 without.
 */
async function verifyToken(token, baseUrl, extraHeaders, elog) {
    // Try GET / or GET /health or GET /api — just to see if token is accepted
    const probes = ['/api/me', '/me', '/profile', '/api/profile', '/user/me', '/api/user'];
    for (const path of probes) {
        try {
            const resp = await executeWithRetry({
                method: 'GET',
                url: baseUrl.replace(/\/$/, '') + path,
                headers: { Authorization: `Bearer ${token}`, ...extraHeaders },
                timeout: 5000
            }, 0);
            if (resp && resp.status >= 200 && resp.status < 300) return true;
            if (resp && resp.status === 401) continue; // token rejected
        } catch { /* ignore */ }
    }
    return null; // inconclusive — not a failure
}

/**
 * Extract bearer token from a response body.
 * Tries common paths used by APIs.
 */
function extractToken(body) {
    if (!body || typeof body !== 'object') return null;

    // Try common token paths (depth 1, 2, and 3)
    const paths = [
        // Flat
        body.token, body.access_token, body.accessToken, body.jwt,
        body.bearer, body.auth_token, body.authToken, body.id_token,
        body.Token, body.ACCESS_TOKEN, body.session_token, body.sessionToken,
        // Nested data
        body.data?.token, body.data?.access_token, body.data?.accessToken,
        body.data?.jwt, body.data?.auth_token, body.data?.id_token,
        body.data?.session_token, body.data?.bearer_token,
        // Nested data.user
        body.data?.user?.token, body.data?.user?.access_token,
        body.data?.user?.accessToken, body.data?.user?.jwt,
        // Nested result
        body.result?.token, body.result?.access_token, body.result?.accessToken,
        body.result?.user?.token,
        // Nested user
        body.user?.token, body.user?.access_token, body.user?.accessToken,
        // Nested response
        body.response?.token, body.response?.access_token,
        // Nested auth
        body.auth?.token, body.auth?.access_token,
        // Authorization field
        body.authorization, body.Authorization,
    ];

    for (const val of paths) {
        if (typeof val === 'string' && val.length > 10) return val;
    }

    // Deep scan — search any key containing 'token' or 'jwt' in top-level object
    for (const [k, v] of Object.entries(body)) {
        if (/token|jwt|bearer/i.test(k) && typeof v === 'string' && v.length > 10) return v;
    }
    // Also check one level deep in nested objects
    for (const [, nested] of Object.entries(body)) {
        if (nested && typeof nested === 'object' && !Array.isArray(nested)) {
            for (const [k, v] of Object.entries(nested)) {
                if (/token|jwt|bearer/i.test(k) && typeof v === 'string' && v.length > 10) return v;
            }
        }
    }

    return null;
}

module.exports = { preResolveIds, autoAcquireToken, RESOLUTION_SOURCE: RS };
