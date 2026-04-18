'use strict';
/**
 * tools/security-tool/scan.js
 * Thin wrapper — delegates all logic to LearningEngine.run().
 *
 * LearningEngine is now the CORE CONTROLLER of the entire security scan.
 * All 7 self-learning features are integrated as core, not as add-ons:
 *
 *   Feature 1: Repo Discovery         — called from routes.js / runIntelligentScan
 *   Feature 2: Smart ID Resolution    — engine owns full chain (memory → GET → POST → DB)
 *   Feature 3: Payload Auto-Discovery — memory + OpenAPI + inference, picks best
 *   Feature 4: Self-Learning Memory   — memory is PRIMARY decision source
 *   Feature 5: AI Explainability      — every decision logged with reasoning
 *   Feature 6: Execution Mode Control — auto-selects mode from memory health stats
 *   Feature 7: Safe Fallback          — engine gracefully handles all failures
 */

const { LearningEngine } = require('./engine/learning');

function sleep(ms) { return new Promise(r => setTimeout(r, ms)); }

/**
 * Full security scan pipeline — now delegated to LearningEngine.run().
 *
 * @param {object}   cfg   - scan configuration
 * @param {object}   state - shared mutable scan state { abort, results, requestLog }
 * @param {Function} push  - SSE broadcast function
 */
async function runSecurityScan(cfg, state, push) {
    const learner = new LearningEngine(cfg.scan_config?.execution_mode || 'MODERATE');
    return await learner.run(cfg, state, push);
}

/**
 * Extract and store IDs from an HTTP response body into context.
 * Kept as a named export for any external callers that reference it directly.
 */
function extractAndStoreIds(context, key, body, endpoint) {
    if (!body || typeof body !== 'object') return;
    const data = body.data || body.result || body;
    const obj  = Array.isArray(data) ? data[0] : data;
    if (!obj || typeof obj !== 'object') return;

    ['id', '_id', 'uuid'].forEach(field => {
        if (obj[field] !== undefined) context.set(field, String(obj[field]));
    });

    if (endpoint.method === 'POST') {
        const resource = endpoint.path.split('/').filter(Boolean).pop();
        if (resource && !resource.startsWith(':') && obj.id !== undefined) {
            context.set(`${resource}_id`, String(obj.id));
        }
    }
}

module.exports = { runSecurityScan, extractAndStoreIds, sleep };
