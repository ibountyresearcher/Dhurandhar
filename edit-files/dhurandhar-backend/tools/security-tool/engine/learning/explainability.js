'use strict';
/**
 * explainability.js
 * Builds human-readable scan reasoning for each endpoint.
 *
 * Attached as `scan_explanation` on each scan result pushed via SSE.
 * Also exposed in the learning summary at end of scan.
 */

/**
 * Build a full explanation object for one endpoint execution.
 *
 * @param {object} opts
 * @param {object}   opts.endpoint           - normalized endpoint
 * @param {string}   opts.resolved_path      - final resolved path (e.g. /users/123)
 * @param {object[]} opts.resolution_log     - from resolvePathParams()
 * @param {string}   opts.payload_source     - from resolvePayload()
 * @param {object}   opts.payload_body       - actual body sent
 * @param {string}   opts.strategy_name      - FAST | MODERATE | DEEP
 * @param {object}   opts.memory_context     - { injected_ids, injected_payload }
 * @param {number}   opts.with_auth_status   - HTTP status with token
 * @param {number}   opts.no_auth_status     - HTTP status without token (null if skipped)
 * @returns {object} explanation
 */
function buildExplanation(opts) {
    const {
        endpoint, resolved_path, resolution_log = [], payload_source,
        payload_body, strategy_name, memory_context = {},
        with_auth_status, no_auth_status
    } = opts;

    const idExplanations = (resolution_log || []).map(log => {
        if (!log.resolved) {
            return {
                param:   log.param,
                resolved: false,
                reason:   log.reason || 'no_value_found',
                source:   null,
                value:    null
            };
        }
        return {
            param:    log.param,
            resolved: true,
            source:   humanSource(log.source),
            raw_source: log.source,
            value:    log.value,
            from_memory: memory_context.injected_ids && memory_context.injected_ids.includes(log.param)
        };
    });

    const payloadExplanation = {
        source:       humanPayloadSource(payload_source),
        raw_source:   payload_source,
        from_memory:  payload_source === 'memory',
        has_body:     payload_body !== null && payload_body !== undefined,
        field_count:  payload_body && typeof payload_body === 'object' ? Object.keys(payload_body).length : 0
    };

    const reasoning = buildReasoning({ endpoint, idExplanations, payloadExplanation, strategy_name, with_auth_status, no_auth_status });

    return {
        endpoint:     `${endpoint.method} ${endpoint.path}`,
        resolved_to:  resolved_path,
        strategy:     strategy_name,
        id_resolution: idExplanations,
        payload:       payloadExplanation,
        http_outcomes: {
            with_auth: with_auth_status || null,
            no_auth:   no_auth_status   || null
        },
        reasoning,
        generated_at: new Date().toISOString()
    };
}

/** Convert raw source string to human-readable label. */
function humanSource(source) {
    if (!source) return 'Unknown';
    if (source === 'manual')               return 'User-provided (manual)';
    if (source.startsWith('memory'))       return 'Self-learning memory (previous scan)';
    if (source.startsWith('context_store')) return 'Extracted from previous API response (context)';
    if (source.startsWith('response_extract')) return 'JSONPath extraction from configured response';
    if (source.startsWith('heuristic'))    return 'Heuristic scan of stored responses';
    if (source === 'static_fallback')      return 'Static fallback value from profile';
    return source;
}

/** Convert payload source to human-readable label. */
function humanPayloadSource(source) {
    if (!source) return 'None';
    const map = {
        manual_template:    'User-provided manual template',
        openapi:            'OpenAPI/Swagger spec',
        postman:            'Postman collection',
        har:                'HAR capture (browser DevTools)',
        curl:               'cURL import',
        memory:             'Self-learning memory (previous successful payload)',
        response_inference: 'Inferred from GET response structure',
        adaptive_learning:  'Adaptive: learned from 400/422 validation error messages',
        not_required:       'No body required (GET/DELETE)',
        unresolved:         'No payload found — null body sent'
    };
    return map[source] || source;
}

/** Build a natural-language reasoning summary. */
function buildReasoning(opts) {
    const { endpoint, idExplanations, payloadExplanation, strategy_name, with_auth_status, no_auth_status } = opts;
    const lines = [];

    lines.push(`Endpoint: ${endpoint.method} ${endpoint.path}`);
    lines.push(`Strategy: ${strategy_name}`);

    if (idExplanations.length > 0) {
        lines.push('');
        lines.push('Path Parameter Resolution:');
        for (const id of idExplanations) {
            if (id.resolved) {
                const memTag = id.from_memory ? ' [memory-assisted]' : '';
                lines.push(`  • :${id.param} → "${id.value}" via ${id.source}${memTag}`);
            } else {
                lines.push(`  • :${id.param} → UNRESOLVED (${id.reason})`);
            }
        }
    }

    lines.push('');
    lines.push('Payload:');
    if (payloadExplanation.has_body) {
        const memTag = payloadExplanation.from_memory ? ' [memory-assisted]' : '';
        lines.push(`  • Source: ${payloadExplanation.source}${memTag}`);
        lines.push(`  • Fields: ${payloadExplanation.field_count}`);
    } else {
        lines.push(`  • ${payloadExplanation.source}`);
    }

    lines.push('');
    lines.push('HTTP Outcomes:');
    if (with_auth_status) lines.push(`  • With token: HTTP ${with_auth_status}`);
    if (no_auth_status)   lines.push(`  • Without token: HTTP ${no_auth_status}`);

    lines.push('');
    lines.push(`Reason for strategy selection: ${strategyReason(strategy_name)}`);

    return lines.join('\n');
}

function strategyReason(mode) {
    if (mode === 'FAST')     return 'FAST mode selected — prioritizing memory reuse for speed.';
    if (mode === 'MODERATE') return 'MODERATE mode — balanced use of memory + predefined logic.';
    if (mode === 'DEEP')     return 'DEEP mode — thorough exploration of all resolution paths.';
    return 'Default moderate strategy applied.';
}

/**
 * Build a scan-level learning summary (pushed at end of scan via SSE).
 */
function buildLearningSummary({ strategy, endpointCount, resolvedCount, skippedCount, memoryStats }) {
    return {
        strategy,
        endpoints: {
            total:    endpointCount,
            resolved: resolvedCount,
            skipped:  skippedCount
        },
        memory: {
            endpoints_in_store: memoryStats.endpoints_learned || 0,
            total_scans:        memoryStats.total_scans || 0,
            updated_at:         memoryStats.updated_at || null
        },
        note: `Self-learning engine active. Memory updated with ${resolvedCount} endpoint outcomes.`
    };
}

module.exports = { buildExplanation, buildLearningSummary, humanSource, humanPayloadSource };
