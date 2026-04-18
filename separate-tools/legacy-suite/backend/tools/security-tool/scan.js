'use strict';
/**
 * tools/security-tool/scan.js
 * Core security scan pipeline — owns runSecurityScan, extractAndStoreIds.
 * All engine imports are local to this tool.
 */

const { normalize }                            = require('./engine/normalizer');
const { build: buildGraph }                    = require('./engine/dependency-graph');
const { Context, resolvePathParams, resolvePayload } = require('./engine/resolver');
const { executeWithRetry, buildRequest, toCurl } = require('./engine/executor');
const { scanEndpoint }                         = require('./engine/scanner');
const { summarize }                            = require('./engine/reporter');

function sleep(ms) { return new Promise(r => setTimeout(r, ms)); }

/**
 * Full security scan pipeline.
 * @param {object} cfg     - scan configuration (see inline docs)
 * @param {object} state   - shared mutable scan state { abort, results, requestLog }
 * @param {Function} push  - SSE broadcast function
 */
async function runSecurityScan(cfg, state, push) {
    state.abort      = false;
    state.results    = [];
    state.requestLog = [];

    const normalizedEndpoints = cfg.normalizedEndpoints || normalize(cfg.endpoints || '');
    const baseUrl     = (cfg.base_url || 'http://localhost:3000').replace(/\/$/, '');
    const uatUrl      = cfg.uat_url || '';
    const token       = cfg.token || null;
    const communityToken  = cfg.community_token || null;
    const scanConfig      = cfg.scan_config || {};
    const profile         = cfg.profile || {};
    const payloadSources  = cfg.payloads || {};
    const extraHeaders    = cfg.extraHeaders || {};

    let execOrder = cfg.order || normalizedEndpoints.map(ep => `${ep.method} ${ep.path}`);

    const context   = new Context(profile.initial_values || {});
    const { graph } = buildGraph(normalizedEndpoints);

    const total  = normalizedEndpoints.length;
    let   testId = 0;
    let   done   = 0;

    push({ type: 'scan_start', total, categories: scanConfig.enabled_categories || 'all' });

    const epMap = {};
    normalizedEndpoints.forEach(ep => { epMap[`${ep.method} ${ep.path}`] = ep; });

    for (const key of execOrder) {
        if (state.abort) { push({ type: 'aborted' }); return; }

        const endpoint = epMap[key];
        if (!endpoint) continue;

        const { resolved_path, unresolved, resolution_log } = resolvePathParams(endpoint, profile, context);

        if (unresolved.length > 0) {
            push({ type: 'skip', key, reason: `Unresolved path params: ${unresolved.join(', ')}`, log: resolution_log });
            done++;
            continue;
        }

        const { body: sentBody } = resolvePayload(
            endpoint, profile, context,
            { openapi: payloadSources, postman: {}, har: {}, curl: {} }
        );

        const mode = (scanConfig.execution_mode || 'SAFE').toUpperCase();
        if (mode === 'SAFE' && scanConfig.skip_dangerous) {
            const DANGEROUS = ['/delete','/remove','/destroy','/deactivate','/ban','/suspend','/reset-password','/change-password'];
            if (DANGEROUS.some(p => resolved_path.toLowerCase().includes(p))) {
                push({ type: 'skip', key, reason: 'Dangerous route in SAFE mode' });
                done++; continue;
            }
        }

        // WITH_AUTH
        const reqWithAuth = buildRequest(endpoint, resolved_path, baseUrl, token, sentBody, extraHeaders);
        push({ type: 'requesting', key, testType: 'WITH_AUTH', url: reqWithAuth.url });
        const withAuthResp = await executeWithRetry(reqWithAuth);
        context.setResponse(key, withAuthResp);
        extractAndStoreIds(context, key, withAuthResp.body, endpoint);
        if ((withAuthResp.status === 400 || withAuthResp.status === 422) && withAuthResp.body) {
            context.set(`${key}:validation_errors`, withAuthResp.body);
        }

        // NO_AUTH
        let noAuthResp = null;
        if (scanConfig.test_no_auth !== false && endpoint.requires_auth) {
            const reqNoAuth = buildRequest(endpoint, resolved_path, baseUrl, null, sentBody, extraHeaders);
            push({ type: 'requesting', key, testType: 'NO_AUTH', url: reqNoAuth.url });
            noAuthResp = await executeWithRetry(reqNoAuth);
        }

        const results = scanEndpoint(endpoint, resolved_path, withAuthResp, noAuthResp, scanConfig, sentBody, testId);
        testId += results.length;
        state.results.push(...results);

        state.requestLog.push({
            method:        endpoint.method,
            route:         resolved_path,
            reqHeaders:    reqWithAuth.headers,
            reqBody:       sentBody,
            withAuthResp,
            noAuthResp,
            curl_with_auth: toCurl(reqWithAuth, uatUrl),
            curl_no_auth:   noAuthResp
                ? toCurl(buildRequest(endpoint, resolved_path, baseUrl, null, sentBody, extraHeaders), uatUrl)
                : null
        });

        done++;
        push({ type: 'endpoint_done', key, progress: { done, total }, results, summary: summarize(state.results) });
        await sleep(10);
    }

    push({ type: 'scan_done', summary: summarize(state.results), results: state.results, requestLog: state.requestLog });
}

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
