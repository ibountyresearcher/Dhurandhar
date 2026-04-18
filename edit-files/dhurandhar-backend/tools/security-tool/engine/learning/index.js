'use strict';
/**
 * learning/index.js — LearningEngine: CORE CONTROLLER for the entire security scan.
 *
 * Architecture: LearningEngine.run() orchestrates all 7 self-learning features.
 * scan.js is now a thin wrapper that simply calls learner.run().
 *
 * 7 Integrated Features:
 *   1. Repo Discovery            — engine calls scanRepository internally
 *   2. Smart ID Resolution       — engine owns full chain (memory → GET → POST → follow-up GET → DB)
 *   3. Payload Auto-Discovery    — engine uses memory + OpenAPI + inference, picks best
 *   4. Self-Learning Memory      — memory is PRIMARY decision source for every action
 *   5. AI Explainability         — every decision logged with reasoning
 *   6. Execution Mode Control    — engine auto-selects mode based on memory health stats
 *   7. Safe Fallback             — engine gracefully handles all failures
 */

// ── Engine module imports (all internal to engine/) ───────────────────────────
const { normalize }                                    = require('../normalizer');
const { build: buildGraph, sort: sortGraph }           = require('../dependency-graph');
const { Context, resolvePathParams, resolvePayload }   = require('../resolver');
const { executeWithRetry, buildRequest, toCurl }       = require('../executor');
const { scanEndpoint }                                 = require('../scanner');
const { runEndpointAdvancedChecks, runGraphQLChecks }   = require('../advanced-checks');
const { runLearnedPatternChecks }                       = require('../learned-pattern-runner');
const { summarize }                                    = require('../reporter');
const { preResolveIds }                                = require('../id-resolver');

// ── Learning sub-modules ───────────────────────────────────────────────────────
const { memory: memManager }  = require('./memory-manager');
const { fromMode }            = require('./strategy-manager');
const { buildExplanation, buildLearningSummary } = require('./explainability');

// ── V4 Core Architecture — LearningContextStore (structured persistent memory) ─
const { store: ctxStore }     = require('../core/learning/LearningContextStore');
const { LiveLogBus }          = require('../core/logging/LiveLogBus');

// ── AI Layer — Ollama LLM client + Knowledge Store (optional, graceful fallback) ─
const { modelClient }         = require('../ai/ModelClient');
const { knowledgeStore }      = require('../ai/KnowledgeStore');

function sleep(ms) { return new Promise(r => setTimeout(r, ms)); }

class LearningEngine {
    /**
     * @param {string} executionMode - SAFE | STANDARD | AGGRESSIVE | FAST | MODERATE | DEEP
     */
    constructor(executionMode) {
        this._requestedMode = executionMode || 'MODERATE';
        this.strategy = fromMode(this._requestedMode);
        this.mem      = memManager;
        this.mem.load();
        this.mem.incrementScans();

        // V4 structured memory store (runs alongside legacy memory-manager)
        this.ctx = ctxStore;
        this.ctx.load();

        // Per-scan counters
        this._resolvedCount = 0;
        this._skippedCount  = 0;
        // Map of endpointKey → explanation object (built per endpoint)
        this._explanations  = {};
        // Track which params/payloads were memory-injected per endpoint
        this._memoryInjected = {};
        // LiveLogBus instance — set in run() once push is available
        this._bus = null;
        // AI layer
        this._repoId = null; // set from cfg.repo_id if repo was pre-scanned
    }

    // ── SSE helpers ───────────────────────────────────────────────────────────

    _elog(push, tag, msg) {
        // Use LiveLogBus if initialized, otherwise direct push
        if (this._bus) {
            this._bus.log(tag, msg);
        } else {
            push({ type: 'engine_log', tag, message: msg, ts: new Date().toISOString() });
        }
    }

    // ── Feature 6: Auto-select execution mode from memory health ─────────────

    /**
     * Examines memory health stats and auto-selects the best execution mode.
     * Overrides the user-requested mode only when memory data strongly justifies it.
     *
     *   Memory health:  HIGH   → FAST   (memory knows everything, skip redundant discovery)
     *   Memory health:  MEDIUM → MODERATE (balanced, some memory, some fresh discovery)
     *   Memory health:  LOW    → DEEP   (insufficient memory, go thorough)
     *   No memory data          → requested mode preserved
     */
    _autoSelectStrategy(push) {
        const stats = this.mem.summary();

        // Only auto-select if strategy not explicitly set by user to SAFE/AGGRESSIVE
        const lockedModes = ['SAFE', 'AGGRESSIVE'];
        if (lockedModes.includes(this._requestedMode.toUpperCase())) {
            this._elog(push, 'MODE', `Mode locked to ${this._requestedMode} (user override — auto-selection skipped)`);
            return;
        }

        const totalEndpoints = (stats.endpoints_seen || 0);
        const successRate    = totalEndpoints > 0
            ? ((stats.successful_endpoints || 0) / totalEndpoints)
            : -1;

        let autoMode = this._requestedMode;

        if (totalEndpoints === 0 || successRate < 0) {
            this._elog(push, 'MODE', `No prior scan data — using requested mode: ${this._requestedMode}`);
        } else if (successRate >= 0.8 && totalEndpoints >= 5) {
            autoMode = 'FAST';
            this._elog(push, 'MODE', `Memory health HIGH (${Math.round(successRate * 100)}% success, ${totalEndpoints} endpoints known) → auto-selected FAST mode`);
        } else if (successRate >= 0.5) {
            autoMode = 'MODERATE';
            this._elog(push, 'MODE', `Memory health MEDIUM (${Math.round(successRate * 100)}% success) → auto-selected MODERATE mode`);
        } else {
            autoMode = 'DEEP';
            this._elog(push, 'MODE', `Memory health LOW (${Math.round(successRate * 100)}% success, ${totalEndpoints} endpoints known) → auto-selected DEEP mode`);
        }

        if (autoMode !== this._requestedMode) {
            this.strategy = fromMode(autoMode);
            this._elog(push, 'MODE', `Strategy updated: ${this._requestedMode} → ${autoMode}`);
        }
    }

    // ── Feature 2: Smart ID resolution (per-endpoint, pre-scan phase) ────────

    /**
     * Called BEFORE resolvePathParams.
     * Pre-fills context store with memory-known IDs for unresolved params.
     *
     * @param {object}  endpoint - normalized endpoint
     * @param {object}  profile  - execution profile
     * @param {Context} context  - shared context store
     * @returns {string[]} list of param names injected from memory
     */
    injectIds(endpoint, profile, context) {
        if (!this.strategy.inject_memory_ids) return [];
        const key = `${endpoint.method} ${endpoint.path}`;
        const injected = [];

        for (const param of (endpoint.path_params || [])) {
            // Only inject if user hasn't manually specified a value
            const manualHint = (profile.path_params || {})[param];
            if (manualHint && manualHint.resolver_type === 'manual' && manualHint.value !== undefined) continue;

            // Skip if context already has a value (from parent response)
            if (context.has(param)) continue;

            const memId = this.mem.getBestId(key, param);
            if (memId) {
                context.set(param, memId);
                injected.push(param);
            }
        }

        if (!this._memoryInjected[key]) this._memoryInjected[key] = {};
        this._memoryInjected[key].ids = injected;
        return injected;
    }

    // ── Feature 3: Payload auto-discovery ────────────────────────────────────

    /**
     * Called BEFORE resolvePayload.
     * If memory has a proven payload and strategy allows, injects it as manual_template.
     *
     * @param {object}  endpoint - normalized endpoint
     * @param {object}  profile  - execution profile (cloned to avoid mutation)
     * @param {object}  sources  - { openapi, postman, har, curl }
     * @returns {{ profile: object, injectedPayload: boolean }}
     */
    enhancePayloadContext(endpoint, profile, sources) {
        const key = `${endpoint.method} ${endpoint.path}`;
        if (!this._memoryInjected[key]) this._memoryInjected[key] = {};

        if (!this.strategy.inject_memory_payload) {
            return { profile, injectedPayload: false };
        }
        if (!endpoint.requires_body) {
            return { profile, injectedPayload: false };
        }
        // Only inject if no manual template already set
        if (profile.body && profile.body.source === 'manual_template' && profile.body.template) {
            return { profile, injectedPayload: false };
        }
        // Only inject in FAST mode (memory first), or if no other source exists
        const hasOtherSource = (sources.openapi && sources.openapi[key]) ||
                               (sources.postman && sources.postman[key]);
        if (this.strategy.name !== 'FAST' && hasOtherSource) {
            return { profile, injectedPayload: false };
        }

        const memPayload = this.mem.getBestPayload(key);
        if (!memPayload) return { profile, injectedPayload: false };

        // Inject as manual_template (priority 1 in resolver)
        const enhancedProfile = {
            ...profile,
            body: { source: 'memory', template: memPayload.body }
        };
        this._memoryInjected[key].payload = true;
        return { profile: enhancedProfile, injectedPayload: true };
    }

    // ── Feature 4: Outcome recording (Self-Learning Memory) ──────────────────

    recordIdOutcomes(endpoint, resolution_log, withAuthResp, injectedFromMemory = []) {
        const key = `${endpoint.method} ${endpoint.path}`;
        const gotResponse = withAuthResp && withAuthResp.status > 0 && !withAuthResp.error;

        for (const log of (resolution_log || [])) {
            if (log.resolved) {
                // If this param was pre-injected from memory (via injectIds), credit 'memory'
                // not 'context_store' — resolvePathParams can't distinguish the two
                const source = injectedFromMemory.includes(log.param) ? 'memory' : (log.source || 'unknown');
                if (gotResponse) {
                    this.mem.recordIdSuccess(key, log.param, log.value, source);
                } else {
                    this.mem.recordIdFailure(key, log.param, log.value, source);
                }
            } else {
                this.mem.recordIdFailure(key, log.param, null, 'unresolved');
            }
        }
    }

    recordRequestOutcome(endpoint, sentBody, payloadSource, withAuthResp, noAuthResp) {
        const key = `${endpoint.method} ${endpoint.path}`;
        const status = withAuthResp ? withAuthResp.status : 0;
        const hasResponse = status > 0 && !withAuthResp.error;
        const authOk      = status >= 200 && status < 300;
        const authRejected = noAuthResp && (noAuthResp.status === 401 || noAuthResp.status === 403);

        // Payload recording
        if (endpoint.requires_body && sentBody !== null && sentBody !== undefined) {
            const isPayloadOk = status !== 400 && status !== 422 && hasResponse;
            if (isPayloadOk && payloadSource) {
                this.mem.recordPayloadSuccess(key, sentBody, payloadSource, status);
            } else if ((status === 400 || status === 422) && payloadSource) {
                this.mem.recordPayloadFailure(key, sentBody, payloadSource, status);
            }
        }

        // Endpoint outcome
        this.mem.recordOutcome(key, { got_response: hasResponse, auth_ok: authOk, auth_rejected: authRejected });

        // Also record in LearningContextStore
        try {
            this.ctx.recordEndpointOutcome(key, { success: hasResponse, strategyName: this.strategy.name });
            if (hasResponse && sentBody !== null && sentBody !== undefined && (status !== 400 && status !== 422)) {
                if (payloadSource) this.ctx.recordPayloadSuccess(key, sentBody, payloadSource, status);
            }
        } catch { /* non-fatal */ }

        if (hasResponse) this._resolvedCount++;
        return { hasResponse, authOk };
    }

    recordDiscoveredIds(endpoint, context, prevContextSnapshot) {
        const key = `${endpoint.method} ${endpoint.path}`;
        for (const [param, val] of Object.entries(context.dump())) {
            if (prevContextSnapshot[param] === val) continue;
            if (typeof val !== 'string') continue;
            this.mem.recordIdSuccess(key, param, val, 'context_store');
        }
    }

    // ── Feature 5: AI Explainability ─────────────────────────────────────────

    buildExplanation(opts) {
        const key = `${opts.endpoint.method} ${opts.endpoint.path}`;
        const memCtx = this._memoryInjected[key] || {};
        const explanation = buildExplanation({
            ...opts,
            strategy_name:  this.strategy.name,
            memory_context: {
                injected_ids:     memCtx.ids    || [],
                injected_payload: memCtx.payload || false
            }
        });
        this._explanations[key] = explanation;
        return explanation;
    }

    getAllExplanations() { return { ...this._explanations }; }

    // ── Feature 7: Safe fallback helpers ─────────────────────────────────────

    markSkipped() { this._skippedCount++; }

    finalize() {
        // Save to legacy memory-manager (memory.json)
        this.mem.recordModeRun(this.strategy.name, this._resolvedCount, this._skippedCount);
        this.mem.save();
        // Sync scan stats to LearningContextStore
        try {
            this.ctx.recordStrategyRun(this.strategy.name, this._resolvedCount, this._skippedCount);
            this.ctx.save();
        } catch { /* non-fatal */ }
    }

    buildSummary() {
        return buildLearningSummary({
            strategy:      this.strategy.name,
            endpointCount: this._resolvedCount + this._skippedCount,
            resolvedCount: this._resolvedCount,
            skippedCount:  this._skippedCount,
            memoryStats:   this.mem.summary()
        });
    }

    // ═══════════════════════════════════════════════════════════════════════════
    // ── CORE CONTROLLER: run() ────────────────────────────────────────────────
    // ═══════════════════════════════════════════════════════════════════════════

    /**
     * Main orchestrator. Replaces runSecurityScan in scan.js.
     * Drives all 7 features as an integrated pipeline.
     *
     * @param {object}   cfg   - full scan config
     * @param {object}   state - shared mutable scan state { abort, results, requestLog }
     * @param {Function} push  - SSE broadcast function
     */
    async run(cfg, state, push) {
        // Initialize LiveLogBus for this scan session
        this._bus = new LiveLogBus(push);
        const elog = (tag, msg) => this._elog(push, tag, msg);

        // Guarantee scan_done is always sent — even if an unexpected error occurs mid-scan.
        let _scanDoneSent = false;
        let _scanError    = null;

        try {

        state.abort      = false;
        state.results    = [];
        state.requestLog = [];

        const normalizedEndpoints = cfg.normalizedEndpoints || normalize(cfg.endpoints || '');
        const baseUrl      = (cfg.base_url || 'http://localhost:3000').replace(/\/$/, '');
        const uatUrl       = cfg.uat_url || cfg.base_url || '';
        const token        = cfg.token || null;
        const scanConfig   = cfg.scan_config || {};
        const profile      = cfg.profile || {};
        const payloadSources = cfg.payloads || {};
        const extraHeaders = cfg.extraHeaders || {};
        const learnedPatterns = Array.isArray(cfg.learned_patterns)
            ? cfg.learned_patterns
            : this.ctx.getLearnedPatterns({ minConfidence: 0.55 });

        // AI layer — capture repo_id for knowledge lookup
        this._repoId = cfg.repo_id || null;

        // Log LLM status (non-blocking — don't await in hot path)
        modelClient.isAvailable().then(available => {
            if (available) {
                elog('AI', `[AI] Ollama ready — model: ${modelClient.model} — LLM payload generation active`);
            } else {
                elog('AI', `[AI] Ollama not detected — rule-based mode (install Ollama + run: ollama pull ${modelClient.model})`);
            }
        }).catch(() => {});

        let execOrder = cfg.order || normalizedEndpoints.map(ep => `${ep.method} ${ep.path}`);

        const context   = new Context(profile.initial_values || {});
        const { graph } = buildGraph(normalizedEndpoints);

        // ── Feature 6: Auto-select execution mode from memory health ──────────
        this._autoSelectStrategy(push);
        elog('MODE', `Running in ${this.strategy.name} mode — ${normalizedEndpoints.length} endpoints queued`);
        elog('AI', `[LEARNING] ${learnedPatterns.length} stable learned pattern(s) loaded from learning_context.json`);
        push({
            type: 'scan_start',
            total: normalizedEndpoints.length,
            categories: scanConfig.enabled_categories || 'all',
            learning_strategy: this.strategy.name
        });

        // ── Feature 4: Bulk memory injection BEFORE pre-resolution ────────────
        // Pre-warm context so pre-resolution can skip params already known from memory.
        normalizedEndpoints.forEach(ep => this.injectIds(ep, profile, context));

        // Pre-warm validation_errors from memory → enables adaptive_learning on repeat scans.
        // Context resets per scan, so errors from a previous scan's 400/422 responses would
        // otherwise be lost. Memory stores them persistently so resolvePayload can use them.
        normalizedEndpoints.forEach(ep => {
            const k = `${ep.method} ${ep.path}`;
            const storedErrors = this.mem.getValidationErrors(k);
            if (storedErrors) context.set(`${k}:validation_errors`, storedErrors);
        });

        // ── DUAL BATCH CLASSIFICATION ─────────────────────────────────────────
        const batch1 = normalizedEndpoints.filter(ep => !ep.path_params?.length);
        const batch2 = normalizedEndpoints.filter(ep => ep.path_params && ep.path_params.length > 0);

        elog('BATCH', `[DISCOVERY] ${normalizedEndpoints.length} routes found`);
        elog('BATCH', `[BATCH] ${batch1.length} non-ID APIs → Batch 1`);
        elog('BATCH', `[BATCH] ${batch2.length} ID-based APIs → Batch 2`);
        push({ type: 'batch_classified', batch1_count: batch1.length, batch2_count: batch2.length, total: normalizedEndpoints.length });

        // ── Build endpoint map for fast lookup ────────────────────────────────
        const epMap = {};
        normalizedEndpoints.forEach(ep => { epMap[`${ep.method} ${ep.path}`] = ep; });

        const total  = normalizedEndpoints.length;
        let   testId = 0;
        let   done   = 0;

        const batchArgs = {
            context, profile, payloadSources, extraHeaders,
            baseUrl, uatUrl, token, scanConfig, state, push, elog,
            getTestId:    () => testId,
            addTestId:    (n) => { testId += n; },
            getDone:      () => done,
            incDone:      () => { done++; },
            total,
            allEndpoints: normalizedEndpoints  // full list so batch2 can find batch1's GET list endpoints
            ,learnedPatterns
        };

        // ── PARALLEL EXECUTION: Batch 1 (immediate) + Batch 2 (ID resolution in background) ──
        elog('BATCH', `[BATCH] Starting parallel execution — Batch 1 immediate | Batch 2 ID resolution in background`);

        // Global scan timeout: default 30 min for large services, configurable via scan_config.scan_timeout_ms
        const SCAN_TIMEOUT_MS = scanConfig.scan_timeout_ms || 30 * 60 * 1000;
        elog('MODE', `[TIMEOUT] Global scan timeout set to ${Math.round(SCAN_TIMEOUT_MS / 60000)} minutes`);

        let scanTimedOut = false;
        const scanTimeout = setTimeout(() => {
            scanTimedOut = true;
            state.abort = true;
            push({ type: 'engine_log', tag: 'TIMEOUT', message: `Scan exceeded ${Math.round(SCAN_TIMEOUT_MS / 60000)}-minute limit — stopping gracefully`, ts: new Date().toISOString() });
            push({ type: 'error', message: `Scan timeout: exceeded ${Math.round(SCAN_TIMEOUT_MS / 60000)} minutes. Partial results available.` });
        }, SCAN_TIMEOUT_MS);

        try {
            await Promise.all([
                this._runBatch1(batch1, batchArgs),
                this._runBatch2(batch2, batchArgs, cfg)
            ]);
        } finally {
            clearTimeout(scanTimeout);
            if (scanTimedOut) {
                elog('TIMEOUT', `[TIMEOUT] Scan stopped after timeout — ${state.results.length} results collected so far`);
            }
        }

        // ── Scan-level advanced checks: GraphQL should run once, not per route ─
        if (!state.abort && scanConfig.graphql_tests) {
            try {
                elog('SCAN', '[ADVANCED] Running GraphQL introspection + batch checks');
                const gqlResults = await runGraphQLChecks(baseUrl, token, scanConfig);
                gqlResults.forEach((r, idx) => { r.testId = testId + idx + 1; });
                testId += gqlResults.length;
                state.results.push(...gqlResults);
                if (gqlResults.length) {
                    push({
                        type: 'endpoint_done',
                        key: 'POST /graphql',
                        progress: { done, total },
                        results: gqlResults
                    });
                }
            } catch (e) {
                elog('FALLBACK', `[ADVANCED] GraphQL checks skipped: ${e.message}`);
            }
        }

        // ── Feature 4: Finalize — save memory, push summary ───────────────────
        elog('LEARNING', 'Saving memory — successful IDs and payloads stored');
        push({ type: 'phase_done', phase: 'learning' });
        this.finalize();
        const learningSummary = this.buildSummary();
        push({ type: 'learning_summary', ...learningSummary });
        elog('REPORT', `Scan complete — ${state.results.length} results generated`);
        push({ type: 'phase_done', phase: 'report' });

        // Only send FAIL requestLog entries in scan_done (not full log) to keep SSE payload small.
        // Frontend testResults[] is already built from endpoint_done events.
        const failKeys = new Set(
            state.results.filter(r => r.result === 'FAIL').map(r => `${r.method} ${r.route}`)
        );
        const failRequestLog = state.requestLog
            .filter(l => failKeys.has(`${l.method} ${l.route}`))
            .map(({ _is_fail, ...l }) => l);  // strip internal marker before sending

        push({
            type:        'scan_done',
            partial:     state.abort,   // true if scan was stopped/timed-out before completion
            summary:     summarize(state.results),
            total:       state.results.length,
            requestLog:  failRequestLog   // only FAIL entries — for FAIL Report & JIRA export
        });
        _scanDoneSent = true;

        } catch (err) {
            _scanError = err;
            try {
                push({ type: 'engine_log', tag: 'ERROR', message: `[ENGINE] Scan crashed: ${err.message}`, ts: new Date().toISOString() });
            } catch {}
        } finally {
            // If scan_done was never sent (crash before it), send it now so frontend never hangs.
            if (!_scanDoneSent) {
                try {
                    push({
                        type:       'scan_done',
                        partial:    true,
                        error:      _scanError ? _scanError.message : 'Scan ended unexpectedly',
                        summary:    summarize(state.results),
                        total:      state.results.length,
                        requestLog: []
                    });
                } catch {}
            }
        }
    }

    // ═══════════════════════════════════════════════════════════════════════════
    // ── BATCH 1: Non-ID APIs (run immediately, no param resolution needed) ────
    // ═══════════════════════════════════════════════════════════════════════════

    async _runBatch1(endpoints, args) {
        const { push, elog, state } = args;

        if (endpoints.length === 0) {
            push({ type: 'batch_status', batch: 1, status: 'empty', count: 0, message: 'No non-ID APIs' });
            return;
        }

        push({ type: 'batch_status', batch: 1, status: 'running', count: endpoints.length });
        elog('SCAN', `[SCAN] Running Batch 1 — ${endpoints.length} non-ID APIs (concurrency: 5)`);

        // Process in chunks of 5 concurrently for speed
        const CONCURRENCY = 5;
        for (let i = 0; i < endpoints.length; i += CONCURRENCY) {
            if (state.abort) { push({ type: 'aborted' }); return; }
            // Pause support — wait while paused without blocking event loop
            while (state.paused && !state.abort) { await sleep(200); }
            if (state.abort) { push({ type: 'aborted' }); return; }
            const chunk = endpoints.slice(i, i + CONCURRENCY);
            await Promise.all(chunk.map(endpoint => {
                const key = `${endpoint.method} ${endpoint.path}`;
                return this._processEndpoint({
                    key, endpoint,
                    context:        args.context,
                    profile:        args.profile,
                    payloadSources: args.payloadSources,
                    extraHeaders:   args.extraHeaders,
                    baseUrl:        args.baseUrl,
                    uatUrl:         args.uatUrl,
                    token:          args.token,
                    scanConfig:     args.scanConfig,
                    learnedPatterns: args.learnedPatterns,
                    state:          args.state,
                    push, elog,
                    testId:   args.getTestId,
                    addTestId: args.addTestId,
                    done:     args.getDone,
                    total:    args.total,
                    incDone:  args.incDone
                });
            }));
        }

        push({ type: 'batch_status', batch: 1, status: 'completed', count: endpoints.length });
        elog('SWITCH', `[SWITCH] Batch 1 completed → ${endpoints.length} APIs scanned`);
    }

    // ═══════════════════════════════════════════════════════════════════════════
    // ── BATCH 2: ID-dependent APIs (resolve IDs in background, then scan) ─────
    // ═══════════════════════════════════════════════════════════════════════════

    async _runBatch2(endpoints, args, cfg) {
        const { push, elog, context, baseUrl, token, extraHeaders, state } = args;

        if (endpoints.length === 0) {
            push({ type: 'batch_status', batch: 2, status: 'empty', count: 0, message: 'No ID-dependent APIs' });
            return;
        }

        push({ type: 'batch_status', batch: 2, status: 'resolving', count: endpoints.length });
        elog('ID', `[ID] Resolving IDs for ${endpoints.length} ID-based APIs (background)`);

        let resolved = 0;
        let unresolved = 0;

        // Timeout guard: if ID resolution hangs (e.g. slow external API), bail after 60s.
        const ID_RESOLVE_TIMEOUT_MS = 60 * 1000;
        try {
            const resolutionReport = await Promise.race([
                preResolveIds(
                    endpoints,              // batch2 endpoints — what needs resolving
                    context,
                    baseUrl,
                    token,
                    extraHeaders,
                    cfg.db_config || null,
                    push,
                    args.allEndpoints,      // ALL endpoints — so parent GET /products etc. are findable
                    { repo_intelligence: cfg.repo_intelligence || null }
                ),
                new Promise((_, reject) =>
                    setTimeout(() => reject(new Error('ID resolution timeout (60s) — continuing with partial context')), ID_RESOLVE_TIMEOUT_MS)
                )
            ]);

            resolved   = resolutionReport.filter(r => r.value !== null).length;
            unresolved = resolutionReport.filter(r => r.value === null).length;

            elog('ID', `[ID] Resolution complete — ${resolved} resolved, ${unresolved} unresolved`);
            push({ type: 'batch2_resolution_done', resolved, unresolved, report: resolutionReport });

            if (unresolved > 0) {
                const unresolvedList = resolutionReport
                    .filter(r => r.value === null)
                    .map(r => `${r.param} (${r.endpoint})`).join(', ');
                elog('SKIP', `[SKIP] Unresolved params: ${unresolvedList}`);
            }
        } catch (e) {
            elog('FALLBACK', `[FALLBACK] Batch 2 ID resolution error: ${e.message} — continuing with context fallback`);
        }

        push({ type: 'batch_status', batch: 2, status: 'running', count: endpoints.length, resolved, unresolved });
        elog('SWITCH', `[SWITCH] Batch 2 ready — scanning ${endpoints.length} ID-based APIs (concurrency: 3)`);

        // Batch 2 uses lower concurrency (3) — ID-based endpoints are stateful
        const CONCURRENCY_B2 = 3;
        for (let i = 0; i < endpoints.length; i += CONCURRENCY_B2) {
            if (state.abort) { push({ type: 'aborted' }); return; }
            // Pause support — wait while paused without blocking event loop
            while (state.paused && !state.abort) { await sleep(200); }
            if (state.abort) { push({ type: 'aborted' }); return; }
            const chunk = endpoints.slice(i, i + CONCURRENCY_B2);
            await Promise.all(chunk.map(endpoint => {
                const key = `${endpoint.method} ${endpoint.path}`;
                return this._processEndpoint({
                    key, endpoint,
                    context:        args.context,
                    profile:        args.profile,
                    payloadSources: args.payloadSources,
                    extraHeaders:   args.extraHeaders,
                    baseUrl:        args.baseUrl,
                    uatUrl:         args.uatUrl,
                    token:          args.token,
                    scanConfig:     args.scanConfig,
                    learnedPatterns: args.learnedPatterns,
                    state:          args.state,
                    push, elog,
                    testId:   args.getTestId,
                    addTestId: args.addTestId,
                    done:     args.getDone,
                    total:    args.total,
                    incDone:  args.incDone
                });
            }));
        }

        push({ type: 'batch_status', batch: 2, status: 'completed', count: endpoints.length });
        elog('BATCH', `[BATCH 2] Completed — ${endpoints.length} ID-based APIs processed`);
    }

    // ═══════════════════════════════════════════════════════════════════════════
    // ── Per-endpoint processing (extracted from scan loop) ────────────────────
    // ═══════════════════════════════════════════════════════════════════════════

    async _processEndpoint({
        key, endpoint, context, profile, payloadSources, extraHeaders,
        baseUrl, uatUrl, token, scanConfig, state, learnedPatterns,
        push, elog,
        testId, addTestId, done, total, incDone
    }) {
        // ── Feature 2: Inject memory IDs per-endpoint (in-loop refresh) ──────
        const injectedIds = this.injectIds(endpoint, profile, context);
        // (per-endpoint injection log suppressed — too noisy for large scans)

        const { resolved_path, unresolved, resolution_log } = resolvePathParams(endpoint, profile, context);

        if (unresolved.length > 0) {
            elog('SKIP', `${key} — unresolved params: ${unresolved.join(', ')}`);
            push({ type: 'skip', key, reason: `Unresolved path params: ${unresolved.join(', ')}`, log: resolution_log });
            this.markSkipped();
            incDone();
            return;
        }

        // ── Feature 7: Safe mode dangerous-route guard ────────────────────────
        const mode = (scanConfig.execution_mode || 'SAFE').toUpperCase();
        if (mode === 'SAFE' && scanConfig.skip_dangerous) {
            const DANGEROUS = ['/delete','/remove','/destroy','/deactivate','/ban','/suspend','/reset-password','/change-password'];
            if (DANGEROUS.some(p => resolved_path.toLowerCase().includes(p))) {
                push({ type: 'skip', key, reason: 'Dangerous route in SAFE mode' });
                incDone();
                return;
            }
        }

        // ── Feature 3: Payload auto-discovery ────────────────────────────────
        const sources = { openapi: payloadSources, postman: {}, har: {}, curl: {} };
        const { profile: enhancedProfile, injectedPayload } = this.enhancePayloadContext(endpoint, profile, sources);
        let { body: sentBody, source: payloadSource } = resolvePayload(
            endpoint, enhancedProfile, context, sources
        );

        // ── AI Payload Fallback — LLM generates payload when all rule-based sources fail ──
        // Only fires when: endpoint needs body + all rules returned null + Ollama available
        if (endpoint.requires_body && sentBody === null && !state.abort) {
            try {
                const repoContext  = knowledgeStore.getEndpointKnowledge(key, this._repoId);
                const storedErrors = this.mem.getValidationErrors(key);
                const llmPayload   = await modelClient.generatePayload(endpoint, repoContext, storedErrors);
                if (llmPayload) {
                    sentBody      = llmPayload;
                    payloadSource = 'llm_generated';
                    elog('AI', `[AI] Generated payload for ${key}: ${JSON.stringify(llmPayload).slice(0, 120)}`);
                }
            } catch { /* non-fatal — continue without LLM payload */ }
        }

        // ── Abort check before making requests (allows fast stop) ────────────
        if (state.abort) return;

        const endpointBaseUrl = endpoint._base_url || endpoint.base_url || baseUrl;
        const endpointUatUrl  = endpoint._base_url || endpoint.base_url || uatUrl;

        // ── WITH_AUTH request ─────────────────────────────────────────────────
        const reqWithAuth = buildRequest(endpoint, resolved_path, endpointBaseUrl, token, sentBody, extraHeaders);
        push({ type: 'requesting', key, testType: 'WITH_AUTH', url: reqWithAuth.url });
        const withAuthResp = await executeWithRetry(reqWithAuth);

        // Snapshot context before extractAndStoreIds for learning diff
        const contextSnapshotBefore = context.dump();
        context.setResponse(key, withAuthResp);
        this._extractAndStoreIds(context, key, withAuthResp.body, endpoint);
        if ((withAuthResp.status === 400 || withAuthResp.status === 422) && withAuthResp.body) {
            context.set(`${key}:validation_errors`, withAuthResp.body);
            // Persist to memory so adaptive_learning fires on next scan (context resets per scan)
            this.mem.recordValidationErrors(key, withAuthResp.body);
        }

        // ── NO_AUTH request ───────────────────────────────────────────────────
        let noAuthResp = null;
        if (!state.abort && scanConfig.test_no_auth !== false && endpoint.requires_auth) {
            const reqNoAuth = buildRequest(endpoint, resolved_path, endpointBaseUrl, null, sentBody, extraHeaders);
            push({ type: 'requesting', key, testType: 'NO_AUTH', url: reqNoAuth.url });
            noAuthResp = await executeWithRetry(reqNoAuth);
        }

        // ── Feature 4: Record outcomes into memory ────────────────────────────
        this.recordIdOutcomes(endpoint, resolution_log, withAuthResp, injectedIds);
        this.recordRequestOutcome(endpoint, sentBody, payloadSource, withAuthResp, noAuthResp);
        this.recordDiscoveredIds(endpoint, context, contextSnapshotBefore);

        // ── Auto Training Data Collection ─────────────────────────────────────
        // If payload was LLM-generated, record outcome for future fine-tuning
        if (payloadSource === 'llm_generated') {
            modelClient.recordPayloadOutcome(key, withAuthResp?.status || 0, withAuthResp?.body);
        }

        const results = scanEndpoint(endpoint, resolved_path, withAuthResp, noAuthResp, scanConfig, sentBody, testId());

        try {
            const advancedResults = await runEndpointAdvancedChecks({
                endpoint,
                resolvedPath: resolved_path,
                baseUrl: endpointBaseUrl,
                token,
                sentBody,
                extraHeaders,
                scanConfig,
                withAuthResp
            });
            advancedResults.forEach((r, idx) => { r.testId = testId() + results.length + idx + 1; });
            results.push(...advancedResults);
        } catch (e) {
            elog('FALLBACK', `[ADVANCED] ${key} checks skipped: ${e.message}`);
        }

        try {
            const learnedResults = await runLearnedPatternChecks({
                endpoint,
                resolvedPath: resolved_path,
                baseUrl: endpointBaseUrl,
                token,
                sentBody,
                extraHeaders,
                scanConfig,
                withAuthResp,
                patterns: learnedPatterns || []
            });
            learnedResults.forEach((r, idx) => { r.testId = testId() + results.length + idx + 1; });
            learnedResults.forEach(r => {
                if (r.pattern_id) this.ctx.recordLearnedPatternOutcome(r.pattern_id, r.result, { route: `${r.method} ${r.route}` });
            });
            if (learnedResults.length) results.push(...learnedResults);
        } catch (e) {
            elog('FALLBACK', `[LEARNING] Learned pattern checks skipped for ${key}: ${e.message}`);
        }

        // ── Feature 5: Build AI explanation — only attach to FAIL results ─────
        // Attaching to every result caused 10K+ large SSE events → browser freeze on big scans
        const explanation = this.buildExplanation({
            endpoint,
            resolved_path,
            resolution_log,
            payload_source:   payloadSource,
            payload_body:     sentBody,
            with_auth_status: withAuthResp ? withAuthResp.status : null,
            no_auth_status:   noAuthResp   ? noAuthResp.status   : null
        });
        results.forEach(r => {
            if (r.result === 'FAIL') r.scan_explanation = explanation;
            // PASS/SKIP results omit scan_explanation to keep SSE payload small
        });

        // ── AI FAIL Triage — LLM verifies if FAIL is real vulnerability or false positive ──
        // Non-blocking: runs async, updates result in-place before SSE push below
        const failResults = results.filter(r => r.result === 'FAIL');
        if (failResults.length > 0) {
            try {
                const triage = await modelClient.triageFail(endpoint, withAuthResp, noAuthResp);
                if (triage) {
                    failResults.forEach(r => {
                        r.ai_triage = triage;
                        // Mark probable false positives — UI can dim/filter them
                        if (triage.is_false_positive && triage.confidence >= 70) {
                            r.probable_false_positive = true;
                        }
                    });
                }
            } catch { /* non-fatal */ }
        }

        addTestId(results.length);
        state.results.push(...results);

        // FAIL-first requestLog strategy:
        //   - ALWAYS save log for any endpoint with a FAIL result (no cap — needed for reports)
        //   - Save PASS/SKIP logs only for the first 50 endpoints (context, low priority)
        // This ensures ALL FAIL entries have complete request/response data in the fail report.
        // Previously: flat cap of 300 meant late-scan FAILs had no request data in reports.
        const hasFail = results.some(r => r.result === 'FAIL');
        const alreadyLogged = state.requestLog.some(l =>
            l.method === endpoint.method && l.route === resolved_path && (!l.base_url || l.base_url === endpointBaseUrl)
        );
        const passLogCount  = state.requestLog.filter(l => !l._is_fail).length;

        if (!alreadyLogged && (hasFail || passLogCount < 50)) {
            const trimResp = (r) => r ? {
                status:  r.status,
                headers: r.headers || {},
                body:    r.body,          // parsed JSON — needed by FAIL report
                error:   r.error || null
            } : null;
            state.requestLog.push({
                method:         endpoint.method,
                route:          resolved_path,
                base_url:       endpointBaseUrl,
                repo_path:      endpoint._repo_path || null,
                reqHeaders:     reqWithAuth.headers,
                reqBody:        sentBody,
                withAuthResp:   trimResp(withAuthResp),
                noAuthResp:     trimResp(noAuthResp),
                curl_with_auth: toCurl(reqWithAuth, endpointUatUrl),
                curl_no_auth:   noAuthResp
                    ? toCurl(buildRequest(endpoint, resolved_path, endpointBaseUrl, null, sentBody, extraHeaders), endpointUatUrl)
                    : null,
                _is_fail:       hasFail   // internal marker — stripped before sending via SSE
            });
        }

        incDone();
        push({
            type:     'endpoint_done',
            key,
            progress: { done: done(), total },
            results
            // summary removed — was O(n²) per endpoint on large scans
        });
        await sleep(1); // 1ms yield (was 5ms — saves 4s on 1000-endpoint scans)
    }

    // ── Feature 4: Extract and store IDs from responses ───────────────────────

    _extractAndStoreIds(context, key, body, endpoint) {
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
}

module.exports = { LearningEngine };
