'use strict';
/**
 * core/controller/CoreController.js
 * MAIN BACKBONE of Security Tool v5.
 *
 * Orchestrates the full 15-step pipeline:
 *
 *   STEP  1 → Load UI config
 *   STEP  2 → Parse AI instruction
 *   STEP  3 → Normalize AI config
 *   STEP  4 → Merge UI + AI + defaults
 *   STEP  5 → Validate safety constraints
 *   STEP  6 → Build execution plan
 *   STEP  7 → Scan repository (if repo path provided)
 *   STEP  8 → Extract + normalize routes
 *   STEP  9 → Detect dynamic params
 *   STEP 10 → Discover payloads
 *   STEP 11 → Resolve IDs (via LearningEngine pre-resolution)
 *   STEP 12 → Execute scan engine (LearningEngine.run)
 *   STEP 13 → Update LearningContextStore
 *   STEP 14 → Build reports / AI post-processing
 *   STEP 15 → Return final response + logs
 *
 * AI ROLE: instruction parsing + result post-processing only.
 * EXECUTION ROLE: LearningEngine (core execution controller).
 */

// ── Core sub-modules ──────────────────────────────────────────────────────────
const { parse: parseInstruction }    = require('../ai/AIInstructionParser');
const { normalize: normalizeAiCfg }  = require('../ai/AIConfigNormalizer');
const { postProcess, buildAISummary} = require('../ai/AIExplanationService');
const { merge: mergeConfig }         = require('./ConfigMerger');
const { validate: validateSafety }   = require('./SafetyValidator');
const { LiveLogBus }                 = require('../logging/LiveLogBus');
const { store: ctxStore }            = require('../learning/LearningContextStore');
const { saveReports, resolveSavePath } = require('../reporter/ReportSaver');

// ── Existing engine modules ───────────────────────────────────────────────────
const { normalize: normalizeEndpoints }             = require('../../normalizer');
const { build: buildGraph, sort: sortGraph }        = require('../../dependency-graph');
const { parseAll }                                  = require('../../parsers/index');
const { scanRepository }                            = require('../../repo-scanner');
const { checkoutGitRepository }                     = require('../../git-utils');
const { LearningEngine }                            = require('../../learning');
const { analyzeRepository }                         = require('../../ai/CodeIntelligence');
const { knowledgeStore }                            = require('../../ai/KnowledgeStore');
const { detectDbConfigFromRepo, maskDbConfig }       = require('../../db-env-detector');
const { summarize, toCSV, toFailReport }            = require('../../reporter');
const { autoAcquireToken }                          = require('../../id-resolver');
const { runStaticFileScan, isStructuredRepo }       = require('../../static-file-scanner');
const http  = require('http');
const https = require('https');

/**
 * Quick check: can we reach base_url in under 3 seconds?
 * Returns true if any response (even 4xx/5xx) comes back — just confirms TCP+HTTP works.
 */
function checkBaseUrlReachable(url, timeoutMs = 3000) {
    return new Promise(resolve => {
        if (!url) return resolve(false);
        let parsed;
        try { parsed = new URL(url); } catch { return resolve(false); }
        const lib = parsed.protocol === 'https:' ? https : http;
        const req = lib.request({
            hostname: parsed.hostname,
            port:     parsed.port || (parsed.protocol === 'https:' ? 443 : 80),
            path:     '/',
            method:   'HEAD',
            timeout:  timeoutMs,
            rejectUnauthorized: false  // allow self-signed certs
        }, () => { req.destroy(); resolve(true); });
        req.on('error',   () => resolve(false));
        req.on('timeout', () => { req.destroy(); resolve(false); });
        req.setTimeout(timeoutMs);
        req.end();
    });
}

class CoreController {
    /**
     * @param {object}   rawInput - raw HTTP request body from UI
     * @param {object}   state    - shared mutable scan state { abort, results, requestLog }
     * @param {Function} push     - SSE broadcast function
     */
    constructor(rawInput, state, push) {
        this._raw   = rawInput || {};
        this._state = state;
        this._push  = push;
        this._log   = new LiveLogBus(push);
        this._cfg   = null;
        this._aiCfg = null;
    }

    /**
     * Execute the full 15-step pipeline.
     * This is the single entry point called by routes.js.
     */
    async execute() {
        const log = this._log;

        try {
            // ── STEP 1: Load UI config ──────────────────────────────────────────
            log.engine('Core Controller initialized — beginning 15-step pipeline');

            // ── STEP 2: Parse AI instruction ────────────────────────────────────
            const instruction = this._raw.ai_instruction || this._raw.instruction || '';
            let parsedAi = { ok: true, config: {}, warnings: [] };
            if (instruction) {
                log.ai(`Parsing instruction: "${instruction}"`);
                parsedAi = parseInstruction(instruction);
                if (!parsedAi.ok) {
                    log.ai(`Failed to parse instruction → using default config`);
                } else {
                    log.ai(`Instruction parsed — ${Object.keys(parsedAi.config).length} config keys extracted`);
                }
                parsedAi.warnings.forEach(w => log.ai(w));
            }

            // ── STEP 3: Normalize AI config ─────────────────────────────────────
            this._aiCfg = normalizeAiCfg(parsedAi.config);
            if (this._aiCfg.execution_mode) {
                log.ai(`[AI] Mode override: ${this._aiCfg.execution_mode}`);
            }
            if (this._aiCfg.categories) {
                log.ai(`[AI] Category filter: ${this._aiCfg.categories.join(', ')}`);
            }
            if (!this._aiCfg.allow_post_fallback) log.ai('[AI] POST fallback disabled');
            if (!this._aiCfg.allow_db_fallback)   log.ai('[AI] DB fallback disabled');

            // ── STEP 4: Merge UI + AI + defaults ───────────────────────────────
            this._cfg = mergeConfig(this._raw, this._aiCfg);
            log.engine(`Config merged — mode: ${this._cfg.scan_config.execution_mode}, base: ${this._cfg.base_url}`);

            // ── STEP 5: Validate safety ─────────────────────────────────────────
            const validation = validateSafety(this._cfg);
            validation.warnings.forEach(w => log.log('VALIDATOR', w));
            if (!validation.valid) {
                const errMsg = validation.errors.join('; ');
                log.error(`Safety validation failed: ${errMsg}`);
                this._push({ type: 'error', message: `Config validation failed: ${errMsg}` });
                return;
            }
            log.log('VALIDATOR', 'Safety validation passed');

            // ── STEP 6: Build execution plan ────────────────────────────────────
            log.phaseStart('DISCOVERY', 'Scanning repository and API specs…');

            // ── STEP 7: Scan repository ─────────────────────────────────────────
            const repoScans = [];
            let repoId = null;
            const repoPaths = [
                ...(Array.isArray(this._cfg.repo_paths) ? this._cfg.repo_paths : []),
                ...(this._cfg.repo_path ? [this._cfg.repo_path] : [])
            ].filter(Boolean);

            if (this._cfg.git_config?.url) {
                try {
                    log.discovery(`Git source selected — checking out ${this._cfg.git_config.url.replace(/:\/\/[^/@]+@/, '://***@')}`);
                    const gitCheckout = checkoutGitRepository(this._cfg.git_config);
                    repoPaths.push(gitCheckout.root_path);
                    if (this._cfg.repo_target_urls?.[this._cfg.git_config.url]) {
                        this._cfg.repo_target_urls[gitCheckout.root_path] = this._cfg.repo_target_urls[this._cfg.git_config.url];
                    }
                    log.discovery(`Git checkout ready — scanning ${gitCheckout.root_path}`);
                } catch (e) {
                    log.fallback(`Git checkout failed: ${e.message} — continuing without Git repo`);
                }
            }

            if (repoPaths.length > 0) {
                for (const repoPath of [...new Set(repoPaths)]) {
                    log.discovery(`Scanning repository: ${repoPath}`);
                    try {
                        const scan = scanRepository(repoPath);
                        if (!scan.ok) {
                            log.fallback(`Repo scan failed: ${scan.error} — continuing without repo`);
                            continue;
                        }

                        const rc = scan.routes ? scan.routes.length : 0;
                        const ec = (scan.scan_input?.normalized_endpoints || []).length;
                        log.discovery(`Repository scan complete — ${rc} route files, ${ec} endpoints extracted`);

                        const dynamic = (scan.scan_input?.normalized_endpoints || [])
                            .filter(ep => ep.path_params && ep.path_params.length > 0);
                        log.param(`${dynamic.length} dynamic param routes detected from repo`);
                        if (dynamic.length > 0) {
                            const paramNames = [...new Set(dynamic.flatMap(ep => ep.path_params || []))];
                            log.param(`Unique params: ${paramNames.slice(0, 10).join(', ')}${paramNames.length > 10 ? '…' : ''}`);
                        }
                        try {
                            scan.code_intelligence = await analyzeRepository(scan, { llm: false, levels: [1, 2, 3, 5, 6] });
                            const storedId = knowledgeStore.store(scan);
                            repoId = repoId || storedId;
                            log.ai(`Repo intelligence stored — repo_id: ${storedId || 'n/a'}`);
                        } catch (e) {
                            log.fallback(`Repo intelligence store failed: ${e.message}`);
                        }
                        repoScans.push(scan);
                    } catch (e) {
                        log.fallback(`Repo scan threw: ${e.message} — skipping repo discovery`);
                    }
                }
            } else {
                log.discovery('No repo path — using manual endpoints + API specs');
            }

            // ── STEP 8: Extract + normalize routes ──────────────────────────────
            log.phaseStart('ANALYSIS', 'Parsing API specs and normalizing endpoints…');

            const sources = parseAll({
                openapi: this._cfg.openapi || null,
                postman: this._cfg.postman || null,
                har:     this._cfg.har     || null,
                curl:    this._cfg.curl    || null
            });

            const openApiCount = Object.keys(sources.openapi || {}).length;
            const postmanCount = Object.keys(sources.postman || {}).length;
            if (openApiCount > 0) log.analysis(`OpenAPI: ${openApiCount} endpoint payloads parsed`);
            if (postmanCount > 0) log.analysis(`Postman: ${postmanCount} endpoint payloads parsed`);

            const manualNorm     = normalizeEndpoints(this._cfg.endpoints || '');
            const fromSources    = normalizeEndpoints(sources.endpoints   || '');
            const fromRepository = repoScans.flatMap(scan => {
                const targetUrl = this._cfg.repo_target_urls?.[scan.root_path] ||
                    this._cfg.repo_target_urls?.[scan.repo_name] ||
                    this._cfg.base_url;
                return (scan.scan_input?.normalized_endpoints || []).map(ep => ({
                    ...ep,
                    _repo_path: scan.root_path,
                    _repo_name: scan.repo_name,
                    _base_url:  targetUrl || null
                }));
            });

            if (manualNorm.length > 0)     log.analysis(`Manual: ${manualNorm.length} endpoints`);
            if (fromSources.length > 0)    log.analysis(`Spec-imported: ${fromSources.length} endpoints`);
            if (fromRepository.length > 0) log.analysis(`Repo-discovered: ${fromRepository.length} endpoints`);

            // Deduplicate
            let allNorm = this._cfg.normalizedEndpoints || null;
            if (!allNorm) {
                const seen = new Set();
                allNorm = [];
                [...manualNorm, ...fromSources, ...fromRepository].forEach(ep => {
                    const k = `${ep._base_url || ''} ${ep.method} ${ep.path}`;
                    if (!seen.has(k)) { seen.add(k); allNorm.push(ep); }
                });
            }
            log.discovery(`${allNorm.length} unique routes after deduplication`);

            // ── STEP 8b: Static file scan (always runs on any repo / folder path) ─
            // Works for both structured repos and unstructured folders.
            // Results added to state before live scan so scan_done summary includes them.
            let staticFindings = [];
            if (repoPaths.length > 0) {
                log.phaseStart('STATIC', 'Scanning source files for secrets, PII, XSS, SQLi patterns…');
                try {
                    staticFindings = await runStaticFileScan(repoPaths);
                    if (staticFindings.length > 0) {
                        log.discovery(`Static scan: ${staticFindings.length} finding(s) in source files`);
                    } else {
                        log.discovery('Static scan: no issues found in source files');
                    }
                } catch (e) {
                    log.fallback(`Static file scan error: ${e.message}`);
                }
                log.phaseDone('STATIC');

                // If stop was pressed during static scan — flush what we have and exit
                if (this._state.abort) {
                    log.report('Scan aborted — flushing partial static results');
                    flushStaticFindings();
                    const summary = summarize(this._state.results);
                    this._push({ type: 'scan_done', partial: true, summary, total: this._state.results.length, requestLog: [] });
                    return;
                }
            }

            // ── STEP 10: Discover payloads ──────────────────────────────────────
            const payloads = {
                ...sources.openapi,
                ...sources.postman,
                ...sources.har,
                ...sources.curl,
                ...repoScans.reduce((acc, scan) => Object.assign(acc, scan.scan_input?.payloads || {}), {}),
                ...this._cfg.payloads
            };
            const payloadCount = Object.keys(payloads).length;
            log.payload(`${payloadCount} payload definitions available`);

            // Apply AI path filters if specified
            if (this._aiCfg.include_paths && this._aiCfg.include_paths.length > 0) {
                const before = allNorm.length;
                allNorm = allNorm.filter(ep =>
                    this._aiCfg.include_paths.some(p => ep.path.includes(p))
                );
                log.ai(`[AI] include_paths filter: ${before} → ${allNorm.length} endpoints`);
            }
            if (this._aiCfg.exclude_paths && this._aiCfg.exclude_paths.length > 0) {
                const before = allNorm.length;
                allNorm = allNorm.filter(ep =>
                    !this._aiCfg.exclude_paths.some(p => ep.path.includes(p))
                );
                log.ai(`[AI] exclude_paths filter: ${before} → ${allNorm.length} endpoints`);
            }

            // ── Determine scan mode ──────────────────────────────────────────────
            const hasLiveTarget = !!(
                (this._cfg.base_url && this._cfg.base_url.trim()) ||
                (this._cfg.repo_target_urls && Object.keys(this._cfg.repo_target_urls).length > 0)
            );

            // Helper: flush static findings as endpoint_done SSE events + add to state
            const flushStaticFindings = () => {
                staticFindings.forEach((r, i) => {
                    this._state.results.push(r);
                    this._push({
                        type:     'endpoint_done',
                        key:      `STATIC ${r.route}`,
                        progress: { done: i + 1, total: staticFindings.length },
                        results:  [r]
                    });
                });
            };

            // Helper: send scan_done + save reports for static-only path
            const finishStaticOnly = () => {
                const summary = summarize(this._state.results);
                this._push({
                    type: 'scan_done',
                    partial:    false,
                    summary,
                    total:      this._state.results.length,
                    requestLog: []
                });
                const savePath  = resolveSavePath(this._cfg.report_save_path);
                const saveResult = saveReports(this._state.results, [], summary, savePath, '');
                if (saveResult.ok) {
                    log.report(`Reports saved → ${savePath}`);
                    this._push({ type: 'report_saved', save_path: savePath, files: saveResult.files, summary });
                }
            };

            if (allNorm.length === 0) {
                if (repoPaths.length > 0) {
                    // Unstructured folder or no routes found — static scan only
                    log.engine('No API endpoints found — running static-only scan');
                    this._push({ type: 'scan_start', total: staticFindings.length, categories: 'static', learning_strategy: 'STATIC' });
                    flushStaticFindings();
                    finishStaticOnly();
                    return;
                }
                log.error('No endpoints to scan — provide manual endpoints, repo path, or API spec');
                this._push({ type: 'error', message: 'No endpoints to scan — provide endpoints or a repository/folder path' });
                return;
            }

            if (!hasLiveTarget) {
                // Has endpoints (from repo) but no Target URL — static scan only
                log.engine('No Target URL provided — skipping live scan, running static scan only');
                this._push({ type: 'scan_start', total: staticFindings.length, categories: 'static', learning_strategy: 'STATIC' });
                flushStaticFindings();
                finishStaticOnly();
                return;
            }

            // Live scan path: push static findings first, then LearningEngine adds live results
            flushStaticFindings();
            if (this._state.abort) {
                const summary = summarize(this._state.results);
                this._push({ type: 'scan_done', partial: true, summary, total: this._state.results.length, requestLog: [] });
                return;
            }

            // Build dependency graph + execution order
            log.analysis('Building dependency graph…');
            const { graph }           = buildGraph(allNorm);
            const { order, cycles }   = sortGraph(graph, allNorm);
            const execOrder = this._cfg.order || order;
            log.analysis(`Execution order: ${execOrder.length} steps`);
            if (cycles && cycles.length > 0) {
                log.fallback(`${cycles.length} circular dependencies detected — resolved via fallback ordering`);
            }
            log.phaseDone('ANALYSIS');

            // Pre-scan summary
            const dynamic = allNorm.filter(ep => ep.path_params && ep.path_params.length > 0);
            this._push({
                type:            'intelligent_summary',
                total_routes:    allNorm.length,
                dynamic_routes:  dynamic.length,
                execution_order: execOrder.length,
                mode:            this._cfg.scan_config.execution_mode.toUpperCase(),
                sources: {
                    manual:     manualNorm.length,
                    openapi:    openApiCount,
                    postman:    postmanCount,
                    repository: fromRepository.length
                }
            });

            // ── STEP 10b: Auto-acquire token (if not provided + auth_creds given) ─
            let effectiveToken = this._cfg.token || null;
            const authCreds    = this._cfg.auth_creds || null;
            if (!effectiveToken && authCreds) {
                log.log('AUTH', 'No token provided — attempting auto-acquisition from auth endpoint');
                try {
                    const acquired = await autoAcquireToken(
                        allNorm,
                        this._cfg.base_url,
                        authCreds,
                        { ...sources.headers, ...repoScans.reduce((acc, scan) => Object.assign(acc, scan.scan_input?.extra_headers || {}), {}), ...this._cfg.extraHeaders },
                        this._push
                    );
                    if (acquired) {
                        effectiveToken = acquired;
                        log.log('AUTH', `Auto-acquired token — scan will run with authentication ✓`);
                        this._push({ type: 'token_acquired', message: 'Token auto-acquired from auth endpoint' });
                    } else {
                        log.log('AUTH', 'Auto-token acquisition failed — scan will run without token (public endpoints only)');
                        this._push({ type: 'token_acquisition_failed', message: 'Could not acquire token — check credentials' });
                    }
                } catch (e) {
                    log.fallback(`Auto-token error: ${e.message}`);
                }
            } else if (!effectiveToken) {
                log.log('AUTH', 'No token — scan will test public endpoint accessibility only');
            }

            log.log('RESOLUTION', 'Memory queried for known IDs and payloads (via LearningContextStore)');
            const learnedPatterns = ctxStore.getLearnedPatterns({ minConfidence: 0.55 });
            log.learning(`AI Output Reader memory loaded — ${learnedPatterns.length} learned pattern(s) available`);

            let effectiveDbConfig = this._cfg.db_config || null;
            if (!effectiveDbConfig && repoScans.length > 0) {
                const perRepo = {};
                repoScans.forEach(scan => {
                    const detected = detectDbConfigFromRepo(scan.root_path);
                    if (detected) {
                        perRepo[scan.root_path] = detected;
                        const masked = maskDbConfig(detected);
                        log.log('ID', `DB Assist using ${scan.repo_name || scan.root_path} .env config for ID resolution: ${masked.driver} via ${masked.env_key || masked.source} (masked, read-only, last fallback only)`);
                    }
                });
                const keys = Object.keys(perRepo);
                if (keys.length === 1) {
                    effectiveDbConfig = { ...perRepo[keys[0]], per_repo: perRepo };
                } else if (keys.length > 1) {
                    effectiveDbConfig = { per_repo: perRepo, allow_writes: false, read_only: true };
                }
            }

            // ── STEP 10c: Verify Target URL is reachable before starting live scan ──
            log.phaseStart('EXECUTION', 'Verifying target URL reachability…');
            const effectiveBaseUrl = this._cfg.base_url || '';
            const urlReachable = effectiveBaseUrl ? await checkBaseUrlReachable(effectiveBaseUrl, 3000) : false;
            if (effectiveBaseUrl && !urlReachable) {
                log.fallback(`Target URL unreachable: ${effectiveBaseUrl} — switching to static-scan-only mode`);
                this._push({ type: 'engine_log', tag: 'WARN', message: `Target URL ${effectiveBaseUrl} did not respond within 3s — live scan skipped`, ts: new Date().toISOString() });
                flushStaticFindings();
                finishStaticOnly();
                return;
            }
            if (effectiveBaseUrl && urlReachable) {
                log.log('EXECUTION', `Target URL reachable ✓ — proceeding with live scan`);
            }

            // ── STEPS 11–12: Execute LearningEngine (ID resolve + scan) ────────
            log.phaseStart('EXECUTION', 'Starting security scan execution…');

            const scanCfg = {
                normalizedEndpoints: allNorm,
                order:               execOrder,
                payloads,
                extraHeaders: {
                    ...sources.headers,
                    ...repoScans.reduce((acc, scan) => Object.assign(acc, scan.scan_input?.extra_headers || {}), {}),
                    ...this._cfg.extraHeaders
                },
                base_url:        this._cfg.base_url,
                uat_url:         this._cfg.uat_url,
                token:           effectiveToken,         // may be auto-acquired
                community_token: this._cfg.community_token,
                scan_config:     this._cfg.scan_config,
                learned_patterns: learnedPatterns,
                profile:         this._cfg.profile,
                db_config:       this._cfg.scan_config?.allow_db_fallback === false ? null : effectiveDbConfig,
                repo_intelligence: repoScans.length === 1
                    ? repoScans[0].code_intelligence || null
                    : { repositories: repoScans.map(scan => ({ root_path: scan.root_path, intelligence: scan.code_intelligence || null })) }
            };
            if (repoId) scanCfg.repo_id = repoId;

            // LearningEngine is the execution core
            const learner = new LearningEngine(this._cfg.scan_config.execution_mode);
            await learner.run(scanCfg, this._state, this._push);

            // ── STEP 13: Update LearningContextStore ────────────────────────────
            log.learning('Syncing outcomes to LearningContextStore…');
            ctxStore.load();
            ctxStore.incrementScans();
            ctxStore.recordStrategyRun(
                this._cfg.scan_config.execution_mode,
                this._state.results.filter(r => r.result !== 'SKIP').length,
                this._state.results.filter(r => r.result === 'SKIP').length
            );
            // Record successful endpoints
            const succKeys = [...new Set(
                this._state.results
                    .filter(r => r.result === 'PASS' || r.result === 'FAIL')
                    .map(r => `${r.method} ${r.route}`)
            )];
            succKeys.forEach(k => {
                ctxStore.recordEndpointOutcome(k, {
                    success: true,
                    strategyName: this._cfg.scan_config.execution_mode
                });
            });
            ctxStore.save();
            log.learning(`LearningContextStore updated — ${succKeys.length} endpoints recorded`);

            // ── STEP 14: AI post-processing ─────────────────────────────────────
            const aiPostResult = postProcess(
                this._state.results,
                this._state.requestLog,
                this._aiCfg,
                this._cfg.uat_url
            );

            const aiSummary = buildAISummary(aiPostResult.raw_summary, this._aiCfg, instruction);
            aiSummary.split('\n').filter(Boolean).forEach(line => {
                const tag = line.startsWith('[AI]') ? 'AI' : 'REPORT';
                log.log(tag, line.replace(/^\[(AI|REPORT)\]\s*/, ''));
            });

            // Push AI-processed output if format requested
            if (aiPostResult.format !== 'DEFAULT' && aiPostResult.formatted_output) {
                this._push({
                    type:             'ai_formatted_output',
                    format:           aiPostResult.format,
                    content:          aiPostResult.formatted_output,
                    filtered_summary: aiPostResult.filtered_summary,
                    ai_applied:       aiPostResult.ai_applied
                });
            }

            // ── STEP 15: Final response + auto-save reports ──────────────────────
            log.report(`Core Controller pipeline complete — ${this._state.results.length} total test results`);

            // Auto-save reports to disk
            const savePath   = resolveSavePath(this._cfg.report_save_path);
            const fullSummary = summarize(this._state.results);
            const saveResult = saveReports(
                this._state.results,
                this._state.requestLog,
                fullSummary,
                savePath,
                this._cfg.uat_url || ''
            );

            if (saveResult.ok) {
                log.report(`Reports auto-saved → ${savePath}`);
                saveResult.files.forEach(f => log.report(`  ✓ ${f}`));
                this._push({
                    type:      'report_saved',
                    save_path: savePath,
                    files:     saveResult.files,
                    summary:   fullSummary
                });
            } else {
                log.fallback(`Report auto-save failed: ${saveResult.error}`);
                this._push({
                    type:    'report_save_failed',
                    error:   saveResult.error,
                    message: `Could not save reports to: ${savePath}`
                });
            }

        } catch (err) {
            this._log.error(`Core Controller pipeline error: ${err.message}`);
            this._push({ type: 'error', message: err.message });
        }
    }
}

module.exports = { CoreController };
