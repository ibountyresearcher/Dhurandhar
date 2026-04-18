'use strict';
/**
 * tools/security-tool/routes.js
 * Handles all Security Tool v5 HTTP routes.
 * Routes owned: /api/security/*
 * No dependency on any other Dhurandhar tool.
 *
 * Primary flow: /api/security/intelligent-scan → CoreController (15-step pipeline)
 * Legacy flow:  /api/security/scan → direct LearningEngine.run() (still supported)
 */

const fs   = require('fs');
const path = require('path');

const { normalize }   = require('./engine/normalizer');
const { build: buildGraph, sort: sortGraph } = require('./engine/dependency-graph');
const { parseAll }    = require('./engine/parsers/index');
const { scanRepository } = require('./engine/repo-scanner');
const { testGitConnection, checkoutGitRepository } = require('./engine/git-utils');
const { importSecurityKnowledge } = require('./engine/ai-output-reader');
const { detectDbConfigFromRepo, maskDbConfig } = require('./engine/db-env-detector');
const { runSecurityScan } = require('./scan');
const exportHandler   = require('./export');
const net = require('net');

// ── Core Architecture ─────────────────────────────────────────────────────────
const { CoreController }                = require('./engine/core/controller/CoreController');
const { memory: memManager }            = require('./engine/learning/memory-manager');
const { store: ctxStore }               = require('./engine/core/learning/LearningContextStore');
const { saveReports, resolveSavePath }  = require('./engine/core/reporter/ReportSaver');
const { summarize: summarizeResults }   = require('./engine/reporter');

// ── AI Layer — LLM client + Knowledge Store ───────────────────────────────────
const { modelClient }    = require('./engine/ai/ModelClient');
const { knowledgeStore } = require('./engine/ai/KnowledgeStore');
const { analyzeRepository } = require('./engine/ai/CodeIntelligence');

// SSE clients + scan state — isolated to this tool
const clients   = new Set();
const scanState = { abort: false, paused: false, results: [], requestLog: [] };

function push(data) {
    const msg = `data: ${JSON.stringify(data)}\n\n`;
    for (const c of clients) {
        try {
            c.write(msg);
        } catch {
            // Client disconnected or errored — remove it so dead connections don't accumulate.
            clients.delete(c);
        }
    }
}

const SECURITY_PATHS = new Set([
    '/api/security/events',
    '/api/security/prepare',
    '/api/security/repository/scan',
    '/api/security/repository/ai-scan',
    '/api/security/db-assist/detect-env',
    '/api/security/ai-output-reader/import',
    '/api/security/ai-output-reader/patterns',
    '/api/security/git/test',
    '/api/security/db-assist/test',
    '/api/security/scan',
    '/api/security/intelligent-scan',
    '/api/security/stop',
    '/api/security/pause',
    '/api/security/resume',
    '/api/security/export',
    '/api/security/save-report',
    '/api/security/memory',
    '/api/security/memory/export',
    '/api/security/context',
    '/api/security/context/export',
    '/api/security/ai/status',
    '/api/security/knowledge',
    '/api/security/ai/chat'
]);

function match(pathname) {
    return pathname.startsWith('/api/security/');
}

function handle(req, res, pathname) {

    // ── SSE stream ───────────────────────────────────────────────────────────
    if (pathname === '/api/security/events') {
        res.writeHead(200, {
            'Content-Type':  'text/event-stream',
            'Cache-Control': 'no-cache',
            'Connection':    'keep-alive'
        });
        clients.add(res);
        req.on('close', () => clients.delete(res));
        push({ type: 'connected' });
        return;
    }

    // ── Prepare (optional advanced utility — not required for main flow) ──────
    if (pathname === '/api/security/prepare' && req.method === 'POST') {
        let body = '';
        req.on('data', c => body += c);
        req.on('end', () => {
            try {
                const input    = JSON.parse(body);
                const repoScan = input.repository_path ? scanRepository(input.repository_path) : null;

                if (repoScan && !repoScan.ok) {
                    res.writeHead(400, { 'Content-Type': 'application/json' });
                    res.end(JSON.stringify({ ok: false, error: repoScan.error || 'Repository scan failed', details: repoScan.parse_errors || [] }));
                    return;
                }

                const sources = parseAll({
                    openapi: input.openapi || null,
                    postman: input.postman || null,
                    har:     input.har     || null,
                    curl:    input.curl    || null
                });

                const manualNorm     = normalize(input.endpoints || '');
                const fromSources    = normalize(sources.endpoints);
                const fromRepository = (repoScan?.scan_input?.normalized_endpoints || []).map(ep => ({ ...ep, route_file: null }));

                const seen    = new Set();
                const allNorm = [];
                [...manualNorm, ...fromSources, ...fromRepository].forEach(ep => {
                    const key = `${ep.method} ${ep.path}`;
                    if (!seen.has(key)) { seen.add(key); allNorm.push(ep); }
                });

                const { graph, provides_map, requires_map } = buildGraph(allNorm);
                const { order, cycles }                     = sortGraph(graph, allNorm);

                res.writeHead(200, { 'Content-Type': 'application/json' });
                res.end(JSON.stringify({
                    ok: true,
                    note: 'Prepare is an optional advanced utility. Use Intelligent Scan for the primary one-click flow.',
                    endpoints: allNorm,
                    order,
                    cycles,
                    sources: {
                        openapi:    Object.keys(sources.openapi).length,
                        postman:    Object.keys(sources.postman).length,
                        har:        Object.keys(sources.har).length,
                        curl:       Object.keys(sources.curl).length,
                        repository: repoScan ? repoScan.routes.length : 0
                    },
                    payloads:    { ...sources.openapi, ...sources.postman, ...sources.har, ...sources.curl, ...(repoScan?.scan_input?.payloads || {}) },
                    extraHeaders:{ ...sources.headers, ...(repoScan?.scan_input?.extra_headers || {}) },
                    repository_scan: repoScan
                }));
            } catch (e) {
                res.writeHead(400, { 'Content-Type': 'application/json' });
                res.end(JSON.stringify({ ok: false, error: e.message }));
            }
        });
        return;
    }

    // ── Repository scan ──────────────────────────────────────────────────────
    if (pathname === '/api/security/git/test' && req.method === 'POST') {
        let body = '';
        req.on('data', c => body += c);
        req.on('end', () => {
            try {
                const input = JSON.parse(body || '{}');
                const result = testGitConnection(input.git_config || input);
                res.writeHead(result.ok ? 200 : 400, { 'Content-Type': 'application/json' });
                res.end(JSON.stringify(result));
            } catch (e) {
                res.writeHead(500, { 'Content-Type': 'application/json' });
                res.end(JSON.stringify({ ok: false, error: e.message }));
            }
        });
        return;
    }

    // ── Repository scan ──────────────────────────────────────────────────────
    if (pathname === '/api/security/repository/scan' && req.method === 'POST') {
        let body = '';
        req.on('data', c => body += c);
        req.on('end', async () => {
            try {
                const input    = JSON.parse(body || '{}');
                const gitCheckout = input.git_config ? checkoutGitRepository(input.git_config) : null;
                const rootPath = gitCheckout?.root_path || input.repository_path || input.root_path || input.path;
                if (!rootPath) {
                    res.writeHead(400, { 'Content-Type': 'application/json' });
                    res.end(JSON.stringify({ ok: false, error: 'repository_path is required' }));
                    return;
                }
                const result = scanRepository(rootPath);
                if (result.ok && input.deep === true) {
                    result.code_intelligence = await analyzeRepository(result, { llm: input.llm !== false });
                }

                // Auto-store knowledge for LLM payload generation + Q&A
                let repoId = null;
                if (result.ok) {
                    try { repoId = knowledgeStore.store(result); } catch {}
                }

                res.writeHead(result.ok ? 200 : 400, { 'Content-Type': 'application/json' });
                res.end(JSON.stringify({ ...result, repo_id: repoId, git: gitCheckout || undefined }));
            } catch (e) {
                res.writeHead(400, { 'Content-Type': 'application/json' });
                res.end(JSON.stringify({ ok: false, error: e.message }));
            }
        });
        return;
    }

    // ── Deep AI repository understanding: architecture + code flow + DB map ─────
    if (pathname === '/api/security/repository/ai-scan' && req.method === 'POST') {
        let body = '';
        req.on('data', c => body += c);
        req.on('end', async () => {
            try {
                const input    = JSON.parse(body || '{}');
                const gitCheckout = input.git_config ? checkoutGitRepository(input.git_config) : null;
                const rootPaths = [
                    ...(Array.isArray(input.repository_paths) ? input.repository_paths : []),
                    ...(input.repository_path || input.root_path || input.path ? [input.repository_path || input.root_path || input.path] : []),
                    ...(gitCheckout?.root_path ? [gitCheckout.root_path] : [])
                ].filter(Boolean);

                if (rootPaths.length === 0) {
                    res.writeHead(400, { 'Content-Type': 'application/json' });
                    res.end(JSON.stringify({ ok: false, error: 'repository_path is required' }));
                    return;
                }

                const repoResults = [];
                for (const rootPath of rootPaths) {
                    const result = scanRepository(rootPath);
                    if (!result.ok) {
                        res.writeHead(400, { 'Content-Type': 'application/json' });
                        res.end(JSON.stringify(result));
                        return;
                    }
                    result.code_intelligence = await analyzeRepository(result, {
                        llm: input.llm !== false,
                        levels: input.levels || [1, 2, 3, 4, 5, 6],
                        llm_route_limit: Number.isFinite(input.llm_route_limit) ? input.llm_route_limit : 20
                    });
                    const repoId = knowledgeStore.store(result);
                    repoResults.push({ result, repoId });
                }

                const first = repoResults[0];
                if (repoResults.length === 1) {
                    const result = first.result;
                    const response = {
                        ok: true,
                        repo_id: first.repoId,
                        root_path: result.root_path,
                        scanned_at: result.scanned_at,
                        routes_count: result.routes.length,
                        stats: result.stats,
                        intelligence: result.code_intelligence,
                        db_assist_auto: maskDbConfig(detectDbConfigFromRepo(result.root_path)),
                        git: gitCheckout || undefined
                    };
                    if (input.include_raw === true) {
                        response.routes = result.routes;
                        response.scan_input = result.scan_input;
                    }
                    res.writeHead(200, { 'Content-Type': 'application/json' });
                    res.end(JSON.stringify(response));
                    return;
                }

                res.writeHead(200, { 'Content-Type': 'application/json' });
                res.end(JSON.stringify({
                    ok: true,
                    multi_repo: true,
                    repos_count: repoResults.length,
                    routes_count: repoResults.reduce((n, item) => n + item.result.routes.length, 0),
                    repo_ids: repoResults.map(item => item.repoId),
                    repos: repoResults.map(item => ({
                        repo_id: item.repoId,
                        root_path: item.result.root_path,
                        scanned_at: item.result.scanned_at,
                        routes_count: item.result.routes.length,
                        stats: item.result.stats,
                        intelligence: item.result.code_intelligence,
                        db_assist_auto: maskDbConfig(detectDbConfigFromRepo(item.result.root_path))
                    })),
                    git: gitCheckout || undefined
                }));
            } catch (e) {
                res.writeHead(500, { 'Content-Type': 'application/json' });
                res.end(JSON.stringify({ ok: false, error: e.message }));
            }
        });
        return;
    }

    if (pathname === '/api/security/db-assist/test' && req.method === 'POST') {
        let body = '';
        req.on('data', c => body += c);
        req.on('end', async () => {
            try {
                const input = JSON.parse(body || '{}');
                const db = sanitizeDbAssistForTest(input.db_assist || input.db_config || input);
                const result = await testDbAssistConnection(db);
                res.writeHead(result.ok ? 200 : 400, { 'Content-Type': 'application/json' });
                res.end(JSON.stringify(result));
            } catch (e) {
                res.writeHead(500, { 'Content-Type': 'application/json' });
                res.end(JSON.stringify({ ok: false, error: e.message }));
            }
        });
        return;
    }

    if (pathname === '/api/security/db-assist/detect-env' && req.method === 'POST') {
        let body = '';
        req.on('data', c => body += c);
        req.on('end', () => {
            try {
                const input = JSON.parse(body || '{}');
                const roots = [
                    ...(Array.isArray(input.repository_paths) ? input.repository_paths : []),
                    ...(input.repository_path || input.root_path || input.path ? [input.repository_path || input.root_path || input.path] : [])
                ].filter(Boolean);
                const repos = roots.map(rootPath => ({
                    root_path: rootPath,
                    db_assist_auto: maskDbConfig(detectDbConfigFromRepo(rootPath))
                }));
                res.writeHead(200, { 'Content-Type': 'application/json' });
                res.end(JSON.stringify({
                    ok: true,
                    count: repos.filter(r => r.db_assist_auto?.detected).length,
                    repos
                }));
            } catch (e) {
                res.writeHead(400, { 'Content-Type': 'application/json' });
                res.end(JSON.stringify({ ok: false, error: e.message }));
            }
        });
        return;
    }

    // ── AI Output Reader: import guideline docs + Jira XML into learning memory ─
    if (pathname === '/api/security/ai-output-reader/import' && req.method === 'POST') {
        let body = '';
        req.on('data', c => {
            body += c;
            if (body.length > 20 * 1024 * 1024) req.destroy(new Error('Payload too large'));
        });
        req.on('end', () => {
            try {
                const input = JSON.parse(body || '{}');
                const result = importSecurityKnowledge(input);
                const stored = ctxStore.importLearnedPatterns(result.patterns, {
                    name: 'AI Output Reader import',
                    files: (input.files || []).map(f => typeof f === 'string' ? f : f.path || f.name).filter(Boolean),
                    raw_inputs: (input.raw_inputs || input.rawInputs || []).map(f => f.name).filter(Boolean)
                });
                ctxStore.save();
                push({ type: 'engine_log', tag: 'AI', message: `AI Output Reader learned ${stored.accepted.length} stable pattern(s) in ${result.duration_ms}ms`, ts: new Date().toISOString() });
                res.writeHead(200, { 'Content-Type': 'application/json' });
                res.end(JSON.stringify({
                    ok: true,
                    duration_ms: result.duration_ms,
                    logs: result.logs,
                    insights: result.insights,
                    learned: stored,
                    patterns: result.patterns
                }));
            } catch (e) {
                res.writeHead(400, { 'Content-Type': 'application/json' });
                res.end(JSON.stringify({ ok: false, error: e.message }));
            }
        });
        return;
    }

    if (pathname === '/api/security/ai-output-reader/patterns' && req.method === 'GET') {
        try {
            const patterns = ctxStore.getLearnedPatterns({ minConfidence: 0.55 });
            res.writeHead(200, { 'Content-Type': 'application/json' });
            res.end(JSON.stringify({ ok: true, count: patterns.length, patterns }));
        } catch (e) {
            res.writeHead(500, { 'Content-Type': 'application/json' });
            res.end(JSON.stringify({ ok: false, error: e.message }));
        }
        return;
    }

    // ── Legacy direct scan (still supported — bypasses CoreController) ────────
    if (pathname === '/api/security/scan' && req.method === 'POST') {
        let body = '';
        req.on('data', c => body += c);
        req.on('end', () => {
            try {
                const input = JSON.parse(body);
                const cfg   = { ...input, db_config: input.db_assist || input.db_config || null };
                res.writeHead(200, { 'Content-Type': 'application/json' });
                res.end(JSON.stringify({ ok: true, message: 'Scan started' }));
                // Reset state so each scan starts clean
                scanState.abort      = false;
                scanState.paused     = false;
                scanState.results    = [];
                scanState.requestLog = [];
                runSecurityScan(cfg, scanState, push).catch(err => {
                    push({ type: 'error', message: err.message });
                });
            } catch (e) {
                res.writeHead(400, { 'Content-Type': 'application/json' });
                res.end(JSON.stringify({ ok: false, error: e.message }));
            }
        });
        return;
    }

    // ── Stop scan ─────────────────────────────────────────────────────────────
    if (pathname === '/api/security/stop' && req.method === 'POST') {
        scanState.abort  = true;
        scanState.paused = false;
        push({ type: 'aborted' });
        res.writeHead(200, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({ ok: true }));
        return;
    }

    // ── Pause scan ────────────────────────────────────────────────────────────
    if (pathname === '/api/security/pause' && req.method === 'POST') {
        scanState.paused = true;
        push({ type: 'scan_paused', message: 'Scan paused — will resume from current position' });
        res.writeHead(200, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({ ok: true, paused: true }));
        return;
    }

    // ── Resume scan ───────────────────────────────────────────────────────────
    if (pathname === '/api/security/resume' && req.method === 'POST') {
        scanState.paused = false;
        push({ type: 'scan_resumed', message: 'Scan resumed' });
        res.writeHead(200, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({ ok: true, paused: false }));
        return;
    }

    // ── Export reports ────────────────────────────────────────────────────────
    if (pathname === '/api/security/export' && req.method === 'POST') {
        return exportHandler.handle(req, res);
    }

    // ═══════════════════════════════════════════════════════════════════════════
    // ── ONE-CLICK INTELLIGENT SCAN — PRIMARY FLOW (uses CoreController) ───────
    // ═══════════════════════════════════════════════════════════════════════════
    if (pathname === '/api/security/intelligent-scan' && req.method === 'POST') {
        let body = '';
        req.on('data', c => body += c);
        req.on('end', () => {
            try {
                const input = JSON.parse(body);
                res.writeHead(200, { 'Content-Type': 'application/json' });
                res.end(JSON.stringify({ ok: true, message: 'Intelligent scan started via Core Controller' }));

                // Reset state so each scan starts clean (no stale results from previous run)
                scanState.abort      = false;
                scanState.paused     = false;
                scanState.results    = [];
                scanState.requestLog = [];

                // CoreController owns the entire pipeline
                const controller = new CoreController(input, scanState, push);
                controller.execute().catch(err => {
                    push({ type: 'engine_log', tag: 'ERROR', message: err.message, ts: new Date().toISOString() });
                    push({ type: 'error', message: err.message });
                });
            } catch (e) {
                res.writeHead(400, { 'Content-Type': 'application/json' });
                res.end(JSON.stringify({ ok: false, error: e.message }));
            }
        });
        return;
    }

    // ── Learning memory (legacy memory-manager): stats ────────────────────────
    if (pathname === '/api/security/memory' && req.method === 'GET') {
        try {
            const stats = memManager.summary();
            res.writeHead(200, { 'Content-Type': 'application/json' });
            res.end(JSON.stringify({ ok: true, memory: stats }));
        } catch (e) {
            res.writeHead(500, { 'Content-Type': 'application/json' });
            res.end(JSON.stringify({ ok: false, error: e.message }));
        }
        return;
    }

    // ── Learning memory: clear ────────────────────────────────────────────────
    if (pathname === '/api/security/memory' && req.method === 'DELETE') {
        try {
            memManager.clear();
            ctxStore.clear(); // also clear new context store
            res.writeHead(200, { 'Content-Type': 'application/json' });
            res.end(JSON.stringify({ ok: true, message: 'Learning memory cleared (memory.json + learning_context.json)' }));
        } catch (e) {
            res.writeHead(500, { 'Content-Type': 'application/json' });
            res.end(JSON.stringify({ ok: false, error: e.message }));
        }
        return;
    }

    // ── Learning memory: full export ──────────────────────────────────────────
    if (pathname === '/api/security/memory/export' && req.method === 'GET') {
        try {
            const full = memManager.export();
            res.writeHead(200, { 'Content-Type': 'application/json' });
            res.end(JSON.stringify({ ok: true, memory: full }));
        } catch (e) {
            res.writeHead(500, { 'Content-Type': 'application/json' });
            res.end(JSON.stringify({ ok: false, error: e.message }));
        }
        return;
    }

    // ── LearningContextStore (V4 structured memory): stats ───────────────────
    if (pathname === '/api/security/context' && req.method === 'GET') {
        try {
            ctxStore.load();
            const stats = ctxStore.summary();
            res.writeHead(200, { 'Content-Type': 'application/json' });
            res.end(JSON.stringify({ ok: true, context: stats }));
        } catch (e) {
            res.writeHead(500, { 'Content-Type': 'application/json' });
            res.end(JSON.stringify({ ok: false, error: e.message }));
        }
        return;
    }

    // ── LearningContextStore: full export ────────────────────────────────────
    if (pathname === '/api/security/context/export' && req.method === 'GET') {
        try {
            ctxStore.load();
            const full = ctxStore.export();
            res.writeHead(200, { 'Content-Type': 'application/json' });
            res.end(JSON.stringify({ ok: true, context: full }));
        } catch (e) {
            res.writeHead(500, { 'Content-Type': 'application/json' });
            res.end(JSON.stringify({ ok: false, error: e.message }));
        }
        return;
    }

    // ── Save HTML report (auto-save from frontend, Tauri-safe) ───────────────
    if (pathname === '/api/security/save-html-report' && req.method === 'POST') {
        let body = '';
        req.on('data', c => body += c);
        req.on('end', () => {
            try {
                const input    = JSON.parse(body || '{}');
                const html     = input.html     || '';
                const filename = input.filename || '';
                const savePath = resolveSavePath(input.save_path || '');

                if (!html) {
                    res.writeHead(400, { 'Content-Type': 'application/json' });
                    res.end(JSON.stringify({ ok: false, error: 'No HTML content' }));
                    return;
                }

                if (!fs.existsSync(savePath)) fs.mkdirSync(savePath, { recursive: true });

                const ts   = new Date().toISOString().replace(/:/g,'-').replace(/\..+/,'').replace('T','_');
                const name = filename || `${ts}_security_report.html`;
                const file = path.join(savePath, name);
                fs.writeFileSync(file, html, 'utf8');

                res.writeHead(200, { 'Content-Type': 'application/json' });
                res.end(JSON.stringify({ ok: true, save_path: savePath, file }));
            } catch (e) {
                res.writeHead(500, { 'Content-Type': 'application/json' });
                res.end(JSON.stringify({ ok: false, error: e.message }));
            }
        });
        return;
    }

    // ── Manual save-report (from frontend button) ─────────────────────────────
    if (pathname === '/api/security/save-report' && req.method === 'POST') {
        let body = '';
        req.on('data', c => body += c);
        req.on('end', () => {
            try {
                const input      = JSON.parse(body || '{}');
                const results    = input.results    || [];
                const requestLog = input.requestLog || [];
                const uatUrl     = input.uat_url    || '';
                const savePath   = resolveSavePath(input.save_path || '');

                if (results.length === 0) {
                    res.writeHead(400, { 'Content-Type': 'application/json' });
                    res.end(JSON.stringify({ ok: false, error: 'No results provided' }));
                    return;
                }

                const formats    = Array.isArray(input.formats) ? input.formats : null;
                const summary    = summarizeResults(results);
                const saveResult = saveReports(results, requestLog, summary, savePath, uatUrl, formats);

                res.writeHead(saveResult.ok ? 200 : 500, { 'Content-Type': 'application/json' });
                res.end(JSON.stringify({
                    ok:        saveResult.ok,
                    save_path: savePath,
                    files:     saveResult.files,
                    summary,
                    error:     saveResult.error || undefined
                }));
            } catch (e) {
                res.writeHead(400, { 'Content-Type': 'application/json' });
                res.end(JSON.stringify({ ok: false, error: e.message }));
            }
        });
        return;
    }

    // ═══════════════════════════════════════════════════════════════════════════
    // ── AI ROUTES — Chat, Knowledge Store, Model Status ──────────────────────
    // ═══════════════════════════════════════════════════════════════════════════

    // ── AI model status + training stats ─────────────────────────────────────
    if (pathname === '/api/security/ai/status' && req.method === 'GET') {
        modelClient.getStatus().then(status => {
            const training = modelClient.getTrainingStats();
            res.writeHead(200, { 'Content-Type': 'application/json' });
            res.end(JSON.stringify({ ok: true, ai: status, training }));
        }).catch(e => {
            res.writeHead(500, { 'Content-Type': 'application/json' });
            res.end(JSON.stringify({ ok: false, error: e.message }));
        });
        return;
    }

    // ── List known repos in knowledge store ───────────────────────────────────
    if (pathname === '/api/security/knowledge' && req.method === 'GET') {
        try {
            const repos = knowledgeStore.list();
            res.writeHead(200, { 'Content-Type': 'application/json' });
            res.end(JSON.stringify({ ok: true, repos, count: repos.length }));
        } catch (e) {
            res.writeHead(500, { 'Content-Type': 'application/json' });
            res.end(JSON.stringify({ ok: false, error: e.message }));
        }
        return;
    }

    // ── Get full knowledge for a specific repo ────────────────────────────────
    if (pathname.startsWith('/api/security/knowledge/') && req.method === 'GET') {
        const repoId = pathname.replace('/api/security/knowledge/', '').trim();
        try {
            const knowledge = knowledgeStore.getRepoKnowledge(repoId);
            if (!knowledge) {
                res.writeHead(404, { 'Content-Type': 'application/json' });
                res.end(JSON.stringify({ ok: false, error: `Repo '${repoId}' not found in knowledge store` }));
                return;
            }
            res.writeHead(200, { 'Content-Type': 'application/json' });
            res.end(JSON.stringify({ ok: true, knowledge }));
        } catch (e) {
            res.writeHead(500, { 'Content-Type': 'application/json' });
            res.end(JSON.stringify({ ok: false, error: e.message }));
        }
        return;
    }

    // ── Delete repo from knowledge store ─────────────────────────────────────
    if (pathname.startsWith('/api/security/knowledge/') && req.method === 'DELETE') {
        const repoId = pathname.replace('/api/security/knowledge/', '').trim();
        try {
            const deleted = knowledgeStore.delete(repoId);
            res.writeHead(200, { 'Content-Type': 'application/json' });
            res.end(JSON.stringify({ ok: deleted, message: deleted ? 'Deleted' : 'Not found' }));
        } catch (e) {
            res.writeHead(500, { 'Content-Type': 'application/json' });
            res.end(JSON.stringify({ ok: false, error: e.message }));
        }
        return;
    }

    // ── AI Chat — Q&A about scanned repos ────────────────────────────────────
    if (pathname === '/api/security/ai/chat' && req.method === 'POST') {
        let body = '';
        req.on('data', c => body += c);
        req.on('end', async () => {
            try {
                const input    = JSON.parse(body || '{}');
                const question = (input.question || '').trim();
                const repoId   = input.repo_id || null; // optional: target specific repo

                if (!question) {
                    res.writeHead(400, { 'Content-Type': 'application/json' });
                    res.end(JSON.stringify({ ok: false, error: 'question is required' }));
                    return;
                }

                // Check AI availability
                const aiStatus = await modelClient.getStatus();
                if (!aiStatus.available) {
                    res.writeHead(200, { 'Content-Type': 'application/json' });
                    res.end(JSON.stringify({
                        ok:      false,
                        answer:  null,
                        error:   aiStatus.message,
                        ai_available: false
                    }));
                    return;
                }

                if (!aiStatus.model_ready) {
                    res.writeHead(200, { 'Content-Type': 'application/json' });
                    res.end(JSON.stringify({
                        ok:      false,
                        answer:  null,
                        error:   aiStatus.message,
                        ai_available: true,
                        model_ready: false
                    }));
                    return;
                }

                // Get knowledge — specific repo or all repos
                const knowledge = repoId
                    ? knowledgeStore.getRepoKnowledge(repoId)
                    : knowledgeStore.getAllRepoKnowledge();

                if (!knowledge || (Array.isArray(knowledge) && knowledge.length === 0)) {
                    res.writeHead(200, { 'Content-Type': 'application/json' });
                    res.end(JSON.stringify({
                        ok:     false,
                        answer: null,
                        error:  'No repo knowledge found. Please scan a repository first using Repository Scan.'
                    }));
                    return;
                }

                const answer = await modelClient.askAboutRepo(knowledge, question);

                res.writeHead(200, { 'Content-Type': 'application/json' });
                res.end(JSON.stringify({
                    ok:           true,
                    answer:       answer || 'No response from AI model.',
                    repos_used:   Array.isArray(knowledge) ? knowledge.map(k => k.repo_name) : [knowledge.repo_name],
                    ai_model:     modelClient.model
                }));

            } catch (e) {
                res.writeHead(500, { 'Content-Type': 'application/json' });
                res.end(JSON.stringify({ ok: false, error: e.message }));
            }
        });
        return;
    }

    res.writeHead(404, { 'Content-Type': 'application/json' });
    res.end(JSON.stringify({ ok: false, error: `Unknown security route: ${pathname}` }));
}

function sanitizeDbAssistForTest(db) {
    const cfg = db || {};
    return {
        uri:      cfg.uri || cfg.url || cfg.connection_string || null,
        host:     cfg.host || null,
        port:     cfg.port ? parseInt(cfg.port) : null,
        database: cfg.database || cfg.db_name || null,
        user:     cfg.user || cfg.username || null,
        password: cfg.password || null,
        ssl:      cfg.ssl || false
    };
}

async function testDbAssistConnection(db) {
    if (!db || (!db.uri && !db.host)) {
        return { ok: false, error: 'Mongo URI or host is required' };
    }

    const uri = db.uri || '';
    if (/^mongodb(\+srv)?:\/\//i.test(uri)) return testMongoConnection(db);
    if (/^postgres(ql)?:\/\//i.test(uri)) return testPostgresConnection(db);
    if (/^mysql:\/\//i.test(uri)) return testMysqlConnection(db);

    const port = db.port || 27017;
    if (port === 5432) return testPostgresConnection(db);
    if (port === 3306) return testMysqlConnection(db);
    if (port === 27017 || !db.port) return testMongoConnection(db);

    await testTcpConnection(db.host, port);
    return { ok: true, driver: 'TCP', host: db.host, port, note: 'TCP reachable; no DB driver auth check was run.' };
}

async function testMongoConnection(db) {
    let MongoClient;
    try { ({ MongoClient } = require('mongodb')); }
    catch {
        await testTcpConnectionFromDb(db, 27017);
        return { ok: true, driver: 'TCP', database: db.database || inferDbNameFromMongoUri(db.uri), note: 'MongoDB driver is not installed; TCP reachability passed only.' };
    }

    const uri = db.uri || buildMongoUri(db);
    const client = new MongoClient(uri, { serverSelectionTimeoutMS: 5000, connectTimeoutMS: 5000 });
    try {
        await client.connect();
        const database = db.database || inferDbNameFromMongoUri(uri);
        await (database ? client.db(database) : client.db()).command({ ping: 1 });
        return { ok: true, driver: 'MongoDB', database: database || null };
    } finally {
        try { await client.close(); } catch {}
    }
}

async function testPostgresConnection(db) {
    let pg;
    try { pg = require('pg'); }
    catch {
        await testTcpConnectionFromDb(db, 5432);
        return { ok: true, driver: 'TCP', database: db.database || null, note: 'PostgreSQL driver is not installed; TCP reachability passed only.' };
    }

    const client = new pg.Client({
        connectionString: db.uri || undefined,
        host: db.uri ? undefined : db.host,
        port: db.uri ? undefined : (db.port || 5432),
        database: db.uri ? undefined : db.database,
        user: db.uri ? undefined : db.user,
        password: db.uri ? undefined : db.password,
        ssl: db.ssl ? { rejectUnauthorized: false } : false,
        connectionTimeoutMillis: 5000
    });
    try {
        await client.connect();
        await client.query('SELECT 1');
        return { ok: true, driver: 'PostgreSQL', database: db.database || null };
    } finally {
        try { await client.end(); } catch {}
    }
}

async function testMysqlConnection(db) {
    let mysql;
    try { mysql = require('mysql2/promise'); }
    catch {
        await testTcpConnectionFromDb(db, 3306);
        return { ok: true, driver: 'TCP', database: db.database || null, note: 'MySQL driver is not installed; TCP reachability passed only.' };
    }

    const conn = await mysql.createConnection(db.uri || {
        host: db.host,
        port: db.port || 3306,
        database: db.database,
        user: db.user,
        password: db.password,
        ssl: db.ssl ? {} : undefined,
        connectTimeout: 5000
    });
    try {
        await conn.execute('SELECT 1');
        return { ok: true, driver: 'MySQL', database: db.database || null };
    } finally {
        try { await conn.end(); } catch {}
    }
}

async function testTcpConnectionFromDb(db, fallbackPort) {
    if (db.uri) {
        const parsed = new URL(db.uri);
        return testTcpConnection(parsed.hostname, parsed.port ? parseInt(parsed.port) : fallbackPort);
    }
    return testTcpConnection(db.host, db.port || fallbackPort);
}

function testTcpConnection(host, port) {
    return new Promise((resolve, reject) => {
        if (!host || !port) return reject(new Error('host and port are required'));
        const socket = net.createConnection({ host, port, timeout: 5000 });
        socket.once('connect', () => { socket.destroy(); resolve(true); });
        socket.once('timeout', () => { socket.destroy(); reject(new Error(`TCP timeout to ${host}:${port}`)); });
        socket.once('error', err => { socket.destroy(); reject(new Error(err.message)); });
    });
}

function buildMongoUri(db) {
    const auth = db.user && db.password ? `${encodeURIComponent(db.user)}:${encodeURIComponent(db.password)}@` : '';
    const database = db.database ? `/${db.database}` : '';
    return `mongodb://${auth}${db.host}:${db.port || 27017}${database}`;
}

function inferDbNameFromMongoUri(uri) {
    if (!uri) return null;
    try {
        const parsed = new URL(uri);
        const name = parsed.pathname.replace(/^\//, '').split('/')[0];
        return name || null;
    } catch {
        return null;
    }
}

module.exports = { match, handle };
