'use strict';
/**
 * tools/security-tool/routes.js
 * Handles all Security Tool HTTP routes.
 * Routes owned: /api/security/*
 * No dependency on any other tool.
 */

const { normalize }   = require('./engine/normalizer');
const { build: buildGraph, sort: sortGraph } = require('./engine/dependency-graph');
const { parseAll }    = require('./engine/parsers/index');
const { scanRepository } = require('./engine/repo-scanner');
const { runSecurityScan } = require('./scan');
const exportHandler   = require('./export');

// SSE clients + scan state — isolated to this tool
const clients  = new Set();
const scanState = { abort: false, results: [], requestLog: [] };

function push(data) {
    const msg = `data: ${JSON.stringify(data)}\n\n`;
    clients.forEach(c => c.write(msg));
}

const SECURITY_PATHS = new Set([
    '/api/security/events',
    '/api/security/prepare',
    '/api/security/repository/scan',
    '/api/security/scan',
    '/api/security/stop',
    '/api/security/export'
]);

function match(pathname) {
    return pathname.startsWith('/api/security/');
}

function handle(req, res, pathname) {
    // ── SSE stream ──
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

    // ── Prepare ──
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
                    payloads: { ...sources.openapi, ...sources.postman, ...sources.har, ...sources.curl, ...(repoScan?.scan_input?.payloads || {}) },
                    extraHeaders: { ...sources.headers, ...(repoScan?.scan_input?.extra_headers || {}) },
                    repository_scan: repoScan
                }));
            } catch (e) {
                res.writeHead(400, { 'Content-Type': 'application/json' });
                res.end(JSON.stringify({ ok: false, error: e.message }));
            }
        });
        return;
    }

    // ── Repository scan ──
    if (pathname === '/api/security/repository/scan' && req.method === 'POST') {
        let body = '';
        req.on('data', c => body += c);
        req.on('end', () => {
            try {
                const input    = JSON.parse(body || '{}');
                const rootPath = input.repository_path || input.root_path || input.path;
                if (!rootPath) {
                    res.writeHead(400, { 'Content-Type': 'application/json' });
                    res.end(JSON.stringify({ ok: false, error: 'repository_path is required' }));
                    return;
                }
                const result = scanRepository(rootPath);
                res.writeHead(result.ok ? 200 : 400, { 'Content-Type': 'application/json' });
                res.end(JSON.stringify(result));
            } catch (e) {
                res.writeHead(400, { 'Content-Type': 'application/json' });
                res.end(JSON.stringify({ ok: false, error: e.message }));
            }
        });
        return;
    }

    // ── Start scan (streams via SSE) ──
    if (pathname === '/api/security/scan' && req.method === 'POST') {
        let body = '';
        req.on('data', c => body += c);
        req.on('end', () => {
            try {
                const cfg = JSON.parse(body);
                res.writeHead(200, { 'Content-Type': 'application/json' });
                res.end(JSON.stringify({ ok: true, message: 'Scan started' }));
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

    // ── Stop scan ──
    if (pathname === '/api/security/stop' && req.method === 'POST') {
        scanState.abort = true;
        push({ type: 'aborted' });
        res.writeHead(200, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({ ok: true }));
        return;
    }

    // ── Export reports ──
    if (pathname === '/api/security/export' && req.method === 'POST') {
        return exportHandler.handle(req, res);
    }

    res.writeHead(404, { 'Content-Type': 'application/json' });
    res.end(JSON.stringify({ ok: false, error: `Unknown security route: ${pathname}` }));
}

module.exports = { match, handle };
