#!/usr/bin/env node
'use strict';
/**
 * Dhurandhar — Master Backend Server
 *
 * Thin orchestrator: applies CORS headers, routes each request to the
 * correct isolated tool module, and starts the HTTP server.
 *
 * Tool modules own ALL their logic — no cross-tool coupling here.
 *
 * ┌─────────────────────────────────────────────────┐
 * │  core/proxy.js         — shared CORS proxy       │
 * │  tools/rate-limiter/   — blast engine + SSE      │
 * │  tools/security-tool/  — security scan + reports │
 * └─────────────────────────────────────────────────┘
 */

const http  = require('http');
const { URL } = require('url');

const proxy        = require('./core/proxy');
const rateLimiter  = require('./tools/rate-limiter/routes');
const securityTool = require('./tools/security-tool/routes');

const PORT = 4444;

const server = http.createServer((req, res) => {
    // ── CORS (applies to all routes) ──────────────────────────────────────────
    res.setHeader('Access-Control-Allow-Origin',  '*');
    res.setHeader('Access-Control-Allow-Methods', 'GET, POST, OPTIONS');
    res.setHeader('Access-Control-Allow-Headers', 'Content-Type');
    if (req.method === 'OPTIONS') { res.writeHead(200); res.end(); return; }

    const pathname = new URL(req.url, `http://localhost:${PORT}`).pathname;

    // ── Health ────────────────────────────────────────────────────────────────
    if (pathname === '/' || pathname === '/health') {
        res.writeHead(200, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({ status: 'ok', service: 'Dhurandhar Backend' }));
        return;
    }

    // ── Shared CORS proxy (all tools use this) ────────────────────────────────
    if (pathname === '/proxy' && req.method === 'POST') {
        return proxy.handle(req, res);
    }

    // ── Rate Limiter tool ─────────────────────────────────────────────────────
    if (rateLimiter.match(pathname, req.method)) {
        return rateLimiter.handle(req, res, pathname);
    }

    // ── Security Tool ─────────────────────────────────────────────────────────
    if (securityTool.match(pathname)) {
        return securityTool.handle(req, res, pathname);
    }

    res.writeHead(404); res.end('Not Found');
});

// ── Start main server ─────────────────────────────────────────────────────────
server.listen(PORT, '127.0.0.1', () => {
    console.log(`Dhurandhar backend ready → http://127.0.0.1:${PORT}`);
});

// ── Proxy alias on 8182 (backward compat for older HTML builds) ───────────────
http.createServer((req, res) => {
    res.setHeader('Access-Control-Allow-Origin',  '*');
    res.setHeader('Access-Control-Allow-Methods', 'POST, OPTIONS');
    res.setHeader('Access-Control-Allow-Headers', 'Content-Type');
    if (req.method === 'OPTIONS') { res.writeHead(200); res.end(); return; }
    if (req.url === '/proxy' && req.method === 'POST') {
        server.emit('request', req, res);
    } else {
        res.writeHead(404); res.end();
    }
}).listen(8182, '127.0.0.1', () => {
    console.log('Proxy alias ready → http://127.0.0.1:8182');
});
