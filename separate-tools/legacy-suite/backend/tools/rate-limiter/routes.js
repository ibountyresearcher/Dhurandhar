'use strict';
/**
 * tools/rate-limiter/routes.js
 * Handles all Rate Limiter HTTP routes.
 * Routes owned: /events  /api/blast  /api/stop
 */

const { runBlast } = require('./blast');

// SSE clients for this tool only
const clients    = new Set();
const blastState = { abort: false };

function push(data) {
    const msg = `data: ${JSON.stringify(data)}\n\n`;
    clients.forEach(c => c.write(msg));
}

function match(pathname, method) {
    return pathname === '/events'
        || (pathname === '/api/blast' && method === 'POST')
        || (pathname === '/api/stop'  && method === 'POST');
}

function handle(req, res, pathname) {
    // ── SSE stream ──
    if (pathname === '/events') {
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

    // ── Start blast ──
    if (pathname === '/api/blast') {
        let body = '';
        req.on('data', c => body += c);
        req.on('end', async () => {
            try {
                const cfg    = JSON.parse(body);
                const result = await runBlast(cfg, push, blastState);
                res.writeHead(200, { 'Content-Type': 'application/json' });
                res.end(JSON.stringify({ ok: true, result }));
            } catch (e) {
                res.writeHead(400, { 'Content-Type': 'application/json' });
                res.end(JSON.stringify({ ok: false, error: e.message }));
            } finally {
                blastState.abort = false;
            }
        });
        return;
    }

    // ── Stop blast ──
    if (pathname === '/api/stop') {
        blastState.abort = true;
        push({ type: 'stopped' });
        res.writeHead(200, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({ ok: true }));
        return;
    }
}

module.exports = { match, handle };
