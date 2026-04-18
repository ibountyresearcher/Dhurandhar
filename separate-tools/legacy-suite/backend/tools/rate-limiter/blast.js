'use strict';
/**
 * tools/rate-limiter/blast.js
 * Core blast engine — fires N concurrent HTTP requests, streams results.
 * Owns: fireOne, runBlast, buildHistogram
 */

const http  = require('http');
const https = require('https');
const zlib  = require('zlib');
const { URL } = require('url');

function fireOne(cfg, id) {
    return new Promise(resolve => {
        const t0   = process.hrtime.bigint();
        const url  = new URL(cfg.url);
        const lib  = url.protocol === 'https:' ? https : http;

        const options = {
            hostname: url.hostname,
            port:     url.port || (url.protocol === 'https:' ? 443 : 80),
            path:     url.pathname + url.search,
            method:   cfg.method || 'GET',
            headers:  {},
            timeout:  cfg.timeout || 30000,
            agent:    false
        };

        if (cfg.auth)    options.headers['Authorization']  = cfg.auth;
        if (cfg.body)    options.headers['Content-Type']   = 'application/json';
        if (cfg.body)    options.headers['Content-Length'] = Buffer.byteLength(cfg.body);
        if (cfg.headers) Object.assign(options.headers, cfg.headers);

        const req = lib.request(options, res => {
            const enc    = (res.headers['content-encoding'] || '').toLowerCase();
            const stream = enc === 'gzip'    ? res.pipe(zlib.createGunzip())
                         : enc === 'deflate' ? res.pipe(zlib.createInflate())
                         : enc === 'br'      ? res.pipe(zlib.createBrotliDecompress())
                         : res;

            const chunks = [];
            let   total  = 0;
            stream.on('data', chunk => {
                if (total < 2048) { chunks.push(chunk); total += chunk.length; }
            });
            stream.on('end', () => {
                const ms   = Number(process.hrtime.bigint() - t0) / 1_000_000;
                const body = chunks.length ? Buffer.concat(chunks).toString('utf8').slice(0, 500) : null;
                resolve({ id, status: res.statusCode, ms, ok: true, body });
            });
            stream.on('error', () => {
                const ms = Number(process.hrtime.bigint() - t0) / 1_000_000;
                resolve({ id, status: res.statusCode, ms, ok: true, body: null });
            });
        });

        req.on('timeout', () => { req.destroy(); });
        req.on('error', () => {
            const ms = Number(process.hrtime.bigint() - t0) / 1_000_000;
            resolve({ id, status: 0, ms, ok: false, error: true });
        });

        if (cfg.body) req.write(cfg.body);
        req.end();
    });
}

async function runBlast(cfg, push, blastState) {
    const n       = Math.min(cfg.requests || 100, 5000);
    const rlCodes = Array.isArray(cfg.rateLimitCodes) && cfg.rateLimitCodes.length
                      ? cfg.rateLimitCodes : [429];
    blastState.abort = false;

    push({ type: 'start', total: n, url: cfg.url, method: cfg.method || 'GET' });

    let settled = 0, success = 0, rateLimited = 0, failed = 0, error = 0;
    const times    = [];
    const statuses = {};
    const requests = [];
    const t0       = Date.now();

    const graphPoints = [];
    const liveTimer = setInterval(() => {
        if (settled === 0) return;
        const elapsedMs = Date.now() - t0;
        const rps       = parseFloat((settled / (elapsedMs / 1000)).toFixed(1));
        const avgMs     = times.length
            ? parseFloat((times.reduce((a, b) => a + b, 0) / times.length).toFixed(1))
            : 0;
        const point = { t: parseFloat((elapsedMs / 1000).toFixed(2)), rps, avgMs, success, rateLimited, failed: failed + error, settled, statuses: { ...statuses } };
        graphPoints.push(point);
        push({ type: 'tick', ...point, total: n });
    }, 250);

    await Promise.allSettled(
        Array.from({ length: n }, (_, i) =>
            fireOne(cfg, i + 1).then(r => {
                settled++;
                times.push(r.ms);
                statuses[r.status] = (statuses[r.status] || 0) + 1;
                const entry = { id: r.id, status: r.status, ms: parseFloat(r.ms.toFixed(1)), body: r.body || null };
                requests.push(entry);
                push({ type: 'result', ...entry });
                if (r.status >= 200 && r.status < 300)    success++;
                else if (rlCodes.includes(r.status))       rateLimited++;
                else if (r.status === 0)                   error++;
                else                                       failed++;
            })
        )
    );

    clearInterval(liveTimer);

    const elapsed = (Date.now() - t0) / 1000;

    if (graphPoints.length === 0 && settled > 0) {
        const rps   = parseFloat((settled / Math.max(elapsed, 0.001)).toFixed(1));
        const avgMs = times.length ? parseFloat((times.reduce((a, b) => a + b, 0) / times.length).toFixed(1)) : 0;
        graphPoints.push({ t: parseFloat(elapsed.toFixed(2)), rps, avgMs, success, rateLimited, failed: failed + error, settled });
    }

    times.sort((a, b) => a - b);
    const pct = p => times[Math.floor(times.length * p)] || 0;

    const donePayload = {
        type:        'done',
        total:       n,
        success,
        rateLimited,
        failed,
        error,
        elapsed:     elapsed.toFixed(2),
        rps:         (n / elapsed).toFixed(1),
        statuses,
        graphPoints,
        requests,
        latency: {
            min: times[0]?.toFixed(1)                                                    || 0,
            avg: times.length ? (times.reduce((a,b)=>a+b,0)/times.length).toFixed(1) : 0,
            p50: pct(0.50).toFixed(1),
            p90: pct(0.90).toFixed(1),
            p95: pct(0.95).toFixed(1),
            p99: pct(0.99).toFixed(1),
            max: times[times.length - 1]?.toFixed(1)                                     || 0
        },
        histogram: buildHistogram(times, 20)
    };

    push(donePayload);
    return donePayload;
}

function buildHistogram(times, buckets) {
    if (!times.length) return [];
    const min  = times[0];
    const max  = times[times.length - 1];
    const size = (max - min) / buckets || 1;
    const bins = Array.from({ length: buckets }, (_, i) => ({
        from:  Math.round(min + i * size),
        to:    Math.round(min + (i + 1) * size),
        count: 0
    }));
    times.forEach(t => {
        const idx = Math.min(Math.floor((t - min) / size), buckets - 1);
        bins[idx].count++;
    });
    return bins;
}

module.exports = { fireOne, runBlast, buildHistogram };
