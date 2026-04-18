'use strict';
/**
 * core/proxy.js
 * Shared CORS proxy — forwards any HTTP/HTTPS request server-side.
 * Used by all tools to bypass WebView CORS restrictions.
 */

const http  = require('http');
const https = require('https');
const { URL } = require('url');

function handle(req, res) {
    let body = '';
    req.on('data', c => body += c);
    req.on('end', () => {
        try {
            const { url: targetUrl, method: targetMethod, headers: targetHeaders, body: targetBody } = JSON.parse(body);
            const parsedTarget = new URL(targetUrl);
            const lib = parsedTarget.protocol === 'https:' ? https : http;

            const bodyStr = targetBody
                ? (typeof targetBody === 'string' ? targetBody : JSON.stringify(targetBody))
                : null;

            const reqHeaders = { ...(targetHeaders || {}) };
            if (bodyStr) reqHeaders['Content-Length'] = Buffer.byteLength(bodyStr);

            const options = {
                hostname: parsedTarget.hostname,
                port:     parsedTarget.port || (parsedTarget.protocol === 'https:' ? 443 : 80),
                path:     parsedTarget.pathname + parsedTarget.search,
                method:   (targetMethod || 'GET').toUpperCase(),
                headers:  reqHeaders,
                agent:    false
            };

            const proxyReq = lib.request(options, proxyRes => {
                const chunks = [];
                proxyRes.on('data', c => chunks.push(c));
                proxyRes.on('end', () => {
                    res.writeHead(proxyRes.statusCode, {
                        'Content-Type':                proxyRes.headers['content-type'] || 'application/json',
                        'Access-Control-Allow-Origin': '*'
                    });
                    res.end(Buffer.concat(chunks));
                });
            });

            proxyReq.on('error', err => {
                res.writeHead(502, { 'Content-Type': 'application/json' });
                res.end(JSON.stringify({ error: err.message }));
            });

            if (bodyStr) proxyReq.write(bodyStr);
            proxyReq.end();
        } catch (e) {
            res.writeHead(400, { 'Content-Type': 'application/json' });
            res.end(JSON.stringify({ error: e.message }));
        }
    });
}

module.exports = { handle };
