const http = require('http');
const https = require('https');
const { URL } = require('url');
const { workerData, parentPort } = require('worker_threads');

const {
    id,
    url,
    method,
    auth,
    body,
    timeout,
    releaseBuffer
} = workerData;

const releaseSignal = new Int32Array(releaseBuffer);

Atomics.wait(releaseSignal, 0, 0);

const launchNs = process.hrtime.bigint();

makeRequest().then((result) => {
    parentPort.postMessage({
        ...result,
        launchNs: launchNs.toString()
    });
});

function makeRequest() {
    return new Promise((resolve) => {
        const startTime = process.hrtime.bigint();
        const parsedUrl = new URL(url);
        const isHttps = parsedUrl.protocol === 'https:';
        const client = isHttps ? https : http;

        const options = {
            hostname: parsedUrl.hostname,
            port: parsedUrl.port || (isHttps ? 443 : 80),
            path: parsedUrl.pathname + parsedUrl.search,
            method,
            timeout,
            agent: false,
            headers: {
                'Content-Type': 'application/json',
                'User-Agent': 'BenchmarkToolWorker/1.0'
            }
        };

        if (auth) options.headers.Authorization = auth;
        if (body && (method === 'POST' || method === 'PUT' || method === 'PATCH')) {
            options.headers['Content-Length'] = Buffer.byteLength(body);
        }

        const req = client.request(options, (res) => {
            let data = '';
            res.on('data', (chunk) => {
                data += chunk;
            });
            res.on('end', () => {
                const endTime = process.hrtime.bigint();
                resolve({
                    id,
                    status: res.statusCode,
                    time: Number(endTime - startTime) / 1000000,
                    size: data.length
                });
            });
        });

        req.on('error', (error) => {
            const endTime = process.hrtime.bigint();
            resolve({
                id,
                status: 0,
                time: Number(endTime - startTime) / 1000000,
                error: error.message
            });
        });

        req.on('timeout', () => {
            req.destroy();
            const endTime = process.hrtime.bigint();
            resolve({
                id,
                status: 0,
                time: Number(endTime - startTime) / 1000000,
                error: 'timeout'
            });
        });

        if (body && (method === 'POST' || method === 'PUT' || method === 'PATCH')) {
            req.write(body);
        }

        req.end();
    });
}
