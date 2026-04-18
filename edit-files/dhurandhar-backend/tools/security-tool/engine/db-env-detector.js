'use strict';
/**
 * Detect read-only DB Assist config from repo-local .env files.
 * Secrets are returned only for backend use; UI responses must use maskDbConfig().
 */

const fs = require('fs');
const path = require('path');

const ENV_NAMES = ['.env', '.env.local', '.env.development', '.env.uat', '.env.staging'];

function detectDbConfigFromRepo(rootPath) {
    if (!rootPath) return null;
    const envFiles = findEnvFiles(rootPath);
    for (const file of envFiles) {
        const env = parseEnvFile(file);
        const mongo = detectMongo(env, file, rootPath);
        if (mongo) return mongo;
        const pg = detectSql(env, file, rootPath, 'postgres');
        if (pg) return pg;
        const mysql = detectSql(env, file, rootPath, 'mysql');
        if (mysql) return mysql;
    }
    return null;
}

function maskDbConfig(cfg) {
    if (!cfg) return null;
    return {
        detected: true,
        driver: cfg.driver || inferDriver(cfg),
        source: cfg.source || null,
        env_key: cfg.env_key || null,
        database: cfg.database || inferDbNameFromUri(cfg.uri) || null,
        masked_uri: cfg.uri ? maskUri(cfg.uri) : null,
        host: cfg.host ? maskHost(cfg.host) : null,
        port: cfg.port || null,
        read_only: true,
        last_fallback_only: true
    };
}

function findEnvFiles(rootPath) {
    const results = [];
    for (const name of ENV_NAMES) {
        const f = path.join(rootPath, name);
        if (safeFile(f)) results.push(f);
    }
    const configDirs = ['config', 'configs', 'env'];
    for (const dir of configDirs) {
        const full = path.join(rootPath, dir);
        if (!safeDir(full)) continue;
        for (const name of ENV_NAMES) {
            const f = path.join(full, name);
            if (safeFile(f)) results.push(f);
        }
    }
    return [...new Set(results)].slice(0, 12);
}

function parseEnvFile(file) {
    const env = {};
    let raw = '';
    try { raw = fs.readFileSync(file, 'utf8'); } catch { return env; }
    raw.split(/\r?\n/).forEach(line => {
        const trimmed = line.trim();
        if (!trimmed || trimmed.startsWith('#') || !trimmed.includes('=')) return;
        const idx = trimmed.indexOf('=');
        const key = trimmed.slice(0, idx).trim().replace(/^export\s+/, '');
        let value = trimmed.slice(idx + 1).trim();
        value = value.replace(/^['"]|['"]$/g, '');
        if (key) env[key] = value;
    });
    return env;
}

function detectMongo(env, file, rootPath) {
    const uriKey = chooseBestMongoUriKey(env, rootPath);
    if (uriKey && /^mongodb(\+srv)?:\/\//i.test(env[uriKey])) {
        return {
            driver: 'MongoDB',
            uri: env[uriKey],
            database: findDbName(env, env[uriKey], uriKey),
            ssl: /\+srv:\/\//i.test(env[uriKey]),
            allow_writes: false,
            source: path.relative(rootPath, file),
            env_key: uriKey,
            read_only: true
        };
    }
    const hostKey = Object.keys(env).find(k => /MONGO(DB)?_?HOST/i.test(k));
    const dbKey = Object.keys(env).find(k => /MONGO(DB)?|DATABASE|DB/i.test(k) && /(DB|DATABASE|NAME)$/i.test(k) && !/(HOST|USER|PASS|PORT|URL|URI)/i.test(k));
    if (hostKey && dbKey) {
        const userKey = Object.keys(env).find(k => /MONGO(DB)?_?(USER|USERNAME)/i.test(k));
        const passKey = Object.keys(env).find(k => /MONGO(DB)?_?(PASS|PASSWORD)/i.test(k));
        const portKey = Object.keys(env).find(k => /MONGO(DB)?_?PORT/i.test(k));
        return {
            driver: 'MongoDB',
            host: env[hostKey],
            port: portKey ? parseInt(env[portKey], 10) : 27017,
            database: env[dbKey],
            user: userKey ? env[userKey] : null,
            password: passKey ? env[passKey] : null,
            ssl: false,
            allow_writes: false,
            source: path.relative(rootPath, file),
            env_key: `${hostKey},${dbKey}`,
            read_only: true
        };
    }
    return null;
}

function chooseBestMongoUriKey(env, rootPath) {
    const keys = Object.keys(env).filter(k => /MONGO(DB)?|MONGODB/i.test(k) && /(URL|URI|DSN|CONNECTION|CONN|DATABASE_URL)$/i.test(k) && /^mongodb(\+srv)?:\/\//i.test(env[k] || ''));
    if (!keys.length) return null;
    const repoNorm = normalizeKey(path.basename(rootPath || ''));
    return keys
        .map(key => ({ key, score: scoreMongoKey(key, repoNorm) }))
        .sort((a, b) => b.score - a.score)[0].key;
}

function scoreMongoKey(key, repoNorm) {
    const norm = normalizeKey(key);
    let score = 0;
    if (repoNorm && norm.includes(repoNorm)) score += 100;
    const repoShort = repoNorm.replace(/^MS/, '').replace(/API$/, '');
    if (repoShort && norm.includes(repoShort)) score += 40;
    if (/PUBLIC.*API|API.*PUBLIC/i.test(key)) score += 10;
    if (/PUBLIC.*API|API.*SERVICE/i.test(key)) score += 8;
    if (/SEARCH|ANALYTICS|WAREHOUSE|DWH|ODOO|FIREBASE/i.test(key)) score -= 20;
    if (/PROD/i.test(key)) score -= 50;
    return score;
}

function detectSql(env, file, rootPath, type) {
    const re = type === 'postgres' ? /POSTGRES|PG_|DATABASE_URL/i : /MYSQL/i;
    const uriPrefix = type === 'postgres' ? /^postgres(ql)?:\/\//i : /^mysql:\/\//i;
    const uriKey = Object.keys(env).find(k => re.test(k) && /(URL|URI|DSN|DATABASE_URL)$/i.test(k));
    if (uriKey && uriPrefix.test(env[uriKey])) {
        return {
            driver: type === 'postgres' ? 'PostgreSQL' : 'MySQL',
            uri: env[uriKey],
            database: inferDbNameFromUri(env[uriKey]),
            ssl: false,
            allow_writes: false,
            source: path.relative(rootPath, file),
            env_key: uriKey,
            read_only: true
        };
    }
    return null;
}

function findDbName(env, uri, uriKey = '') {
    const stem = uriKey.replace(/_?(URL|URI|DSN|CONNECTION|CONN|DATABASE_URL)$/i, '').replace(/_?MONGODB$/i, '');
    const candidates = [
        stem + '_MONGODB',
        stem + '_DB',
        stem + '_DATABASE',
        stem.replace(/_PUBLIC_API$/i, '') + '_MONGODB'
    ].filter(Boolean);
    for (const key of candidates) {
        if (env[key]) return env[key];
    }
    const explicit = Object.entries(env).find(([k]) => /MONGO(DB)?|DATABASE|DB/i.test(k) && /(DB|DATABASE|NAME)$/i.test(k) && !/(HOST|USER|PASS|PORT|URL|URI)/i.test(k));
    return explicit ? explicit[1] : inferDbNameFromUri(uri);
}

function normalizeKey(value) {
    return String(value || '').toUpperCase().replace(/[^A-Z0-9]/g, '');
}

function inferDbNameFromUri(uri) {
    if (!uri) return null;
    try {
        const parsed = new URL(uri);
        const db = parsed.pathname.replace(/^\//, '').split('/')[0];
        return db || null;
    } catch { return null; }
}

function inferDriver(cfg) {
    if (/^mongodb/i.test(cfg.uri || '')) return 'MongoDB';
    if (/^postgres/i.test(cfg.uri || '')) return 'PostgreSQL';
    if (/^mysql/i.test(cfg.uri || '')) return 'MySQL';
    return cfg.driver || 'DB';
}

function maskUri(uri) {
    return String(uri || '').replace(/\/\/([^/@]+)@/, '//***:***@').replace(/([?&](?:password|pass|auth|token)=)[^&]+/ig, '$1***');
}

function maskHost(host) {
    const s = String(host || '');
    if (/^\d+\.\d+\.\d+\.\d+$/.test(s)) return s.replace(/\.\d+$/, '.***');
    return s;
}

function safeFile(file) {
    try { return fs.statSync(file).isFile(); } catch { return false; }
}

function safeDir(dir) {
    try { return fs.statSync(dir).isDirectory(); } catch { return false; }
}

module.exports = { detectDbConfigFromRepo, maskDbConfig };
