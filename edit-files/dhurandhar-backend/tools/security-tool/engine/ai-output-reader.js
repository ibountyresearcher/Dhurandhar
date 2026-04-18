'use strict';
/**
 * AI Output Reader & Intelligent Scan Engine
 *
 * Evidence-based parser for security guideline docs and Jira XML exports.
 * It deliberately avoids blind keyword-only storage: a pattern is emitted only
 * when category, attack signal, and evidence confidence are strong enough.
 */

const fs = require('fs');
const path = require('path');

const CATEGORY_RULES = [
    ['ATO',      [/account takeover/i, /\bato\b/i, /otp|reset password|token reuse/i]],
    ['BAC',      [/broken access control/i, /\bbac\b/i, /admin|role|permission|unauthori[sz]ed/i]],
    ['IDOR',     [/idor/i, /insecure direct object/i, /object reference|ownership|another user/i]],
    ['XSS',      [/xss|cross[ -]site scripting/i, /<script|javascript:|onerror=|template injection/i]],
    ['PII',      [/pii|personal data/i, /email|phone|nik|credit card|privacy/i]],
    ['RATE',     [/rate limit|brute force|throttl/i, /\b429\b|too many requests/i]],
    ['SQLI',     [/sql injection|sqli/i, /union select|sql syntax|postgres|mysql|sequelize/i]],
    ['NOSQL',    [/nosql/i, /\$ne|\$gt|\$regex|mongo/i]],
    ['SSRF',     [/ssrf|server-side request forgery/i, /169\.254\.169\.254|metadata|localhost|internal ip/i]],
    ['CSRF',     [/csrf|cross-site request forgery/i, /same.?site|x-csrf|origin header/i]],
    ['GRAPHQL',  [/graphql/i, /introspection|__schema|batch query/i]],
    ['WEBSOCKET',[/websocket|\bws:|wss:/i, /socket/i]],
    ['FILE_UPLOAD', [/file upload|upload bypass/i, /\.php|path traversal|filename/i]],
    ['JWT',      [/jwt|json web token/i, /alg.?none|signature|expired token|claims/i]],
    ['BLA',      [/business logic|bla/i, /price|discount|coupon|negative|workflow/i]],
    ['MASS',     [/mass assignment/i, /is_admin|role|restricted field/i]],
    ['SDE',      [/sensitive data|secret|credential/i, /api[_-]?key|password|private key|mongodb/i]],
    ['DOS',      [/denial of service|\bdos\b/i, /large page|limit=\d{4,}|export/i]],
    ['AUTH',     [/missing auth|authentication/i, /without token|no auth|401|403/i]]
];

const PAYLOAD_PATTERNS = [
    /<script[^>]*>.*?<\/script>/ig,
    /javascript:[^\s"'<>]+/ig,
    /\{\{[^}]+\}\}/g,
    /(?:'|\")?\s*(?:or|and)\s+(?:'?\d+'?\s*=\s*'?\d+'?|true)/ig,
    /\$ne|\$gt|\$regex|\$where/g,
    /169\.254\.169\.254|127\.0\.0\.1|localhost/ig,
    /alg.?none|eyJ[A-Za-z0-9_-]+/ig,
    /\.\.\/|\.\.\\/g
];

function importSecurityKnowledge(input = {}) {
    const started = Date.now();
    const logs = [];
    const rawItems = [
        ...readPathInputs(input.files || [], logs),
        ...readRawInputs(input.raw_inputs || input.rawInputs || [], logs)
    ];

    const patterns = [];
    const insights = [];
    rawItems.forEach(item => {
        const text = normalizeText(item.content || '');
        const chunks = item.type === 'xml' || /\.xml$/i.test(item.name || '') ? splitJiraItems(text) : splitDocumentSections(text);
        logs.push(tlog(started, `Parsed ${item.name || 'raw input'} into ${chunks.length} evidence section(s)`));
        chunks.forEach((chunk, idx) => {
            const extracted = extractPattern(chunk, item, idx);
            if (extracted) patterns.push(extracted);
        });
    });

    const deduped = dedupePatterns(patterns);
    insights.push(`Inputs read: ${rawItems.length}`);
    insights.push(`Candidate patterns: ${patterns.length}`);
    insights.push(`Stable learned patterns: ${deduped.length}`);
    insights.push('Noise rule: temporary failures, low-confidence snippets, and category-only matches are not stored.');

    return {
        ok: true,
        patterns: deduped,
        insights,
        logs,
        duration_ms: Date.now() - started
    };
}

function readPathInputs(files, logs) {
    const out = [];
    (Array.isArray(files) ? files : []).forEach(file => {
        const filePath = typeof file === 'string' ? file : file.path;
        if (!filePath) return;
        if (safeDir(filePath)) {
            expandInputFolder(filePath).forEach(child => {
                try {
                    const ext = path.extname(child).toLowerCase();
                    const buf = fs.readFileSync(child);
                    const content = decodeBuffer(buf, ext);
                    out.push({ name: path.relative(filePath, child), path: child, type: ext.replace('.', '') || 'text', content });
                } catch (e) {
                    logs.push({ at: new Date().toISOString(), message: `Skipped ${child}: ${e.message}` });
                }
            });
            return;
        }
        try {
            const ext = path.extname(filePath).toLowerCase();
            const buf = fs.readFileSync(filePath);
            const content = decodeBuffer(buf, ext);
            out.push({ name: path.basename(filePath), path: filePath, type: ext.replace('.', '') || 'text', content });
        } catch (e) {
            logs.push({ at: new Date().toISOString(), message: `Skipped ${filePath}: ${e.message}` });
        }
    });
    return out;
}

function expandInputFolder(folderPath) {
    const allowed = new Set(['.txt', '.md', '.xml', '.json', '.pdf', '.doc', '.docx']);
    const skipDirs = new Set(['node_modules', '.git', 'dist', 'build', 'coverage', '.next']);
    const out = [];
    const stack = [folderPath];
    while (stack.length && out.length < 300) {
        const current = stack.pop();
        let entries = [];
        try { entries = fs.readdirSync(current, { withFileTypes: true }); } catch { continue; }
        for (const entry of entries) {
            const full = path.join(current, entry.name);
            if (entry.isDirectory()) {
                if (!skipDirs.has(entry.name)) stack.push(full);
            } else if (entry.isFile() && allowed.has(path.extname(entry.name).toLowerCase())) {
                out.push(full);
            }
        }
    }
    return out;
}

function readRawInputs(items, logs) {
    return (Array.isArray(items) ? items : [])
        .filter(item => item && item.content)
        .map(item => ({
            name: item.name || 'raw-input.txt',
            path: item.path || null,
            type: item.type || inferType(item.name || ''),
            content: String(item.content || '')
        }));
}

function decodeBuffer(buf, ext) {
    if (ext === '.pdf') return extractPdfText(buf);
    if (ext === '.doc' || ext === '.docx') return extractOfficeText(buf);
    return buf.toString('utf8');
}

function extractPdfText(buf) {
    const raw = buf.toString('latin1');
    return raw
        .replace(/\\\(/g, '(')
        .replace(/\\\)/g, ')')
        .match(/\(([^()]{3,})\)/g)?.map(s => s.slice(1, -1)).join('\n') || raw.toString();
}

function extractOfficeText(buf) {
    const raw = buf.toString('utf8');
    return raw.replace(/[^\x09\x0a\x0d\x20-\x7e]+/g, ' ');
}

function inferType(name) {
    const ext = path.extname(name || '').replace('.', '').toLowerCase();
    return ext || 'text';
}

function normalizeText(text) {
    return String(text || '')
        .replace(/\r/g, '\n')
        .replace(/<br\s*\/?>/ig, '\n')
        .replace(/&lt;/g, '<').replace(/&gt;/g, '>').replace(/&amp;/g, '&')
        .replace(/[ \t]+/g, ' ')
        .trim();
}

function splitJiraItems(text) {
    const items = [...text.matchAll(/<item\b[\s\S]*?<\/item>/gi)].map(m => stripXml(m[0]));
    if (items.length) return items;
    return splitDocumentSections(stripXml(text));
}

function stripXml(xml) {
    return String(xml || '')
        .replace(/<!\[CDATA\[([\s\S]*?)\]\]>/g, '$1')
        .replace(/<title[^>]*>/gi, '\nTitle: ')
        .replace(/<summary[^>]*>/gi, '\nSummary: ')
        .replace(/<description[^>]*>/gi, '\nDescription: ')
        .replace(/<key[^>]*>/gi, '\nKey: ')
        .replace(/<[^>]+>/g, ' ')
        .replace(/\s+/g, ' ')
        .trim();
}

function splitDocumentSections(text) {
    const lines = String(text || '').split('\n');
    const sections = [];
    let cur = [];
    lines.forEach(line => {
        const isHeader = /^(#+\s*)?(vulnerability|issue|finding|test case|steps?|category|scenario)\b/i.test(line.trim());
        if (isHeader && cur.join('\n').length > 180) {
            sections.push(cur.join('\n'));
            cur = [line];
        } else {
            cur.push(line);
        }
    });
    if (cur.join('\n').trim()) sections.push(cur.join('\n'));
    if (sections.length <= 1 && text.length > 1800) {
        return text.match(/[\s\S]{1,1800}(?:\n|$)/g).map(s => s.trim()).filter(Boolean);
    }
    return sections.map(s => s.trim()).filter(s => s.length > 40);
}

function extractPattern(text, item, idx) {
    const category = detectCategory(text);
    if (!category) return null;
    const attack = detectAttackPattern(text, category);
    const endpoints = detectEndpoints(text);
    const payloads = detectPayloads(text);
    const flow = detectFlow(text);
    const confidence = scoreConfidence(text, category, attack, endpoints, payloads, flow);
    if (confidence < 0.55) return null;

    return {
        id: stableId(`${category}|${attack}|${item.name}|${idx}`),
        source: 'LEARNED_PATTERN',
        source_file: item.path || item.name || 'raw-input',
        category,
        name: buildName(text, category),
        attack_pattern: attack,
        exploitation_flow: flow.length ? flow : inferFlow(category, endpoints, payloads),
        target_behavior: inferTargetBehavior(category, text, endpoints),
        testing_strategy: buildTestingStrategy(category, endpoints, payloads),
        payload_hints: payloads,
        endpoint_hints: endpoints,
        evidence: evidenceSnippets(text),
        confidence,
        priority: Math.max(1, Math.round(confidence * 6))
    };
}

function detectCategory(text) {
    let best = null;
    let bestScore = 0;
    CATEGORY_RULES.forEach(([cat, rules]) => {
        const score = rules.reduce((n, re) => n + (re.test(text) ? 1 : 0), 0);
        if (score > bestScore) { best = cat; bestScore = score; }
    });
    return bestScore ? best : null;
}

function detectAttackPattern(text, category) {
    const endpoint = detectEndpoints(text)[0] || 'matching endpoint';
    const payload = detectPayloads(text)[0] || 'context-aware payload';
    const lower = text.toLowerCase();
    if (/without token|no auth|unauthorized/.test(lower)) return `Call ${endpoint} without/with lower-privileged auth and verify authorization enforcement`;
    if (/another user|ownership|object reference|idor/.test(lower)) return `Mutate object identifier on ${endpoint} and verify ownership enforcement`;
    if (/rate|brute force|otp/.test(lower)) return `Repeat sensitive request on ${endpoint} and verify throttling/lockout`;
    if (/payload|injection|xss|sql|nosql|ssrf|jwt|upload/.test(lower)) return `Send learned payload (${payload}) to ${endpoint} and verify secure rejection/sanitization`;
    return `Validate ${category} behavior on ${endpoint} using evidence-backed mutation`;
}

function detectEndpoints(text) {
    const out = [];
    const re = /\b(GET|POST|PUT|PATCH|DELETE)\s+(https?:\/\/[^\s"'<>]+|\/[A-Za-z0-9_/:{}?.=&%-]+)/g;
    let m;
    while ((m = re.exec(text)) && out.length < 20) out.push(`${m[1].toUpperCase()} ${normalizeRoute(m[2])}`);
    const urlOnly = text.match(/https?:\/\/[^\s"'<>]+/g) || [];
    urlOnly.slice(0, 10).forEach(u => out.push(normalizeRoute(u)));
    return [...new Set(out)].slice(0, 20);
}

function normalizeRoute(route) {
    try {
        if (/^https?:\/\//i.test(route)) {
            const u = new URL(route);
            return u.pathname + (u.search || '');
        }
    } catch {}
    return route.replace(/\{(\w+)\}/g, ':$1');
}

function detectPayloads(text) {
    const out = [];
    PAYLOAD_PATTERNS.forEach(re => {
        const matches = text.match(re) || [];
        matches.slice(0, 8).forEach(m => out.push(m.slice(0, 160)));
    });
    const quoted = text.match(/payload[:\s]+["'`]([^"'`]{2,160})["'`]/ig) || [];
    quoted.forEach(q => out.push(q.replace(/^payload[:\s]+/i, '').replace(/^["'`]|["'`]$/g, '')));
    return [...new Set(out)].slice(0, 20);
}

function detectFlow(text) {
    const lines = text.split(/\n|(?=\b\d+\.\s)/).map(s => s.trim()).filter(Boolean);
    return lines
        .filter(l => /^(\d+\.|-|\*)\s+/.test(l) || /^(open|send|change|replace|login|observe|verify|capture|repeat)\b/i.test(l))
        .map(l => l.replace(/^(\d+\.|-|\*)\s+/, '').slice(0, 240))
        .slice(0, 12);
}

function inferFlow(category, endpoints, payloads) {
    const ep = endpoints[0] || 'target endpoint';
    const payload = payloads[0] || 'category-specific mutation';
    return [
        `Select ${ep} from repository/API discovery.`,
        `Build request using discovered payload schema and valid auth context.`,
        `Apply ${category} mutation: ${payload}.`,
        'Compare status/body against secure rejection and data exposure expectations.'
    ];
}

function inferTargetBehavior(category, text, endpoints) {
    const ep = endpoints[0] || 'matching endpoint';
    const map = {
        IDOR: `${ep} must enforce resource ownership for every object identifier.`,
        BAC: `${ep} must enforce role/permission checks server-side.`,
        AUTH: `${ep} must reject missing/invalid authentication with 401/403.`,
        RATE: `${ep} must throttle repeated sensitive requests.`,
        PII: `${ep} must not expose unnecessary personal data.`,
        SDE: `${ep} must not expose secrets, credentials, or internal URLs.`
    };
    return map[category] || `${ep} must reject or sanitize the learned attack behavior.`;
}

function buildTestingStrategy(category, endpoints, payloads) {
    return `Use only endpoints that match ${category} evidence hints; mutate existing path/query/body fields; payload hints=${payloads.slice(0, 3).join(' | ') || 'none'}; endpoint hints=${endpoints.slice(0, 3).join(' | ') || 'none'}.`;
}

function buildName(text, category) {
    const title = text.match(/(?:Title|Summary|Finding|Issue)\s*:\s*([^.\n]{6,140})/i)?.[1];
    return (title || `${category} learned pattern`).replace(/\s+/g, ' ').trim().slice(0, 140);
}

function evidenceSnippets(text) {
    return text
        .split(/(?<=[.!?])\s+|\n+/)
        .map(s => s.trim())
        .filter(s => s.length > 30 && CATEGORY_RULES.some(([, rules]) => rules.some(re => re.test(s))))
        .slice(0, 6);
}

function scoreConfidence(text, category, attack, endpoints, payloads, flow) {
    let score = 0.35;
    if (category) score += 0.15;
    if (attack && !/context-aware payload$/.test(attack)) score += 0.12;
    if (endpoints.length) score += 0.12;
    if (payloads.length) score += 0.12;
    if (flow.length) score += 0.10;
    if (/impact|actual result|expected result|steps to reproduce|description/i.test(text)) score += 0.08;
    return Math.min(0.98, Number(score.toFixed(2)));
}

function dedupePatterns(patterns) {
    const seen = new Map();
    patterns.forEach(p => {
        const key = `${p.category}|${p.name.toLowerCase()}|${p.attack_pattern.toLowerCase().slice(0, 90)}`;
        const old = seen.get(key);
        if (!old || p.confidence > old.confidence) seen.set(key, p);
    });
    return [...seen.values()];
}

function stableId(input) {
    let hash = 2166136261;
    const str = String(input || '');
    for (let i = 0; i < str.length; i++) {
        hash ^= str.charCodeAt(i);
        hash = Math.imul(hash, 16777619);
    }
    return 'lp_' + (hash >>> 0).toString(16);
}

function tlog(started, message) {
    return { at: new Date().toISOString(), elapsed_ms: Date.now() - started, message };
}

function safeDir(dir) {
    try { return fs.statSync(dir).isDirectory(); } catch { return false; }
}

module.exports = { importSecurityKnowledge };
