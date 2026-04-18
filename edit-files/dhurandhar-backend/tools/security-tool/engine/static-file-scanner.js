'use strict';
/**
 * engine/static-file-scanner.js
 * Static source-code scanner for Security Tool v5.
 *
 * ASYNC + EVENT-LOOP-SAFE: yields to Node.js event loop every YIELD_EVERY files
 * so SSE events (scan progress, logs) keep flowing during scanning.
 *
 * Categories: SDE, PII, XSS, SQLi, IDOR, CONFIG, SSRF, NOSQL
 */

const fs   = require('fs');
const path = require('path');

// Directories to always skip
const SKIP_DIRS = new Set([
    'node_modules', '.git', '.svn', '.hg', 'dist', 'build', 'coverage',
    'tmp', 'temp', '.next', '.nuxt', '.turbo', 'vendor', '__pycache__',
    '.gradle', 'target', 'out', 'bin', 'obj', '.cache', '.parcel-cache',
    '.idea', '.vscode'
    // NOTE: 'public', 'static', 'assets', 'uploads', 'logs' removed
    // so test data / config files in those dirs are also scanned
]);

// Extensions to scan
const SCAN_EXTENSIONS = new Set([
    '.js', '.ts', '.jsx', '.tsx', '.mjs', '.cjs',
    '.py', '.rb', '.php', '.java', '.go', '.cs',
    '.json', '.yaml', '.yml', '.toml', '.ini', '.cfg',
    '.html', '.htm', '.xml', '.sql',
    '.sh', '.bash', '.zsh', '.ps1',
    '.properties', '.conf', '.config', '.txt'
]);

const MAX_FILE_SIZE   = 2 * 1024 * 1024; // 2 MB per file (up from 512 KB)
const MAX_FILES_TOTAL = Infinity;         // no cap — scan everything
const MAX_PER_RULE    = Infinity;         // no cap — report every match
const YIELD_EVERY     = 30;              // yield to event loop every N files

// ── Patterns (all safe — no catastrophic backtracking) ────────────────────────
const PATTERNS = [

    // ── SDE ──────────────────────────────────────────────────────────────────
    {
        category: 'SDE', id: 'SDE-01', severity: 'CRITICAL',
        label: 'AWS Access Key ID',
        pattern: /AKIA[0-9A-Z]{16}/g
    },
    {
        category: 'SDE', id: 'SDE-02', severity: 'CRITICAL',
        label: 'Private Key Block',
        pattern: /-----BEGIN (?:RSA |EC |OPENSSH |DSA |PGP )?PRIVATE KEY/g
    },
    {
        category: 'SDE', id: 'SDE-03', severity: 'CRITICAL',
        label: 'MongoDB connection string with credentials',
        // Safe: anchored to scheme, no ambiguous quantifiers
        pattern: /mongodb(?:\+srv)?:\/\/[A-Za-z0-9._~%-]{1,60}:[A-Za-z0-9._~!$&%-]{1,60}@/gi
    },
    {
        category: 'SDE', id: 'SDE-04', severity: 'HIGH',
        label: 'SQL DB connection string with credentials',
        pattern: /(?:mysql|postgres(?:ql)?|mssql):\/\/[A-Za-z0-9._%-]{1,40}:[A-Za-z0-9._!$%-]{1,40}@/gi
    },
    {
        category: 'SDE', id: 'SDE-05', severity: 'HIGH',
        label: 'Hardcoded password in config',
        // \w* allows PASSWORD_APP, PASSWORD_ADMIN, MONGO_PASSWORD etc.
        pattern: /(?:password|passwd|pwd)\w*\s*[:=]\s*["'][^"'\r\n]{3,80}["']/gi
    },
    {
        category: 'SDE', id: 'SDE-06', severity: 'HIGH',
        label: 'Hardcoded API key or secret',
        // \w* allows API_KEY_PROD, CLIENT_SECRET_UAT etc.
        pattern: /(?:api_key|api_secret|secret_key|client_secret|app_secret)\w*\s*[:=]\s*["'][A-Za-z0-9_\-.]{8,120}["']/gi
    },
    {
        category: 'SDE', id: 'SDE-07', severity: 'HIGH',
        label: 'Hardcoded JWT secret',
        pattern: /jwt\w*secret\w*\s*[:=]\s*["'][^"'\r\n]{8,80}["']/gi
    },
    {
        category: 'SDE', id: 'SDE-08', severity: 'HIGH',
        label: 'Google API key',
        pattern: /AIza[0-9A-Za-z_-]{35}/g
    },
    {
        category: 'SDE', id: 'SDE-09', severity: 'HIGH',
        label: 'Slack token',
        pattern: /xox[baprs]-[0-9A-Za-z-]{10,60}/g
    },
    {
        category: 'SDE', id: 'SDE-10', severity: 'HIGH',
        label: 'GitHub personal access token',
        pattern: /gh[pousr]_[A-Za-z0-9_]{36,80}/g
    },
    {
        category: 'SDE', id: 'SDE-11', severity: 'CRITICAL',
        label: 'Stripe live secret key',
        pattern: /sk_live_[0-9a-zA-Z]{24,60}/g
    },
    {
        category: 'SDE', id: 'SDE-12', severity: 'HIGH',
        label: 'Hardcoded token / auth credential',
        // Matches: ACCESS_TOKEN, API_TOKEN, JIRA_API_TOKEN, AUTH_TOKEN, BEARER_TOKEN etc.
        pattern: /[A-Z_]*(?:auth|access|api|jira|bearer|refresh|service|private)\w*_?token\w*\s*[:=]\s*["'][A-Za-z0-9_\-.]{10,120}["']/gi
    },
    {
        category: 'SDE', id: 'SDE-13', severity: 'HIGH',
        label: 'Hardcoded username or user credential',
        // USERNAME = "admin", USER = "root" etc.
        pattern: /\b(?:username|user_?name|db_?user|db_?username)\w*\s*[:=]\s*["'][^"'\r\n]{3,60}["']/gi
    },
    {
        category: 'SDE', id: 'SDE-14', severity: 'HIGH',
        label: 'Unquoted password / secret in .env or config',
        // DB_PASSWORD=mysecret, SECRET_KEY=abc123, MONGO_PASS=xyz (no quotes)
        pattern: /\b(?:password|passwd|secret|token|api_key|auth_key|private_key|access_key|app_key)\w*\s*=\s*(?!["'\s])([^\s\r\n#]{4,120})/gi
    },
    {
        category: 'SDE', id: 'SDE-15', severity: 'HIGH',
        label: 'Generic secret / password key in JSON or YAML',
        // "secret": "value", secret: value, password: value
        pattern: /["']?(?:secret|password|passwd|token|apikey|api_key|auth_token|access_token|private_key)["']?\s*[:=]\s*["']?[A-Za-z0-9!@#$%^&*_\-+.]{6,120}["']?/gi
    },
    {
        category: 'SDE', id: 'SDE-16', severity: 'MEDIUM',
        label: 'Hardcoded bearer token value in code',
        // Authorization: "Bearer abc123..."
        pattern: /[Bb]earer\s+[A-Za-z0-9\-._~+/]{20,300}/g
    },

    // ── PII ───────────────────────────────────────────────────────────────────
    {
        category: 'PII', id: 'PII-01', severity: 'MEDIUM',
        label: 'Hardcoded email address (quoted)',
        // email in quotes: "user@example.com"
        pattern: /["'`][a-zA-Z0-9._%+-]{1,40}@[a-zA-Z0-9.-]{1,40}\.[a-zA-Z]{2,8}["'`]/g
    },
    {
        category: 'PII', id: 'PII-04', severity: 'MEDIUM',
        label: 'Hardcoded email address (unquoted in assignment)',
        // email: user@example.com  or  email = user@example.com  (no quotes)
        pattern: /\b(?:email|e_mail|mail|user_?email|contact)\w*\s*[:=]\s*[a-zA-Z0-9._%+-]{1,40}@[a-zA-Z0-9.-]{1,40}\.[a-zA-Z]{2,8}/gi
    },
    {
        category: 'PII', id: 'PII-05', severity: 'MEDIUM',
        label: 'Hardcoded email in plain text (bare email pattern)',
        // Any bare email address in source: user@domain.com
        pattern: /\b[a-zA-Z0-9._%+-]{2,40}@[a-zA-Z0-9.-]{2,30}\.[a-zA-Z]{2,6}\b/g
    },
    {
        category: 'PII', id: 'PII-02', severity: 'MEDIUM',
        label: 'Hardcoded phone number (international E.164)',
        pattern: /["'`]\+[1-9][0-9]{7,14}["'`]/g
    },
    {
        category: 'PII', id: 'PII-06', severity: 'MEDIUM',
        label: 'Hardcoded Indian mobile number',
        // +91 9876543210 or 09876543210 or 9876543210
        pattern: /(?:\+91[-\s]?|0)?[6-9][0-9]{9}\b/g
    },
    {
        category: 'PII', id: 'PII-03', severity: 'HIGH',
        label: 'Credit card number pattern',
        pattern: /\b(?:4[0-9]{12}(?:[0-9]{3})?|5[1-5][0-9]{14}|3[47][0-9]{13})\b/g
    },
    {
        category: 'PII', id: 'PII-07', severity: 'HIGH',
        label: 'Hardcoded name / personal info field',
        // name: "John Doe", first_name: "Alice"
        pattern: /["']?(?:first_?name|last_?name|full_?name|display_?name)["']?\s*[:=]\s*["'][A-Za-z ]{2,60}["']/gi
    },

    // ── XSS ───────────────────────────────────────────────────────────────────
    {
        category: 'XSS', id: 'XSS-01', severity: 'HIGH',
        label: 'innerHTML / outerHTML assignment',
        pattern: /\.(?:inner|outer)HTML\s*\+?=/g
    },
    {
        category: 'XSS', id: 'XSS-02', severity: 'HIGH',
        label: 'document.write() usage',
        pattern: /document\.write(?:ln)?\s*\(/g
    },
    {
        category: 'XSS', id: 'XSS-03', severity: 'HIGH',
        label: 'eval() usage',
        pattern: /\beval\s*\(/g
    },
    {
        category: 'XSS', id: 'XSS-04', severity: 'HIGH',
        label: 'dangerouslySetInnerHTML (React XSS risk)',
        pattern: /dangerouslySetInnerHTML\s*=/g
    },
    {
        category: 'XSS', id: 'XSS-05', severity: 'MEDIUM',
        label: 'v-html directive (Vue XSS risk)',
        pattern: /v-html\s*=/g
    },
    {
        category: 'XSS', id: 'XSS-06', severity: 'HIGH',
        label: 'Response writes unescaped user input (Node.js)',
        // res.send/write with req.body/params/query
        pattern: /res\s*\.\s*(?:send|write|end)\s*\(\s*req\s*\.\s*(?:body|params|query|headers)/g
    },
    {
        category: 'XSS', id: 'XSS-07', severity: 'MEDIUM',
        label: 'setTimeout / setInterval with string argument',
        pattern: /(?:setTimeout|setInterval)\s*\(\s*["'`][^"'`]{0,200}\$\{/g
    },

    // ── SQLi ──────────────────────────────────────────────────────────────────
    {
        category: 'SQLi', id: 'SQLi-01', severity: 'CRITICAL',
        label: 'String concatenation in SQL query',
        // Safe: simple concat pattern, no backtracking
        pattern: /["'`]\s*\+\s*(?:req|request|params|body|query)\./g
    },
    {
        category: 'SQLi', id: 'SQLi-02', severity: 'HIGH',
        label: 'Template literal interpolation in SQL',
        pattern: /(?:execute|query|db\.run)\s*\(`[^`]{0,200}\$\{/g
    },

    // ── IDOR ──────────────────────────────────────────────────────────────────
    {
        category: 'IDOR', id: 'IDOR-01', severity: 'HIGH',
        label: 'Direct DB lookup using req.params ID',
        // Safe: linear, no ambiguous nesting
        pattern: /findById\s*\(\s*req\.params\.\w+/g
    },

    // ── CONFIG ────────────────────────────────────────────────────────────────
    {
        category: 'CONFIG', id: 'CONFIG-01', severity: 'MEDIUM',
        label: 'CORS wildcard origin',
        pattern: /origin\s*[:=]\s*["'`]\*["'`]/gi
    },
    {
        category: 'CONFIG', id: 'CONFIG-02', severity: 'LOW',
        label: 'Debug mode enabled in code',
        pattern: /DEBUG\s*[:=]\s*(?:true|True|TRUE|1|"true"|'true')/g
    },
    {
        category: 'CONFIG', id: 'CONFIG-03', severity: 'MEDIUM',
        label: 'res.cookie() call (check for missing httpOnly/secure)',
        pattern: /res\.cookie\s*\(/g
    },

    // ── SSRF ─────────────────────────────────────────────────────────────────
    {
        category: 'SSRF', id: 'SSRF-01', severity: 'HIGH',
        label: 'Python requests call with dynamic URL (SSRF risk)',
        // Matches requests.get/post/etc(variable) — NOT when URL is a string literal starting with http
        pattern: /requests\s*\.\s*(?:get|post|put|delete|patch|head|options)\s*\(\s*(?!["']https?:\/\/)[a-zA-Z_][a-zA-Z0-9_.[\]'"-]*/g
    },
    {
        category: 'SSRF', id: 'SSRF-02', severity: 'HIGH',
        label: 'Python urllib dynamic URL fetch (SSRF risk)',
        pattern: /urllib(?:\.request)?\s*\.\s*urlopen\s*\(\s*(?!["']https?:\/\/)[a-zA-Z_]/g
    },
    {
        category: 'SSRF', id: 'SSRF-03', severity: 'HIGH',
        label: 'Python aiohttp/httpx dynamic session request (SSRF risk)',
        pattern: /(?:session|client)\s*\.\s*(?:get|post|put|delete|patch)\s*\(\s*(?!["']https?:\/\/)[a-zA-Z_f]/g
    },
    {
        category: 'SSRF', id: 'SSRF-04', severity: 'MEDIUM',
        label: 'Node.js http/https request with dynamic host (SSRF risk)',
        pattern: /(?:http|https)\.request\s*\(\s*(?!["'])[a-zA-Z_]/g
    },
    {
        category: 'SSRF', id: 'SSRF-05', severity: 'MEDIUM',
        label: 'fetch() call with dynamic URL (SSRF risk)',
        pattern: /\bfetch\s*\(\s*(?!["']https?:\/\/)[a-zA-Z_][a-zA-Z0-9_.[\]'"`+]*/g
    },

    // ── NOSQL ─────────────────────────────────────────────────────────────────
    {
        category: 'NOSQL', id: 'NOSQL-01', severity: 'HIGH',
        label: 'MongoDB find/query with dynamic filter (NoSQL injection risk)',
        // Matches collection.find({, collection.find_one({, etc.
        pattern: /\.(?:find|find_one|find_many)\s*\(\s*\{/g
    },
    {
        category: 'NOSQL', id: 'NOSQL-02', severity: 'HIGH',
        label: 'MongoDB update operation with dynamic filter (NoSQL injection risk)',
        pattern: /\.(?:update_one|update_many|replace_one|find_one_and_update)\s*\(\s*\{/g
    },
    {
        category: 'NOSQL', id: 'NOSQL-03', severity: 'HIGH',
        label: 'MongoDB delete operation with dynamic filter (NoSQL injection risk)',
        pattern: /\.(?:delete_one|delete_many|find_one_and_delete|remove)\s*\(\s*\{/g
    },
    {
        category: 'NOSQL', id: 'NOSQL-04', severity: 'HIGH',
        label: 'MongoDB helper / wrapper DB call (NoSQL injection risk)',
        // Matches custom wrappers like mongoDB_actions.retrieve_*, mongo_actions.find_*
        pattern: /(?:mongoDB_actions|mongo_actions|db_actions|mongo)\.\s*(?:retrieve|find|get|fetch|query|update|delete|insert|aggregate)\w*\s*\(/g
    },
    {
        category: 'NOSQL', id: 'NOSQL-05', severity: 'HIGH',
        label: 'Elasticsearch dynamic search query (NoSQL injection risk)',
        pattern: /(?:es|elastic|client|elasticsearch)\s*\.\s*search\s*\(\s*(?:body|index|\{)/g
    },
    {
        category: 'NOSQL', id: 'NOSQL-06', severity: 'MEDIUM',
        label: 'MongoDB aggregate pipeline with dynamic stage',
        pattern: /\.aggregate\s*\(\s*\[/g
    },
    {
        category: 'NOSQL', id: 'NOSQL-07', severity: 'MEDIUM',
        label: 'Redis/Memcached key lookup with variable (NoSQL injection risk)',
        pattern: /(?:redis(?:Client|Conn|Store|Cache)?|memcache(?:d|Client)?|cacheClient|redisStore)\s*\.\s*(?:get|set|hget|hset|hmget|hmset|lpush|rpush|lrange)\s*\(\s*[a-zA-Z_]/g
    },
    {
        category: 'NOSQL', id: 'NOSQL-08', severity: 'HIGH',
        label: 'MongoDB $where / $regex operator with dynamic input (NoSQL injection)',
        pattern: /\$(?:where|regex|expr|function)\s*[:=]/g
    },
    {
        category: 'NOSQL', id: 'NOSQL-09', severity: 'HIGH',
        label: 'MongoDB insertOne/insertMany with req data (NoSQL injection risk)',
        pattern: /\.(?:insertOne|insertMany|save)\s*\(\s*(?:req\.|body\.|data\.)/g
    },
    {
        category: 'NOSQL', id: 'NOSQL-10', severity: 'HIGH',
        label: 'Mongoose Model.find/findOne with req.body (NoSQL injection risk)',
        pattern: /\.\s*(?:find|findOne|findById|findOneAndUpdate|findOneAndDelete)\s*\(\s*(?:req\.body|req\.query|req\.params)/g
    },
    {
        category: 'NOSQL', id: 'NOSQL-11', severity: 'MEDIUM',
        label: 'MongoDB collection reference with dynamic query',
        pattern: /db\s*\.\s*(?:collection|getCollection)\s*\(\s*["'][^"']{1,60}["']\s*\)\s*\.\s*(?:find|findOne|update|delete|insert|aggregate)/g
    },

    // ── SQLi (Python patterns) ────────────────────────────────────────────────
    {
        category: 'SQLI', id: 'SQLI-PY-01', severity: 'CRITICAL',
        label: 'Python string format/concat in SQL query (SQLi risk)',
        // cursor.execute("SELECT ... " + var) or cursor.execute("... %s" % var)
        pattern: /(?:cursor|db|conn|connection)\s*\.\s*execute\s*\(\s*["'][^"'\n]{0,100}(?:\+\s*[a-zA-Z_]|%\s*[a-zA-Z_(])/g
    },
    {
        category: 'SQLI', id: 'SQLI-PY-02', severity: 'CRITICAL',
        label: 'Python f-string interpolation in SQL query (SQLi risk)',
        pattern: /(?:cursor|db|conn|connection)\s*\.\s*execute\s*\(\s*f["'][^"'\n]{0,100}\{/g
    },

    // ── XSS (Python/template patterns) ────────────────────────────────────────
    {
        category: 'XSS', id: 'XSS-PY-01', severity: 'HIGH',
        label: 'Flask render_template_string with dynamic input (XSS/SSTI risk)',
        pattern: /render_template_string\s*\(\s*[a-zA-Z_]/g
    },
    {
        category: 'XSS', id: 'XSS-PY-02', severity: 'HIGH',
        label: 'Django mark_safe with variable (XSS risk)',
        pattern: /mark_safe\s*\(\s*[a-zA-Z_f]/g
    },
    {
        category: 'XSS', id: 'XSS-PY-03', severity: 'MEDIUM',
        label: 'Python f-string building HTML with dynamic content',
        pattern: /f["'].*<[a-zA-Z]+[^>]*>\{[^}]+\}/g
    },
    {
        category: 'XSS', id: 'XSS-PY-04', severity: 'MEDIUM',
        label: 'Python string format building HTML with user data',
        pattern: /["'].*<[a-zA-Z]+[^>]*>.*["']\s*%\s*[a-zA-Z_]/g
    }
];

// ── Helpers ───────────────────────────────────────────────────────────────────

function yieldToEventLoop() {
    return new Promise(resolve => setImmediate(resolve));
}

function* walkDir(dirPath) {
    let entries;
    try { entries = fs.readdirSync(dirPath, { withFileTypes: true }); }
    catch { return; }

    for (const entry of entries) {
        if (entry.isDirectory()) {
            if (entry.name.startsWith('.') || SKIP_DIRS.has(entry.name)) continue;
            yield* walkDir(path.join(dirPath, entry.name));
        } else if (entry.isFile()) {
            const ext  = path.extname(entry.name).toLowerCase();
            const base = entry.name.toLowerCase();
            if (SCAN_EXTENSIONS.has(ext) || base === '.env' || base.startsWith('.env.')) {
                yield path.join(dirPath, entry.name);
            }
        }
    }
}

function scanFile(filePath, rootPath) {
    let stat;
    try { stat = fs.statSync(filePath); } catch { return []; }
    if (stat.size > MAX_FILE_SIZE) return [];

    let content;
    try { content = fs.readFileSync(filePath, 'utf8'); }
    catch { return []; }  // binary or unreadable

    const relPath      = path.relative(rootPath, filePath).replace(/\\/g, '/');
    const lines        = content.split('\n');
    const findings     = [];
    const ruleHits     = {};
    const isTestFile   = /(?:test|spec|mock|fixture|__test__|__mock__)/.test(relPath);

    for (const rule of PATTERNS) {
        ruleHits[rule.id] = 0;
        // Create fresh regex per file (reset lastIndex)
        const regex = new RegExp(rule.pattern.source, rule.pattern.flags);
        let match;

        while ((match = regex.exec(content)) !== null) {
            if (ruleHits[rule.id] >= MAX_PER_RULE) break;

            const lineNum     = content.substring(0, match.index).split('\n').length;
            const lineContent = (lines[lineNum - 1] || '').trim();

            // Skip commented lines
            if (/^(?:\/\/|#|\*|\/\*)/.test(lineContent)) continue;
            // Skip test/mock files only for LOW severity — HIGH/CRITICAL always flagged
            // (test files can still have real credentials, SSRF, NoSQL injection risks)
            if (isTestFile && rule.severity === 'LOW') continue;

            findings.push({
                rule_id:      rule.id,
                category:     rule.category,
                label:        rule.label,
                severity:     rule.severity,
                file:         relPath,
                line:         lineNum,
                matched:      match[0].substring(0, 80),
                line_content: lineContent.substring(0, 120)
            });
            ruleHits[rule.id]++;
        }
    }

    return findings;
}

const SEV_RANK = { CRITICAL: 4, HIGH: 3, MEDIUM: 2, LOW: 1 };
function maxSeverity(findings) {
    return findings.reduce((best, f) =>
        (SEV_RANK[f.severity] || 0) > (SEV_RANK[best] || 0) ? f.severity : best
    , 'LOW');
}

// ── Main export (ASYNC — event-loop safe) ─────────────────────────────────────

/**
 * Scan directories for security issues in source files.
 * Async + yields to event loop every YIELD_EVERY files so SSE stays live.
 *
 * @param {string[]} repoPaths
 * @returns {Promise<object[]>}
 */
async function runStaticFileScan(repoPaths) {
    const results      = [];
    let   testId       = 0;
    let   filesScanned = 0;

    for (const rootPath of (repoPaths || [])) {
        const absRoot = path.resolve(rootPath);
        if (!fs.existsSync(absRoot)) continue;

        for (const filePath of walkDir(absRoot)) {
            if (filesScanned >= MAX_FILES_TOTAL) break;

            // Yield to event loop periodically — keeps SSE alive
            if (filesScanned % YIELD_EVERY === 0) {
                await yieldToEventLoop();
            }

            const findings = scanFile(filePath, absRoot);
            filesScanned++;

            if (findings.length === 0) continue;

            const byCategory = {};
            for (const f of findings) {
                (byCategory[f.category] = byCategory[f.category] || []).push(f);
            }

            for (const [category, catFindings] of Object.entries(byCategory)) {
                testId++;
                const detail = catFindings
                    .map(f => `[${f.rule_id}] ${f.label} — line ${f.line}: ${f.matched}`)
                    .join('\n');

                results.push({
                    testId,
                    method:          'STATIC',
                    route:           catFindings[0].file,
                    category,
                    result:          'FAIL',
                    severity:        maxSeverity(catFindings),
                    detail,
                    tags:            ['STATIC_SCAN'],
                    scan_type:       'static',
                    static_findings: catFindings
                });
            }
        }
    }

    return results;
}

/**
 * Detect if a folder looks like a structured API project.
 */
function isStructuredRepo(rootPath) {
    const absRoot = path.resolve(rootPath);
    const markers = [
        'package.json', 'requirements.txt', 'go.mod', 'pom.xml',
        'build.gradle', 'Gemfile', 'composer.json', 'Cargo.toml',
        'server.js', 'app.js', 'index.js', 'main.js',
        'app.py', 'main.py', 'manage.py', 'main.go'
    ];
    const routeDirs = ['routes', 'controllers', 'handlers', 'api', 'endpoints', 'src'];

    for (const f of markers) {
        if (fs.existsSync(path.join(absRoot, f))) return true;
    }
    try {
        const entries = fs.readdirSync(absRoot).map(e => e.toLowerCase());
        for (const dir of routeDirs) {
            if (entries.includes(dir)) return true;
        }
    } catch {}
    return false;
}

module.exports = { runStaticFileScan, isStructuredRepo };
