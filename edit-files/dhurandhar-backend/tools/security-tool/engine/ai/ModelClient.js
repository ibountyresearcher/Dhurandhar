'use strict';
/**
 * engine/ai/ModelClient.js
 * Local Ollama LLM client for Dhurandhar Security Tool.
 *
 * 3 capabilities:
 *   1. generatePayload()  — real request body when all rule-based sources fail
 *   2. triageFail()       — determine if FAIL is real vulnerability or false positive
 *   3. askAboutRepo()     — Q&A about scanned repository knowledge
 *
 * Requirements:
 *   - Ollama installed and running at localhost:11434
 *   - At least one model pulled (default: llama3)
 *   - ollama pull llama3   (one-time ~4.7GB download)
 *
 * Graceful degradation:
 *   If Ollama is not running → all methods return null → existing rule-based logic continues.
 *   Tool works 100% without Ollama — LLM is an enhancement, not a dependency.
 *
 * Config via environment variables:
 *   OLLAMA_HOST  = hostname (default: localhost)
 *   OLLAMA_PORT  = port     (default: 11434)
 *   OLLAMA_MODEL = model    (default: llama3)
 */

const http = require('http');
const fs   = require('fs');
const { securityDataPath } = require('../data-dir');

const OLLAMA_HOST  = process.env.OLLAMA_HOST  || 'localhost';
const OLLAMA_PORT  = parseInt(process.env.OLLAMA_PORT  || '11434', 10);
const OLLAMA_MODEL = process.env.OLLAMA_MODEL || 'llama3';
const TIMEOUT_MS   = 45000;  // 45s — LLM on CPU can be slow
const CHECK_TIMEOUT = 3000;  // 3s for availability check

// Training data file — grows automatically with every scan
// Future use: fine-tune llama3 on this data → Dhurandhar-Security model
const TRAINING_FILE = securityDataPath('training-data', 'scan_training_data.jsonl');

// Ensure training-data directory exists
try { fs.mkdirSync(securityDataPath('training-data'), { recursive: true }); } catch {}

class ModelClient {
    constructor() {
        this.model        = OLLAMA_MODEL;
        this._available   = null;  // null = unchecked, true/false after first ping
        this._modelReady  = null;  // null = unchecked
        // Pending records: endpointKey → { payload, context, timestamp }
        // Outcome is recorded later when HTTP response comes back
        this._pending = new Map();
    }

    // ── Availability ──────────────────────────────────────────────────────────

    /**
     * Check if Ollama is running and the model is available.
     * Result is cached for the lifetime of this instance.
     */
    async isAvailable() {
        if (this._available !== null) return this._available;
        try {
            const result = await this._get('/api/tags', CHECK_TIMEOUT);
            if (!result || !Array.isArray(result.models)) {
                this._available = false;
                return false;
            }
            // Check if our model is pulled
            const modelNames = result.models.map(m => m.name.split(':')[0]);
            this._modelReady = modelNames.includes(this.model.split(':')[0]);
            this._available  = true;
        } catch {
            this._available  = false;
            this._modelReady = false;
        }
        return this._available;
    }

    async getStatus() {
        const available = await this.isAvailable();
        return {
            available,
            model:       this.model,
            model_ready: this._modelReady,
            host:        `${OLLAMA_HOST}:${OLLAMA_PORT}`,
            message:     !available
                ? `Ollama not running at ${OLLAMA_HOST}:${OLLAMA_PORT} — rule-based mode active`
                : !this._modelReady
                    ? `Ollama running but model '${this.model}' not pulled — run: ollama pull ${this.model}`
                    : `Ready — ${this.model} active`
        };
    }

    // ── Feature 1: Payload Generation ────────────────────────────────────────

    /**
     * Generate a valid JSON request body for an endpoint.
     * Called when OpenAPI / Postman / memory / inference all return null.
     *
     * @param {object} endpoint      { method, path, path_params }
     * @param {object} repoContext   Optional: { validator, model_fields, test_data, payload }
     * @param {object} errorHints    Optional: 400/422 response body from previous attempt
     * @returns {object|null}
     */
    async generatePayload(endpoint, repoContext = null, errorHints = null) {
        if (!await this.isAvailable()) return null;
        if (!this._modelReady)         return null;

        const contextLines = [];

        if (repoContext) {
            if (repoContext.validator && Object.keys(repoContext.validator).length > 0) {
                contextLines.push(`Validation schema: ${JSON.stringify(repoContext.validator)}`);
            }
            if (repoContext.model_fields && repoContext.model_fields.length > 0) {
                contextLines.push(`Model fields: ${repoContext.model_fields.join(', ')}`);
            }
            if (repoContext.test_data && repoContext.test_data.length > 0) {
                contextLines.push(`Example from tests: ${JSON.stringify(repoContext.test_data[0])}`);
            }
            if (repoContext.payload && Object.keys(repoContext.payload).length > 0) {
                contextLines.push(`Known payload shape: ${JSON.stringify(repoContext.payload)}`);
            }
        }

        if (errorHints) {
            contextLines.push(`Previous 400/422 error: ${JSON.stringify(errorHints).slice(0, 300)}`);
        }

        const system = `You are an API testing assistant. Your job is to generate valid JSON request bodies for security testing.
STRICT RULES:
- Return ONLY a raw JSON object. No explanation. No markdown. No code blocks. No backticks.
- Use realistic test data: real email formats, valid phone numbers like +628123456789, proper strings.
- Never include: id, _id, created_at, updated_at, deleted_at, __v fields.
- If validation rules are given, follow them exactly.
- If a field needs a minimum length, meet it. If it needs uppercase+number in password, include them.
- Keep it simple: minimum required fields only.`;

        const user = `Generate valid JSON request body for:
${endpoint.method} ${endpoint.path}
${contextLines.length ? '\n' + contextLines.join('\n') : ''}

JSON only:`;

        try {
            const raw = await this._chat(system, user);
            if (!raw) return null;

            // Extract JSON — LLM may wrap in code blocks or add text
            const cleaned = raw
                .replace(/```json\s*/gi, '')
                .replace(/```\s*/gi, '')
                .trim();

            const jsonMatch = cleaned.match(/\{[\s\S]*\}/);
            if (!jsonMatch) return null;

            const parsed = JSON.parse(jsonMatch[0]);
            if (typeof parsed !== 'object' || Array.isArray(parsed)) return null;

            // Save to pending — outcome will be recorded when HTTP response arrives
            const epKey = `${endpoint.method} ${endpoint.path}`;
            this._pending.set(epKey, {
                endpoint_method:   endpoint.method,
                endpoint_path:     endpoint.path,
                context_given:     repoContext || null,
                error_hints:       errorHints  || null,
                payload_generated: parsed,
                generated_at:      new Date().toISOString()
            });

            return parsed;
        } catch {
            return null;
        }
    }

    // ── Training Data: Record outcome after HTTP response ─────────────────────

    /**
     * Called after HTTP request completes — pairs the generated payload with its outcome.
     * Appends one JSONL record to scan_training_data.jsonl.
     *
     * @param {string} endpointKey  "POST /register"
     * @param {number} status       HTTP response status code
     * @param {object} responseBody Actual response body (for context)
     */
    recordPayloadOutcome(endpointKey, status, responseBody = null) {
        const pending = this._pending.get(endpointKey);
        if (!pending) return; // not LLM-generated, skip
        this._pending.delete(endpointKey);

        // Determine if payload was "good" — got a real response (not 400/422/500)
        const success = status > 0 && status !== 400 && status !== 422 && status !== 500;

        const record = {
            // Input (what LLM was given)
            endpoint:          `${pending.endpoint_method} ${pending.endpoint_path}`,
            method:            pending.endpoint_method,
            path:              pending.endpoint_path,
            context_given:     pending.context_given,
            error_hints:       pending.error_hints,
            // Output (what LLM generated)
            payload_generated: pending.payload_generated,
            // Outcome (ground truth for training)
            response_status:   status,
            response_body:     responseBody
                ? JSON.stringify(responseBody).slice(0, 300)
                : null,
            success,
            label:             success ? 'good' : 'bad',
            // Metadata
            model:             this.model,
            generated_at:      pending.generated_at,
            outcome_at:        new Date().toISOString()
        };

        // Append to JSONL file (one record per line — easy to read for fine-tuning)
        try {
            fs.appendFileSync(TRAINING_FILE, JSON.stringify(record) + '\n', 'utf8');
        } catch { /* non-fatal */ }
    }

    /**
     * Get training data stats.
     * @returns {{ total: number, good: number, bad: number, file: string }}
     */
    getTrainingStats() {
        try {
            if (!fs.existsSync(TRAINING_FILE)) return { total: 0, good: 0, bad: 0, file: TRAINING_FILE };
            const lines = fs.readFileSync(TRAINING_FILE, 'utf8')
                .split('\n')
                .filter(l => l.trim());
            let good = 0, bad = 0;
            lines.forEach(l => {
                try {
                    const r = JSON.parse(l);
                    if (r.label === 'good') good++; else bad++;
                } catch {}
            });
            return { total: lines.length, good, bad, file: TRAINING_FILE };
        } catch {
            return { total: 0, good: 0, bad: 0, file: TRAINING_FILE };
        }
    }

    // ── Feature 2: FAIL Triage ────────────────────────────────────────────────

    /**
     * Analyze a FAIL result to determine real vulnerability vs false positive.
     *
     * @param {object} endpoint      { method, path }
     * @param {object} withAuthResp  { status, body, headers }
     * @param {object} noAuthResp    { status, body } | null
     * @returns {{ is_false_positive: boolean, confidence: number, reason: string } | null}
     */
    async triageFail(endpoint, withAuthResp, noAuthResp) {
        if (!await this.isAvailable()) return null;
        if (!this._modelReady)         return null;

        const system = `You are a strict security expert reviewing API test results.
Your job: determine if unauthenticated access to an endpoint is a REAL vulnerability or a FALSE POSITIVE.

FALSE POSITIVE only if: the endpoint is clearly public by design (health checks, ping, public docs, login page, static assets).
REAL VULNERABILITY if: unauthenticated request returns user data, PII (emails, phones, names), business data, lists, or any data that should be protected.

IMPORTANT: Be conservative — when in doubt, mark as REAL vulnerability (is_false_positive: false).
Emails, phone numbers, user lists, orders, payments = ALWAYS real vulnerability.

Return ONLY raw JSON: { "is_false_positive": true/false, "confidence": 0-100, "reason": "one line explanation" }
No markdown, no explanation outside JSON.`;

        const noAuthInfo = noAuthResp
            ? `Unauthenticated: status=${noAuthResp.status}, body=${JSON.stringify(noAuthResp.body)?.slice(0, 300)}`
            : 'Unauthenticated: not tested';

        const user = `Endpoint: ${endpoint.method} ${endpoint.path}
Authenticated response: status=${withAuthResp?.status}, body=${JSON.stringify(withAuthResp?.body)?.slice(0, 300)}
${noAuthInfo}

Is this a false positive? JSON only:`;

        try {
            const raw = await this._chat(system, user);
            if (!raw) return null;
            const cleaned = raw.replace(/```[\s\S]*?```/g, '').trim();
            const jsonMatch = cleaned.match(/\{[\s\S]*\}/);
            if (!jsonMatch) return null;
            const result = JSON.parse(jsonMatch[0]);
            // Validate shape
            if (typeof result.is_false_positive !== 'boolean') return null;
            return {
                is_false_positive: result.is_false_positive,
                confidence:        Math.min(100, Math.max(0, parseInt(result.confidence) || 50)),
                reason:            String(result.reason || '').slice(0, 200)
            };
        } catch {
            return null;
        }
    }

    // ── Feature 3: Repo Q&A ───────────────────────────────────────────────────

    /**
     * Answer a question about one or more scanned repositories.
     *
     * @param {object|object[]} knowledge  Single or array of repo knowledge objects
     * @param {string}          question   User's natural language question
     * @returns {string|null}
     */
    async askAboutRepo(knowledge, question) {
        if (!await this.isAvailable()) return null;
        if (!this._modelReady)         return null;

        const repos = Array.isArray(knowledge) ? knowledge : [knowledge];
        const context = repos.map(k => this._buildKnowledgeSummary(k)).join('\n\n---\n\n');

        const system = `You are an expert software architect and security engineer.
You have analyzed multiple repositories and have detailed knowledge about their:
- API endpoints, routes, and authentication patterns
- Request/response structures and payloads
- Validators, models, and business logic
- Security findings from test scans

Answer questions clearly and specifically. Reference actual endpoints when relevant.
Be concise but complete.`;

        const user = `Repository Knowledge:\n${context}\n\nQuestion: ${question}`;

        try {
            const answer = await this._chat(system, user, 800);
            return answer || null;
        } catch {
            return null;
        }
    }

    // ── Internal ──────────────────────────────────────────────────────────────

    _buildKnowledgeSummary(knowledge) {
        if (!knowledge) return 'No knowledge available';

        const lines = [];

        // Repo identity
        if (knowledge.repo_name) lines.push(`Repository: ${knowledge.repo_name}`);
        if (knowledge.root_path) lines.push(`Path: ${knowledge.root_path}`);
        if (knowledge.scanned_at) lines.push(`Last scanned: ${knowledge.scanned_at}`);

        // Stats
        if (knowledge.stats) {
            const s = knowledge.stats;
            lines.push(`Total endpoints: ${s.total_routes || 0}`);
            lines.push(`Auth required: ${s.auth_required_routes || 0} | Public: ${(s.total_routes || 0) - (s.auth_required_routes || 0)}`);
            if (s.methods) lines.push(`Methods: ${JSON.stringify(s.methods)}`);
            if (s.by_tag)  lines.push(`By tag: ${JSON.stringify(s.by_tag)}`);
        }

        // Endpoints (limit to 80 for context window)
        if (knowledge.routes && knowledge.routes.length > 0) {
            lines.push('\nEndpoints:');
            knowledge.routes.slice(0, 80).forEach(r => {
                const auth    = r.auth_required ? '[AUTH]' : '[PUBLIC]';
                const tags    = r.tags?.length ? ` (${r.tags.join(',')})` : '';
                const payload = r.payload && Object.keys(r.payload).length > 0
                    ? ` | body: ${JSON.stringify(r.payload).slice(0, 120)}`
                    : '';
                lines.push(`  ${r.method} ${r.route} ${auth}${tags}${payload}`);
            });
            if (knowledge.routes.length > 80) {
                lines.push(`  ... and ${knowledge.routes.length - 80} more endpoints`);
            }
        }

        // Architecture notes
        if (knowledge.architecture) {
            lines.push(`\nArchitecture: ${JSON.stringify(knowledge.architecture).slice(0, 300)}`);
        }

        return lines.join('\n');
    }

    async _chat(systemPrompt, userPrompt, maxTokens = 500) {
        const body = JSON.stringify({
            model:    this.model,
            messages: [
                { role: 'system', content: systemPrompt },
                { role: 'user',   content: userPrompt   }
            ],
            stream:  false,
            options: {
                temperature: 0.1,         // Low = deterministic, good for JSON output
                num_predict: maxTokens
            }
        });

        const result = await this._post('/api/chat', body, TIMEOUT_MS);
        if (!result) return null;

        // Ollama chat response format: { message: { role, content }, done: true }
        return result.message?.content || null;
    }

    _post(path, body, timeout) {
        return new Promise((resolve, reject) => {
            const req = http.request({
                hostname: OLLAMA_HOST,
                port:     OLLAMA_PORT,
                path,
                method:  'POST',
                headers: {
                    'Content-Type':   'application/json',
                    'Content-Length': Buffer.byteLength(body)
                },
                timeout
            }, res => {
                const chunks = [];
                res.on('data', c => chunks.push(c));
                res.on('end', () => {
                    try { resolve(JSON.parse(Buffer.concat(chunks).toString())); }
                    catch { resolve(null); }
                });
            });
            req.on('timeout', () => { req.destroy(); resolve(null); }); // resolve null — don't reject
            req.on('error',   ()  => resolve(null));
            req.write(body);
            req.end();
        });
    }

    _get(path, timeout) {
        return new Promise((resolve, reject) => {
            const req = http.request({
                hostname: OLLAMA_HOST,
                port:     OLLAMA_PORT,
                path,
                method:  'GET',
                timeout
            }, res => {
                const chunks = [];
                res.on('data', c => chunks.push(c));
                res.on('end', () => {
                    try { resolve(JSON.parse(Buffer.concat(chunks).toString())); }
                    catch { resolve(null); }
                });
            });
            req.on('timeout', () => { req.destroy(); resolve(null); });
            req.on('error',   ()  => resolve(null));
            req.end();
        });
    }
}

// Singleton — one client per server process
const instance = new ModelClient();
module.exports = { ModelClient, modelClient: instance };
