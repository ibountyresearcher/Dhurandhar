'use strict';
/**
 * core/learning/LearningContextStore.js
 * Structured, persistent self-learning memory for Security Tool v5.
 *
 * Storage: app data/security-tool/learning/learning_context.json
 *
 * This is the canonical memory format used by the Core Controller.
 * It wraps the existing memory-manager (memory.json) for backward compatibility
 * while exposing the clean v5 API surface specified in the architecture.
 *
 * Persists across restarts. Survives corruption via safe recovery.
 *
 * Structure:
 * {
 *   "version": "2.0",
 *   "endpoints": {
 *     "GET /users/:id": {
 *       "successful_ids": ["123", "456"],
 *       "failed_ids": ["0", "999"],
 *       "successful_payloads": [{ body, source, status, at }],
 *       "failed_payload_patterns": [{ fingerprint, status, at }],
 *       "preferred_strategy": "FAST",
 *       "last_success_source": "RESOLVED_FROM_GET",
 *       "last_verified_at": "2025-...",
 *       "endpoint_notes": []
 *     }
 *   },
 *   "strategy_success_map": { "FAST": { ok:0, fail:0 }, "MODERATE": {...} },
 *   "global_stats": {
 *     "total_scans": 0,
 *     "total_successes": 0,
 *     "total_failures": 0,
 *     "last_updated_at": ""
 *   }
 * }
 */

const fs   = require('fs');
const { securityDataPath } = require('../../data-dir');

const STORE_FILE = securityDataPath('learning', 'learning_context.json');
const TEMP_FILE  = STORE_FILE + '.tmp';

try { fs.mkdirSync(securityDataPath('learning'), { recursive: true }); } catch {}

const MAX_IDS_PER_PARAM     = 30;
const MAX_PAYLOADS          = 5;
const MAX_FAILED_PATTERNS   = 20;
const MAX_ENDPOINTS         = 1000;
const MAX_NOTES_PER_EP      = 10;
const MAX_LEARNED_PATTERNS  = 500;

// ── Bootstrap ──────────────────────────────────────────────────────────────────

function emptyStore() {
    return {
        version: '2.0',
        created_at: new Date().toISOString(),
        updated_at: new Date().toISOString(),
        endpoints: {},
        learned_patterns: {},
        learning_insights: [],
        strategy_success_map: {
            FAST:     { ok: 0, fail: 0 },
            MODERATE: { ok: 0, fail: 0 },
            DEEP:     { ok: 0, fail: 0 }
        },
        global_stats: {
            total_scans:     0,
            total_successes: 0,
            total_failures:  0,
            last_updated_at: new Date().toISOString()
        }
    };
}

function emptyEndpoint(key) {
    return {
        key,
        successful_ids:          [],   // flat array of successful ID values
        failed_ids:              [],   // flat array of failed ID values
        successful_payloads:     [],   // [{ body, source, status, at }]
        failed_payload_patterns: [],   // [{ fingerprint, status, at }]
        preferred_strategy:      null, // FAST | MODERATE | DEEP
        last_success_source:     null, // RESOLVED_FROM_GET | POST | etc.
        last_verified_at:        null,
        scan_count:              0,
        success_count:           0,
        failure_count:           0,
        endpoint_notes:          []    // free-text notes from engine
    };
}

// ── LearningContextStore class ─────────────────────────────────────────────────

class LearningContextStore {
    constructor() {
        this._store  = null;
        this._dirty  = false;
    }

    /** Load from disk (or create clean store). Safe against corruption. */
    load() {
        if (this._store) return this;
        try {
            if (fs.existsSync(STORE_FILE)) {
                const raw = fs.readFileSync(STORE_FILE, 'utf8');
                const parsed = JSON.parse(raw);
                if (!parsed.version || parseFloat(parsed.version) < 2.0) {
                    this._store = emptyStore(); // migrate old versions
                } else {
                    this._store = parsed;
                    this._store.endpoints = this._store.endpoints || {};
                    this._store.learned_patterns = this._store.learned_patterns || {};
                    this._store.learning_insights = this._store.learning_insights || [];
                    this._store.strategy_success_map = this._store.strategy_success_map || emptyStore().strategy_success_map;
                    this._store.global_stats = this._store.global_stats || emptyStore().global_stats;
                }
            } else {
                this._store = emptyStore();
            }
        } catch {
            // Corruption recovery — rebuild clean
            this._store = emptyStore();
            this._dirty = true;
        }
        return this;
    }

    /** Atomic write to disk. */
    save() {
        if (!this._dirty) return;
        try {
            this._store.updated_at = new Date().toISOString();
            this._store.global_stats.last_updated_at = new Date().toISOString();
            const json = JSON.stringify(this._store, null, 2);
            fs.writeFileSync(TEMP_FILE, json, 'utf8');
            fs.renameSync(TEMP_FILE, STORE_FILE);
            this._dirty = false;
        } catch (e) {
            process.stderr.write('[LearningContextStore] Save failed: ' + e.message + '\n');
        }
    }

    /** Clear all learning data. */
    clear() {
        this._store = emptyStore();
        this._dirty = true;
        this.save();
    }

    /** Export full store for API. */
    export() {
        this.load();
        return JSON.parse(JSON.stringify(this._store));
    }

    /** Summary stats for API/UI. */
    summary() {
        this.load();
        const s = this._store;
        return {
            version:          s.version,
            created_at:       s.created_at,
            updated_at:       s.updated_at,
            endpoints_seen:   Object.keys(s.endpoints).length,
            successful_endpoints: Object.values(s.endpoints).filter(e => e.success_count > 0).length,
            total_scans:      s.global_stats.total_scans,
            total_successes:  s.global_stats.total_successes,
            total_failures:   s.global_stats.total_failures,
            strategy_map:     s.strategy_success_map
            ,learned_patterns: Object.keys(s.learned_patterns || {}).length
        };
    }

    // ── Learned security patterns ─────────────────────────────────────────────

    importLearnedPatterns(patterns, sourceMeta = {}) {
        this.load();
        const accepted = [];
        const rejected = [];
        const incoming = Array.isArray(patterns) ? patterns : [];

        incoming.forEach(pattern => {
            const normalized = normalizeLearnedPattern(pattern, sourceMeta);
            if (!normalized.ok) {
                rejected.push({ reason: normalized.reason, name: pattern && pattern.name });
                return;
            }

            const p = normalized.pattern;
            const existing = this._store.learned_patterns[p.id];
            if (existing) {
                existing.updated_at = new Date().toISOString();
                existing.confidence = Math.max(existing.confidence || 0, p.confidence || 0);
                existing.priority = Math.max(existing.priority || 1, p.priority || 1);
                existing.evidence = uniqueLimited([...(existing.evidence || []), ...(p.evidence || [])], 8);
                existing.payload_hints = uniqueLimited([...(existing.payload_hints || []), ...(p.payload_hints || [])], 20);
                existing.endpoint_hints = uniqueLimited([...(existing.endpoint_hints || []), ...(p.endpoint_hints || [])], 20);
                existing.sources = uniqueLimited([...(existing.sources || []), ...(p.sources || [])], 8);
                accepted.push({ id: p.id, action: 'updated', category: p.category, name: p.name });
            } else {
                this._store.learned_patterns[p.id] = p;
                accepted.push({ id: p.id, action: 'created', category: p.category, name: p.name });
            }
        });

        this._evictLearnedPatterns();
        if (accepted.length || rejected.length) {
            this._store.learning_insights = this._store.learning_insights || [];
            this._store.learning_insights.unshift({
                at: new Date().toISOString(),
                type: 'AI_OUTPUT_READER_IMPORT',
                source: sourceMeta,
                accepted: accepted.length,
                rejected: rejected.length
            });
            this._store.learning_insights = this._store.learning_insights.slice(0, 50);
            this._dirty = true;
        }
        return { accepted, rejected, total: incoming.length };
    }

    getLearnedPatterns(filters = {}) {
        this.load();
        let patterns = Object.values(this._store.learned_patterns || {});
        if (filters.category) {
            const cat = String(filters.category).toUpperCase();
            patterns = patterns.filter(p => p.category === cat);
        }
        if (filters.minConfidence !== undefined) {
            const min = Number(filters.minConfidence);
            patterns = patterns.filter(p => Number(p.confidence || 0) >= min);
        }
        return patterns
            .filter(p => p.enabled !== false)
            .sort((a, b) => ((b.priority || 1) * (b.confidence || 0)) - ((a.priority || 1) * (a.confidence || 0)));
    }

    recordLearnedPatternOutcome(patternId, result, meta = {}) {
        this.load();
        const p = this._store.learned_patterns?.[patternId];
        if (!p) return;
        p.stats = p.stats || { runs: 0, pass: 0, fail: 0, na: 0, last_result: null, last_seen_at: null };
        p.stats.runs++;
        const r = String(result || '').toUpperCase();
        if (r === 'FAIL') {
            p.stats.fail++;
            p.priority = Math.min(10, Number(p.priority || 1) + 0.35);
        } else if (r === 'PASS') {
            p.stats.pass++;
            p.priority = Math.max(1, Number(p.priority || 1) + 0.05);
        } else {
            p.stats.na++;
            p.priority = Math.max(1, Number(p.priority || 1) - 0.02);
        }
        p.stats.last_result = r;
        p.stats.last_seen_at = new Date().toISOString();
        p.stats.last_route = meta.route || p.stats.last_route || null;
        p.updated_at = new Date().toISOString();
        this._dirty = true;
    }

    // ── Scan lifecycle ──────────────────────────────────────────────────────────

    incrementScans() {
        this.load();
        this._store.global_stats.total_scans++;
        this._dirty = true;
    }

    recordStrategyRun(mode, resolvedCount, skippedCount) {
        this.load();
        const m = (mode || 'MODERATE').toUpperCase();
        if (!this._store.strategy_success_map[m]) {
            this._store.strategy_success_map[m] = { ok: 0, fail: 0 };
        }
        this._store.strategy_success_map[m].ok   += resolvedCount;
        this._store.strategy_success_map[m].fail  += skippedCount;
        this._dirty = true;
    }

    // ── ID memory ───────────────────────────────────────────────────────────────

    /**
     * Get the best known successful ID for an endpoint.
     * Prefers most recently successful value.
     * @param {string} endpointKey - e.g. "GET /users/:id"
     * @returns {string|null}
     */
    getBestId(endpointKey) {
        this.load();
        const ep = this._store.endpoints[endpointKey];
        if (!ep || ep.successful_ids.length === 0) return null;
        return ep.successful_ids[ep.successful_ids.length - 1];
    }

    /** Get all successful IDs for an endpoint. */
    getSuccessfulIds(endpointKey) {
        this.load();
        return [...((this._store.endpoints[endpointKey] || {}).successful_ids || [])];
    }

    /** Check if an ID is known to have failed for an endpoint. */
    isFailedId(endpointKey, value) {
        this.load();
        const ep = this._store.endpoints[endpointKey];
        return ep ? ep.failed_ids.includes(String(value)) : false;
    }

    /** Record a successful ID resolution for an endpoint. */
    recordIdSuccess(endpointKey, value, source) {
        this.load();
        const ep = this._ensureEndpoint(endpointKey);
        const val = String(value);

        if (!ep.successful_ids.includes(val)) {
            ep.successful_ids.push(val);
            if (ep.successful_ids.length > MAX_IDS_PER_PARAM) ep.successful_ids.shift();
        }
        ep.failed_ids  = ep.failed_ids.filter(v => v !== val); // remove from failed
        ep.last_success_source = source || ep.last_success_source;
        ep.last_verified_at    = new Date().toISOString();
        ep.success_count++;
        this._store.global_stats.total_successes++;
        this._dirty = true;
    }

    /** Record a failed ID. */
    recordIdFailure(endpointKey, value) {
        this.load();
        const ep  = this._ensureEndpoint(endpointKey);
        const val = value ? String(value) : null;
        if (val && !ep.failed_ids.includes(val)) {
            ep.failed_ids.push(val);
            if (ep.failed_ids.length > MAX_IDS_PER_PARAM) ep.failed_ids.shift();
        }
        ep.failure_count++;
        this._store.global_stats.total_failures++;
        this._dirty = true;
    }

    // ── Payload memory ──────────────────────────────────────────────────────────

    /** Get best known successful payload for an endpoint. */
    getBestPayload(endpointKey) {
        this.load();
        const ep = this._store.endpoints[endpointKey];
        if (!ep || ep.successful_payloads.length === 0) return null;
        return ep.successful_payloads[ep.successful_payloads.length - 1];
    }

    /** Record a successful payload. */
    recordPayloadSuccess(endpointKey, body, source, status) {
        this.load();
        if (body === null || body === undefined) return;
        const ep = this._ensureEndpoint(endpointKey);
        const fp = JSON.stringify(body);
        if (!ep.successful_payloads.some(p => JSON.stringify(p.body) === fp)) {
            ep.successful_payloads.push({ body, source, status, at: new Date().toISOString() });
            if (ep.successful_payloads.length > MAX_PAYLOADS) ep.successful_payloads.shift();
        }
        this._dirty = true;
    }

    /** Record a failed payload pattern. */
    recordPayloadFailure(endpointKey, body, source, status) {
        this.load();
        const ep = this._ensureEndpoint(endpointKey);
        ep.failed_payload_patterns.push({
            fingerprint: JSON.stringify(body).slice(0, 200),
            source, status,
            at: new Date().toISOString()
        });
        if (ep.failed_payload_patterns.length > MAX_FAILED_PATTERNS) ep.failed_payload_patterns.shift();
        this._dirty = true;
    }

    // ── Strategy preference ─────────────────────────────────────────────────────

    /** Record which strategy produced a successful scan for this endpoint. */
    recordStrategySuccess(endpointKey, strategyName) {
        this.load();
        const ep = this._ensureEndpoint(endpointKey);
        ep.preferred_strategy = strategyName;
        this._dirty = true;
    }

    /** Get preferred strategy for an endpoint. */
    getPreferredStrategy(endpointKey) {
        this.load();
        return (this._store.endpoints[endpointKey] || {}).preferred_strategy || null;
    }

    // ── Endpoint notes ──────────────────────────────────────────────────────────

    addNote(endpointKey, note) {
        this.load();
        const ep = this._ensureEndpoint(endpointKey);
        ep.endpoint_notes.push({ note, at: new Date().toISOString() });
        if (ep.endpoint_notes.length > MAX_NOTES_PER_EP) ep.endpoint_notes.shift();
        this._dirty = true;
    }

    // ── Endpoint-level outcome ──────────────────────────────────────────────────

    recordEndpointOutcome(endpointKey, { success, strategyName }) {
        this.load();
        const ep = this._ensureEndpoint(endpointKey);
        ep.scan_count++;
        if (success) {
            ep.success_count++;
            if (strategyName) ep.preferred_strategy = strategyName;
        } else {
            ep.failure_count++;
        }
        this._dirty = true;
    }

    // ── Internals ───────────────────────────────────────────────────────────────

    _ensureEndpoint(key) {
        if (!this._store.endpoints[key]) {
            const keys = Object.keys(this._store.endpoints);
            if (keys.length >= MAX_ENDPOINTS) {
                // Evict oldest (by last_verified_at or scan_count)
                let oldest = keys[0];
                for (const k of keys) {
                    const a = this._store.endpoints[k].last_verified_at || '0';
                    const b = this._store.endpoints[oldest].last_verified_at || '0';
                    if (a < b) oldest = k;
                }
                delete this._store.endpoints[oldest];
            }
            this._store.endpoints[key] = emptyEndpoint(key);
        }
        return this._store.endpoints[key];
    }

    _evictLearnedPatterns() {
        const map = this._store.learned_patterns || {};
        const keys = Object.keys(map);
        if (keys.length <= MAX_LEARNED_PATTERNS) return;
        keys
            .sort((a, b) => {
                const pa = map[a], pb = map[b];
                const sa = (pa.priority || 1) * (pa.confidence || 0);
                const sb = (pb.priority || 1) * (pb.confidence || 0);
                return sa - sb;
            })
            .slice(0, keys.length - MAX_LEARNED_PATTERNS)
            .forEach(k => delete map[k]);
    }
}

function normalizeLearnedPattern(input, sourceMeta) {
    if (!input || typeof input !== 'object') return { ok: false, reason: 'invalid_pattern' };
    const category = String(input.category || '').trim().toUpperCase();
    const name = String(input.name || input.vulnerability_name || '').trim().slice(0, 140);
    const attack = String(input.attack_pattern || input.pattern || '').trim().slice(0, 500);
    const confidence = Number(input.confidence || 0);
    if (!category || !name || !attack) return { ok: false, reason: 'missing_required_fields' };
    if (!Number.isFinite(confidence) || confidence < 0.55) return { ok: false, reason: 'low_confidence' };

    const id = input.id || stableId([category, name, attack, (input.source_file || sourceMeta.name || '')].join('|'));
    return {
        ok: true,
        pattern: {
            id,
            source: 'LEARNED_PATTERN',
            category,
            name,
            attack_pattern: attack,
            exploitation_flow: toStringArray(input.exploitation_flow).slice(0, 12),
            testing_strategy: String(input.testing_strategy || '').slice(0, 500),
            target_behavior: String(input.target_behavior || '').slice(0, 500),
            payload_hints: uniqueLimited(toStringArray(input.payload_hints), 20),
            endpoint_hints: uniqueLimited(toStringArray(input.endpoint_hints), 20),
            evidence: uniqueLimited(toStringArray(input.evidence), 8),
            confidence,
            priority: Number(input.priority || Math.max(1, Math.round(confidence * 5))),
            enabled: input.enabled !== false,
            created_at: input.created_at || new Date().toISOString(),
            updated_at: new Date().toISOString(),
            sources: uniqueLimited([input.source_file, sourceMeta.name, sourceMeta.path].filter(Boolean), 8),
            stats: input.stats || { runs: 0, pass: 0, fail: 0, na: 0, last_result: null, last_seen_at: null }
        }
    };
}

function toStringArray(v) {
    if (Array.isArray(v)) return v.map(x => String(x || '').trim()).filter(Boolean);
    if (v === undefined || v === null) return [];
    return [String(v).trim()].filter(Boolean);
}

function uniqueLimited(arr, limit) {
    return [...new Set((arr || []).map(x => String(x || '').trim()).filter(Boolean))].slice(0, limit);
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

// Singleton
const instance = new LearningContextStore();
module.exports = { LearningContextStore, store: instance };
