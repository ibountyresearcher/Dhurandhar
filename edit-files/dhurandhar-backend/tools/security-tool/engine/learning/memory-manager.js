'use strict';
/**
 * memory-manager.js
 * Persistent JSON-based learning memory for Security Tool v5.
 * All learned data (IDs, payloads, source reliability) survives restarts.
 *
 * Storage: app data/security-tool/learning/memory.json (atomic write — temp → rename)
 * Namespace: isolated to security-tool — no other Dhurandhar module touches this.
 */

const fs   = require('fs');
const { securityDataPath } = require('../data-dir');

const MEMORY_FILE = securityDataPath('learning', 'memory.json');
const TEMP_FILE   = MEMORY_FILE + '.tmp';

try { fs.mkdirSync(securityDataPath('learning'), { recursive: true }); } catch {}

const MAX_SUCCESSFUL_IDS      = 20;   // per param per endpoint
const MAX_FAILED_IDS          = 20;
const MAX_SUCCESSFUL_PAYLOADS = 5;    // per endpoint
const MAX_FAILED_PAYLOADS     = 10;
const MAX_ENDPOINTS           = 500;  // total endpoint entries in memory

// ── Bootstrap empty memory ─────────────────────────────────────────────────────
function emptyMemory() {
    return {
        version:     2,
        created_at:  new Date().toISOString(),
        updated_at:  new Date().toISOString(),
        total_scans: 0,
        endpoints:   {},
        global: {
            id_source_stats: {
                manual:         { ok: 0, fail: 0 },
                context_store:  { ok: 0, fail: 0 },
                memory:         { ok: 0, fail: 0 },
                response_extract:{ ok: 0, fail: 0 },
                heuristic:      { ok: 0, fail: 0 },
                static_fallback:{ ok: 0, fail: 0 }
            },
            payload_source_stats: {
                manual_template:  { ok: 0, fail: 0 },
                openapi:          { ok: 0, fail: 0 },
                postman:          { ok: 0, fail: 0 },
                har:              { ok: 0, fail: 0 },
                curl:             { ok: 0, fail: 0 },
                memory:           { ok: 0, fail: 0 },
                response_inference:{ ok: 0, fail: 0 },
                adaptive_learning: { ok: 0, fail: 0 }
            },
            mode_stats: {
                FAST:     { scans: 0, endpoints_resolved: 0, endpoints_skipped: 0 },
                MODERATE: { scans: 0, endpoints_resolved: 0, endpoints_skipped: 0 },
                DEEP:     { scans: 0, endpoints_resolved: 0, endpoints_skipped: 0 }
            }
        }
    };
}

// ── Empty endpoint slot ────────────────────────────────────────────────────────
function emptyEndpoint(key) {
    return {
        key,
        ids:      {},   // { paramName: { successful:[], failed:[], source_stats:{}, best_source:null, last_value:null, last_at:null } }
        payloads: {
            successful:   [],  // [{ body, source, status, at }]
            failed:       [],  // [{ body_fingerprint, source, status, at }]
            source_stats: {},
            best_source:  null
        },
        outcomes: {
            total:        0,
            got_response: 0,   // status > 0
            auth_ok:      0,   // 2xx with auth
            auth_rejected:0,   // 401/403 without auth (expected)
            last_at:      null
        }
    };
}

// ── MemoryManager class ────────────────────────────────────────────────────────
class MemoryManager {
    constructor() {
        this._mem  = null;
        this._dirty = false;
    }

    /** Load memory from disk (or create fresh). */
    load() {
        if (this._mem) return this;
        try {
            if (fs.existsSync(MEMORY_FILE)) {
                const raw = fs.readFileSync(MEMORY_FILE, 'utf8');
                const parsed = JSON.parse(raw);
                // Version migration: if old format, reset
                if (!parsed.version || parsed.version < 2) {
                    this._mem = emptyMemory();
                } else {
                    this._mem = parsed;
                }
            } else {
                this._mem = emptyMemory();
            }
        } catch {
            this._mem = emptyMemory();
        }
        return this;
    }

    /** Atomic write to disk. */
    save() {
        if (!this._mem || !this._dirty) return;
        try {
            this._mem.updated_at = new Date().toISOString();
            const json = JSON.stringify(this._mem, null, 2);
            fs.writeFileSync(TEMP_FILE, json, 'utf8');
            fs.renameSync(TEMP_FILE, MEMORY_FILE);
            this._dirty = false;
        } catch (e) {
            // Non-fatal — log to stderr but don't crash scan
            process.stderr.write('[Learning] Memory save failed: ' + e.message + '\n');
        }
    }

    /** Full memory export (for API endpoint). */
    export() {
        this.load();
        return JSON.parse(JSON.stringify(this._mem));
    }

    /** Clear all memory. */
    clear() {
        this._mem   = emptyMemory();
        this._dirty = true;
        this.save();
    }

    /** Summary stats for API. */
    summary() {
        this.load();
        const m = this._mem;
        return {
            version:          m.version,
            created_at:       m.created_at,
            updated_at:       m.updated_at,
            total_scans:      m.total_scans,
            endpoints_learned: Object.keys(m.endpoints).length,
            global:           m.global
        };
    }

    /** Increment total scans counter. */
    incrementScans() {
        this.load();
        this._mem.total_scans++;
        this._dirty = true;
    }

    /** Update mode stats. */
    recordModeRun(mode, resolvedCount, skippedCount) {
        this.load();
        const ms = this._mem.global.mode_stats;
        if (!ms[mode]) ms[mode] = { scans: 0, endpoints_resolved: 0, endpoints_skipped: 0 };
        ms[mode].scans++;
        ms[mode].endpoints_resolved += resolvedCount;
        ms[mode].endpoints_skipped  += skippedCount;
        this._dirty = true;
    }

    // ── ID memory ──────────────────────────────────────────────────────────────

    /** Get the best known ID for a param on an endpoint. Returns null if none. */
    getBestId(endpointKey, param) {
        this.load();
        const ep = this._mem.endpoints[endpointKey];
        if (!ep || !ep.ids[param]) return null;
        const ids = ep.ids[param];
        // Return last successful value
        if (ids.successful && ids.successful.length > 0) return ids.successful[ids.successful.length - 1];
        return null;
    }

    /** Get all successful IDs for a param on an endpoint. */
    getSuccessfulIds(endpointKey, param) {
        this.load();
        const ep = this._mem.endpoints[endpointKey];
        if (!ep || !ep.ids[param]) return [];
        return [...(ep.ids[param].successful || [])];
    }

    /** Get the best source for ID resolution for a param. */
    getBestIdSource(endpointKey, param) {
        this.load();
        const ep = this._mem.endpoints[endpointKey];
        if (!ep || !ep.ids[param]) return null;
        return ep.ids[param].best_source || null;
    }

    /** Record a successful ID resolution. */
    recordIdSuccess(endpointKey, param, value, source) {
        this.load();
        const ep = this._ensureEndpoint(endpointKey);
        if (!ep.ids[param]) ep.ids[param] = { successful: [], failed: [], source_stats: {}, best_source: null, last_value: null, last_at: null };
        const ids = ep.ids[param];

        // Add to successful (avoid dupes, cap at MAX)
        if (!ids.successful.includes(value)) {
            ids.successful.push(value);
            if (ids.successful.length > MAX_SUCCESSFUL_IDS) ids.successful.shift();
        }
        // Remove from failed if present
        ids.failed = ids.failed.filter(v => v !== value);

        // Update source stats
        ids.source_stats[source] = ids.source_stats[source] || { ok: 0, fail: 0 };
        ids.source_stats[source].ok++;
        ids.best_source = this._bestSource(ids.source_stats);
        ids.last_value  = value;
        ids.last_at     = new Date().toISOString();

        // Global stats
        this._incGlobal('id_source_stats', source, 'ok');
        this._dirty = true;
    }

    /** Record a failed ID resolution. */
    recordIdFailure(endpointKey, param, value, source) {
        this.load();
        const ep = this._ensureEndpoint(endpointKey);
        if (!ep.ids[param]) ep.ids[param] = { successful: [], failed: [], source_stats: {}, best_source: null, last_value: null, last_at: null };
        const ids = ep.ids[param];

        if (value && !ids.failed.includes(String(value))) {
            ids.failed.push(String(value));
            if (ids.failed.length > MAX_FAILED_IDS) ids.failed.shift();
        }

        ids.source_stats[source] = ids.source_stats[source] || { ok: 0, fail: 0 };
        ids.source_stats[source].fail++;
        this._incGlobal('id_source_stats', source, 'fail');
        this._dirty = true;
    }

    // ── Payload memory ─────────────────────────────────────────────────────────

    /** Get best known payload for endpoint. Returns { body, source } or null. */
    getBestPayload(endpointKey) {
        this.load();
        const ep = this._mem.endpoints[endpointKey];
        if (!ep || !ep.payloads.successful.length) return null;
        // Return most recent successful payload
        const last = ep.payloads.successful[ep.payloads.successful.length - 1];
        return { body: last.body, source: 'memory' };
    }

    /** Get best payload source for an endpoint. */
    getBestPayloadSource(endpointKey) {
        this.load();
        const ep = this._mem.endpoints[endpointKey];
        if (!ep) return null;
        return ep.payloads.best_source || null;
    }

    /** Record a successful payload. */
    recordPayloadSuccess(endpointKey, body, source, status) {
        this.load();
        const ep = this._ensureEndpoint(endpointKey);
        const payloads = ep.payloads;

        // Avoid storing null bodies
        if (body === null || body === undefined) return;

        const entry = { body, source, status, at: new Date().toISOString() };

        // Dedupe by JSON fingerprint
        const fp = JSON.stringify(body);
        const exists = payloads.successful.some(p => JSON.stringify(p.body) === fp);
        if (!exists) {
            payloads.successful.push(entry);
            if (payloads.successful.length > MAX_SUCCESSFUL_PAYLOADS) payloads.successful.shift();
        }

        payloads.source_stats[source] = payloads.source_stats[source] || { ok: 0, fail: 0 };
        payloads.source_stats[source].ok++;
        payloads.best_source = this._bestSource(payloads.source_stats);
        this._incGlobal('payload_source_stats', source, 'ok');
        this._dirty = true;
    }

    /** Record a failed payload. */
    recordPayloadFailure(endpointKey, body, source, status) {
        this.load();
        const ep = this._ensureEndpoint(endpointKey);
        const payloads = ep.payloads;

        payloads.failed.push({ body_fingerprint: JSON.stringify(body).slice(0, 200), source, status, at: new Date().toISOString() });
        if (payloads.failed.length > MAX_FAILED_PAYLOADS) payloads.failed.shift();

        payloads.source_stats[source] = payloads.source_stats[source] || { ok: 0, fail: 0 };
        payloads.source_stats[source].fail++;
        this._incGlobal('payload_source_stats', source, 'fail');
        this._dirty = true;
    }

    // ── Validation error memory (powers adaptive_learning across scans) ───────

    /** Store validation error body for an endpoint (from 400/422 responses). */
    recordValidationErrors(endpointKey, errors) {
        if (!errors) return;
        this.load();
        const ep = this._ensureEndpoint(endpointKey);
        ep.last_validation_errors = {
            body: typeof errors === 'object' ? errors : String(errors),
            at:   new Date().toISOString()
        };
        this._dirty = true;
    }

    /** Get stored validation errors for an endpoint, or null. */
    getValidationErrors(endpointKey) {
        this.load();
        const ep = this._mem.endpoints[endpointKey];
        return ep?.last_validation_errors?.body || null;
    }

    // ── Outcome tracking ───────────────────────────────────────────────────────

    recordOutcome(endpointKey, { got_response, auth_ok, auth_rejected }) {
        this.load();
        const ep = this._ensureEndpoint(endpointKey);
        ep.outcomes.total++;
        if (got_response)   ep.outcomes.got_response++;
        if (auth_ok)        ep.outcomes.auth_ok++;
        if (auth_rejected)  ep.outcomes.auth_rejected++;
        ep.outcomes.last_at = new Date().toISOString();
        this._dirty = true;
    }

    // ── Internals ──────────────────────────────────────────────────────────────

    _ensureEndpoint(key) {
        if (!this._mem.endpoints[key]) {
            // Evict oldest if at capacity
            const keys = Object.keys(this._mem.endpoints);
            if (keys.length >= MAX_ENDPOINTS) {
                // Remove the endpoint with oldest last_at
                let oldest = keys[0];
                for (const k of keys) {
                    const a = this._mem.endpoints[k].outcomes.last_at;
                    const b = this._mem.endpoints[oldest].outcomes.last_at;
                    if (!a || (b && a < b)) oldest = k;
                }
                delete this._mem.endpoints[oldest];
            }
            this._mem.endpoints[key] = emptyEndpoint(key);
        }
        return this._mem.endpoints[key];
    }

    /** Return the source with highest ok/(ok+fail) ratio (min 1 attempt). */
    _bestSource(stats) {
        let best = null, bestScore = -1;
        for (const [src, s] of Object.entries(stats)) {
            const total = s.ok + s.fail;
            if (total === 0) continue;
            const score = s.ok / total;
            if (score > bestScore) { bestScore = score; best = src; }
        }
        return best;
    }

    _incGlobal(category, key, field) {
        const g = this._mem.global[category];
        if (!g) return;
        if (!g[key]) g[key] = { ok: 0, fail: 0 };
        g[key][field]++;
    }
}

// Singleton instance
const instance = new MemoryManager();
module.exports = { MemoryManager, memory: instance };
