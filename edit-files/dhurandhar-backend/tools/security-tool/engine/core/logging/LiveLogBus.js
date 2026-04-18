'use strict';
/**
 * core/logging/LiveLogBus.js
 * Centralized structured log bus for Security Tool v5.
 *
 * Wraps the SSE push function with tag-aware, categorized logging.
 * All engine components use this bus — no direct push({ type:'engine_log'... }) calls needed.
 *
 * Supported tags:
 *   AI, ENGINE, MEMORY, DECISION, FALLBACK, SCAN, DISCOVERY,
 *   PAYLOAD, ID, REPORT, ERROR, MODE, SKIP, PARAM, ANALYSIS,
 *   RESOLUTION, LEARNING
 */

const VALID_TAGS = new Set([
    'AI', 'ENGINE', 'MEMORY', 'DECISION', 'FALLBACK', 'SCAN',
    'DISCOVERY', 'PAYLOAD', 'ID', 'REPORT', 'ERROR', 'MODE',
    'SKIP', 'PARAM', 'ANALYSIS', 'RESOLUTION', 'LEARNING',
    'CONTROLLER', 'VALIDATOR', 'MERGER', 'PHASE'
]);

class LiveLogBus {
    /**
     * @param {Function} push - SSE push function: push({ type, ... })
     */
    constructor(push) {
        this._push = push;
        this._logs = []; // in-memory log buffer for inspection
    }

    /**
     * Emit a structured engine_log SSE event.
     *
     * @param {string} tag   - log category (see VALID_TAGS above)
     * @param {string} msg   - log message
     * @param {object} [meta] - optional extra data attached to the event
     */
    log(tag, msg, meta) {
        const safeTag = VALID_TAGS.has(tag) ? tag : 'ENGINE';
        const entry = {
            type:    'engine_log',
            tag:     safeTag,
            message: String(msg),
            ts:      new Date().toISOString(),
            ...(meta ? { meta } : {})
        };
        this._logs.push(entry);
        try { this._push(entry); } catch { /* SSE send failure is non-fatal */ }
    }

    /** Convenience aliases for common tags */
    ai(msg, meta)         { this.log('AI',         msg, meta); }
    engine(msg, meta)     { this.log('ENGINE',      msg, meta); }
    memory(msg, meta)     { this.log('MEMORY',      msg, meta); }
    decision(msg, meta)   { this.log('DECISION',    msg, meta); }
    fallback(msg, meta)   { this.log('FALLBACK',    msg, meta); }
    scan(msg, meta)       { this.log('SCAN',        msg, meta); }
    discovery(msg, meta)  { this.log('DISCOVERY',   msg, meta); }
    payload(msg, meta)    { this.log('PAYLOAD',     msg, meta); }
    id(msg, meta)         { this.log('ID',          msg, meta); }
    report(msg, meta)     { this.log('REPORT',      msg, meta); }
    error(msg, meta)      { this.log('ERROR',       msg, meta); }
    mode(msg, meta)       { this.log('MODE',        msg, meta); }
    skip(msg, meta)       { this.log('SKIP',        msg, meta); }
    param(msg, meta)      { this.log('PARAM',       msg, meta); }
    analysis(msg, meta)   { this.log('ANALYSIS',    msg, meta); }
    resolution(msg, meta) { this.log('RESOLUTION',  msg, meta); }
    learning(msg, meta)   { this.log('LEARNING',    msg, meta); }

    /** Emit a phase_start SSE event */
    phaseStart(phase, msg) {
        this.log('PHASE', `[${phase}] ${msg}`);
        try { this._push({ type: 'phase_start', phase, message: msg }); } catch {}
    }

    /** Emit a phase_done SSE event */
    phaseDone(phase) {
        this.log('PHASE', `[${phase}] done`);
        try { this._push({ type: 'phase_done', phase }); } catch {}
    }

    /** Get all logs collected during this session */
    getLogs() { return [...this._logs]; }

    /** Flush logs and reset buffer */
    flush() {
        const copy = [...this._logs];
        this._logs = [];
        return copy;
    }
}

module.exports = { LiveLogBus };
