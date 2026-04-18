'use strict';
/**
 * strategy-manager.js
 * Maps scan execution mode → strategy object consumed by the learning engine.
 *
 * FAST     — heavy memory reuse, minimal fallback depth
 * MODERATE — balanced: memory + predefined logic
 * DEEP     — thorough exploration, full fallback chain
 *
 * Existing "SAFE" / "STANDARD" / "AGGRESSIVE" modes from V4 config are
 * mapped here without breaking backwards compatibility.
 */

const STRATEGIES = {
    FAST: {
        name:                   'FAST',
        inject_memory_ids:      true,   // pre-fill context from memory before resolution
        inject_memory_payload:  true,   // pre-fill profile.manual_template from memory
        max_id_fallback_depth:  3,      // stop at priority 3 (context store) if memory helps
        max_payload_fallback:   2,      // stop after memory/manual before going to inference
        skip_on_unresolved:     true,   // skip endpoint if params still unresolved
        retry_adaptive_payload: false,  // don't retry with adaptive payload
        description: 'Uses best known paths from memory. Fast, minimal exploration.'
    },
    MODERATE: {
        name:                   'MODERATE',
        inject_memory_ids:      true,
        inject_memory_payload:  true,
        max_id_fallback_depth:  5,      // go through heuristics too
        max_payload_fallback:   5,      // try response_inference
        skip_on_unresolved:     false,  // attempt with best guess
        retry_adaptive_payload: true,
        description: 'Balanced: memory first, falls back to predefined logic.'
    },
    DEEP: {
        name:                   'DEEP',
        inject_memory_ids:      true,
        inject_memory_payload:  true,
        max_id_fallback_depth:  6,      // full chain
        max_payload_fallback:   6,
        skip_on_unresolved:     false,
        retry_adaptive_payload: true,
        description: 'Full exploration: tries every resolution path before giving up.'
    }
};

/**
 * Resolve strategy from any mode string used in V4 scan config.
 * @param {string} mode - executionMode from scan config (SAFE, STANDARD, AGGRESSIVE, FAST, MODERATE, DEEP)
 * @returns {object} strategy
 */
function fromMode(mode) {
    if (!mode) return STRATEGIES.MODERATE;
    const upper = mode.toUpperCase();
    if (upper === 'FAST' || upper === 'SAFE')                      return STRATEGIES.FAST;
    if (upper === 'MODERATE' || upper === 'STANDARD')              return STRATEGIES.MODERATE;
    if (upper === 'DEEP' || upper === 'AGGRESSIVE' || upper === 'THOROUGH') return STRATEGIES.DEEP;
    return STRATEGIES.MODERATE;
}

module.exports = { STRATEGIES, fromMode };
