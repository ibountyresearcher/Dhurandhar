'use strict';
/**
 * core/ai/AIConfigNormalizer.js
 * Normalizes and validates the AI-parsed config before it reaches the Core Controller.
 * Ensures no AI config can override safety-critical constraints.
 */

'use strict';

const { ALL_CATEGORIES } = require('./AIInstructionParser');
const VALID_MODES   = ['FAST', 'MODERATE', 'DEEP', 'SAFE', 'STANDARD', 'AGGRESSIVE'];
const VALID_FORMATS = ['DEFAULT', 'JIRA', 'CSV', 'MARKDOWN', 'JSON'];
const VALID_FILTERS = ['ALL', 'FAILED_ONLY', 'PASSED_ONLY'];

/**
 * Normalize raw AI-parsed config into a clean, validated object.
 * Unknown or invalid values are reset to safe defaults.
 *
 * @param {object} raw - from AIInstructionParser.parse().config
 * @returns {object} normalized config
 */
function normalize(raw) {
    if (!raw || typeof raw !== 'object') return safeDefaults();
    const out = safeDefaults();

    // categories — must be subset of known categories
    if (Array.isArray(raw.categories) && raw.categories.length > 0) {
        const valid = raw.categories.filter(c => ALL_CATEGORIES.includes(c));
        if (valid.length > 0) out.categories = valid;
    }

    // execution_mode
    if (raw.execution_mode && VALID_MODES.includes(raw.execution_mode.toUpperCase())) {
        out.execution_mode = raw.execution_mode.toUpperCase();
    }

    // booleans — strict type check
    if (typeof raw.use_memory_first    === 'boolean') out.use_memory_first    = raw.use_memory_first;
    if (typeof raw.allow_post_fallback === 'boolean') out.allow_post_fallback = raw.allow_post_fallback;
    if (typeof raw.allow_db_fallback   === 'boolean') out.allow_db_fallback   = raw.allow_db_fallback;
    if (typeof raw.skip_low_confidence === 'boolean') out.skip_low_confidence = raw.skip_low_confidence;
    if (typeof raw.skip_dangerous      === 'boolean') out.skip_dangerous      = raw.skip_dangerous;

    // output_format
    if (raw.output_format && VALID_FORMATS.includes(raw.output_format.toUpperCase())) {
        out.output_format = raw.output_format.toUpperCase();
    }

    // result_filter
    if (raw.result_filter && VALID_FILTERS.includes(raw.result_filter.toUpperCase())) {
        out.result_filter = raw.result_filter.toUpperCase();
    }

    // paths — sanitize to string arrays
    if (Array.isArray(raw.include_paths)) {
        out.include_paths = raw.include_paths.filter(p => typeof p === 'string').slice(0, 20);
    }
    if (Array.isArray(raw.exclude_paths)) {
        out.exclude_paths = raw.exclude_paths.filter(p => typeof p === 'string').slice(0, 20);
    }

    return out;
}

function safeDefaults() {
    return {
        categories:          null,
        execution_mode:      null,
        use_memory_first:    false,
        allow_post_fallback: true,
        allow_db_fallback:   true,
        output_format:       'DEFAULT',
        result_filter:       'ALL',
        skip_low_confidence: false,
        skip_dangerous:      false,
        include_paths:       [],
        exclude_paths:       []
    };
}

module.exports = { normalize, safeDefaults };
