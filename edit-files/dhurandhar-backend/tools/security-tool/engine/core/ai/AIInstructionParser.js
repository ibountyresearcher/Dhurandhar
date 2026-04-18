'use strict';
/**
 * core/ai/AIInstructionParser.js
 * Deterministic AI Instruction Parser for Security Tool v5.
 *
 * Converts natural-language scan instructions into a structured config object.
 * NO LLM required — pure keyword/phrase mapping with normalization.
 *
 * AI controls BEHAVIOR ONLY. It does not execute scan logic directly.
 * The output of this parser feeds into ConfigMerger → CoreController → LearningEngine.
 *
 * Supported instructions:
 *  - "Run only BAC and IDOR"
 *  - "Avoid POST fallback" / "No POST create"
 *  - "Avoid DB fallback" / "No DB"
 *  - "Use memory first"
 *  - "Run in FAST/MODERATE/DEEP mode"
 *  - "Give Jira format" / "Jira output"
 *  - "Show only failed cases" / "Failed only"
 *  - "Skip low confidence endpoints"
 *  - "Include only /users and /orders routes"
 *  - "Exclude auth routes"
 *  - "No POST" / "Skip destructive"
 */

const ALL_CATEGORIES = ['ATO', 'BAC', 'IDOR', 'PII', 'SDE', 'BLA', 'MASS', 'AUTH', 'NOSQL', 'XSS', 'RATE', 'DOS'];

/**
 * Parse a natural-language instruction string into a structured AI config.
 *
 * @param {string} instruction - free-form text instruction
 * @returns {{ ok: boolean, config: object, warnings: string[], raw: string }}
 */
function parse(instruction) {
    if (!instruction || typeof instruction !== 'string' || !instruction.trim()) {
        return { ok: true, config: defaultConfig(), warnings: [], raw: '' };
    }

    const raw     = instruction.trim();
    const lower   = raw.toLowerCase();
    const warnings = [];
    const config   = defaultConfig();

    try {
        // ── Category filter ─────────────────────────────────────────────────────
        const cats = extractCategories(lower);
        if (cats.length > 0) {
            config.categories = cats;
        }

        // ── Execution mode ──────────────────────────────────────────────────────
        if (/\bfast\s+mode\b|\brun\s+fast\b|\buse\s+fast\b|\bquick\s+scan\b|\blight\s+scan\b/.test(lower))           config.execution_mode = 'FAST';
        else if (/\bmoderate\s+mode\b|\brun\s+moderate\b/.test(lower))              config.execution_mode = 'MODERATE';
        else if (/\bdeep\s+mode\b|\brun\s+deep\b|\bfull\s+scan\b|\baggressive\s+scan\b|\bthorough\s+scan\b/.test(lower))     config.execution_mode = 'DEEP';

        // ── Memory / fallback control ────────────────────────────────────────────
        if (/\bmemory[\s-]first\b|\buse\s+memory\b|\bprioritize\s+memory\b/.test(lower)) {
            config.use_memory_first = true;
        }
        if (/\bno\s+post\s+fallback\b|\bavoid\s+post\b|\bskip\s+post\s+(fallback|create)\b/.test(lower)) {
            config.allow_post_fallback = false;
        }
        if (/\bno\s+db\b|\bavoid\s+db\b|\bskip\s+db\b|\bno\s+database\b/.test(lower)) {
            config.allow_db_fallback = false;
        }

        // ── Output format ────────────────────────────────────────────────────────
        if (/\bjira\b/.test(lower))                                                  config.output_format = 'JIRA';
        else if (/\bcsv\b/.test(lower))                                              config.output_format = 'CSV';
        else if (/\bmarkdown\b|\bmd\b/.test(lower))                                  config.output_format = 'MARKDOWN';
        else if (/\bjson\b/.test(lower))                                             config.output_format = 'JSON';

        // ── Result filter ────────────────────────────────────────────────────────
        if (/\bfailed?\s+only\b|\bonly\s+fail(ure)?s?\b|\bshow\s+fail(ure)?s?\b/.test(lower)) {
            config.result_filter = 'FAILED_ONLY';
        } else if (/\bpassed?\s+only\b|\bonly\s+pass(ed)?\b/.test(lower)) {
            config.result_filter = 'PASSED_ONLY';
        }

        // ── Confidence / endpoint filtering ──────────────────────────────────────
        if (/\bskip\s+low[\s-]confidence\b|\bonly\s+high[\s-]confidence\b/.test(lower)) {
            config.skip_low_confidence = true;
        }

        // ── Path inclusion/exclusion ──────────────────────────────────────────────
        config.include_paths = extractPaths(lower, /\binclude\s+(?:only\s+)?([^\n.]+)/);
        config.exclude_paths = extractPaths(lower, /\bexclude\s+([^\n.]+)/);

        // ── Dangerous route safety ────────────────────────────────────────────────
        if (/\bskip\s+destructive\b|\bsafe\s+mode\b|\bno\s+delete\b/.test(lower)) {
            config.skip_dangerous = true;
        }

        // ── Auth exclusion ────────────────────────────────────────────────────────
        if (/\bexclude\s+auth\b|\bskip\s+auth\s+routes?\b/.test(lower)) {
            if (!config.exclude_paths.includes('auth')) config.exclude_paths.push('auth');
        }

        return { ok: true, config, warnings, raw };

    } catch (err) {
        // Fail-safe: return default config with warning, never crash scan
        warnings.push(`[AI] Parser error: ${err.message} → using default config`);
        return { ok: false, config: defaultConfig(), warnings, raw };
    }
}

// ── Category extraction ─────────────────────────────────────────────────────────

function extractCategories(lower) {
    const found = [];
    for (const cat of ALL_CATEGORIES) {
        // Match exact category name as word boundary
        const re = new RegExp(`\\b${cat.toLowerCase()}\\b`);
        if (re.test(lower)) found.push(cat);
    }
    // Also match common aliases
    if (/\baccount[\s-]takeover\b/.test(lower) && !found.includes('ATO')) found.push('ATO');
    if (/\bbroken\s+access\b/.test(lower)      && !found.includes('BAC')) found.push('BAC');
    if (/\binsecure\s+direct\b/.test(lower)    && !found.includes('IDOR')) found.push('IDOR');
    if (/\bmass\s+assign/.test(lower)          && !found.includes('MASS')) found.push('MASS');
    if (/\brate\s+limit/.test(lower)           && !found.includes('RATE')) found.push('RATE');
    return [...new Set(found)];
}

// ── Path extraction ─────────────────────────────────────────────────────────────

function extractPaths(lower, pattern) {
    const match = lower.match(pattern);
    if (!match) return [];
    // Extract /word or word segments from the match
    const segment = match[1] || '';
    const paths   = [];
    // Match /path-like strings
    const slashPaths = segment.match(/\/[\w/-]+/g);
    if (slashPaths) paths.push(...slashPaths);
    // Match words like "auth", "users", "orders" without /
    const words = segment.match(/\b[a-z][a-z0-9_-]+\b/g);
    if (words) {
        words.filter(w => !['and', 'or', 'only', 'the', 'routes', 'paths', 'endpoints'].includes(w))
             .forEach(w => { if (!paths.some(p => p.includes(w))) paths.push(w); });
    }
    return paths.slice(0, 10); // cap at 10
}

// ── Default config ──────────────────────────────────────────────────────────────

function defaultConfig() {
    return {
        categories:          null,     // null = all categories
        execution_mode:      null,     // null = use UI config or auto-select
        use_memory_first:    false,
        allow_post_fallback: true,
        allow_db_fallback:   true,
        output_format:       'DEFAULT',
        result_filter:       'ALL',    // ALL | FAILED_ONLY | PASSED_ONLY
        skip_low_confidence: false,
        skip_dangerous:      false,
        include_paths:       [],
        exclude_paths:       []
    };
}

/**
 * Apply AI config as a filter/post-processor on scan results.
 * Called AFTER scan completes — does NOT alter raw results, only selects/formats output.
 *
 * @param {object[]} results   - raw scan results (authoritative, never mutated)
 * @param {object}   aiConfig  - parsed AI config
 * @returns {object[]} filtered results for display
 */
function applyResultFilter(results, aiConfig) {
    if (!aiConfig || !results) return results;
    let filtered = [...results];

    // Category filter
    if (aiConfig.categories && aiConfig.categories.length > 0) {
        filtered = filtered.filter(r => aiConfig.categories.includes(r.category));
    }

    // Result filter
    if (aiConfig.result_filter === 'FAILED_ONLY') {
        filtered = filtered.filter(r => r.result === 'FAIL');
    } else if (aiConfig.result_filter === 'PASSED_ONLY') {
        filtered = filtered.filter(r => r.result === 'PASS');
    }

    // Path include filter
    if (aiConfig.include_paths && aiConfig.include_paths.length > 0) {
        filtered = filtered.filter(r =>
            aiConfig.include_paths.some(p => r.route && r.route.includes(p))
        );
    }

    // Path exclude filter
    if (aiConfig.exclude_paths && aiConfig.exclude_paths.length > 0) {
        filtered = filtered.filter(r =>
            !aiConfig.exclude_paths.some(p => r.route && r.route.includes(p))
        );
    }

    return filtered;
}

module.exports = { parse, applyResultFilter, defaultConfig, ALL_CATEGORIES };
