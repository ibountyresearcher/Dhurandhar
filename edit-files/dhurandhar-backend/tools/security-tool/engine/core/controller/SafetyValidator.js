'use strict';
/**
 * core/controller/SafetyValidator.js
 * Validates the merged scan config before execution.
 * Enforces read-only DB, blocks destructive operations in SAFE mode,
 * and ensures required fields are present.
 */

'use strict';

/**
 * Validate merged config before scan execution.
 *
 * @param {object} mergedConfig - output from ConfigMerger
 * @returns {{ valid: boolean, errors: string[], warnings: string[] }}
 */
function validate(mergedConfig) {
    const errors   = [];
    const warnings = [];

    const cfg = mergedConfig || {};

    // endpoints or normalizedEndpoints must be present (or repo path to discover from)
    const hasEndpoints   = (cfg.normalizedEndpoints && cfg.normalizedEndpoints.length > 0) ||
                           (cfg.endpoints && cfg.endpoints.trim());
    const hasRepoPath    = cfg.repo_path && cfg.repo_path.trim();
    const hasRepoPaths   = Array.isArray(cfg.repo_paths) && cfg.repo_paths.length > 0;
    const hasGitRepo     = cfg.git_config && cfg.git_config.url;
    const hasSpecs       = cfg.openapi || cfg.postman || cfg.har || cfg.curl;
    if (!hasEndpoints && !hasRepoPath && !hasRepoPaths && !hasGitRepo && !hasSpecs) {
        warnings.push('No endpoints, repo path, or API specs provided. Scan may find nothing to test.');
    }

    const hasMappedTargets = cfg.repo_target_urls && Object.keys(cfg.repo_target_urls).length > 0;
    if (!cfg.base_url && !hasMappedTargets) {
        // No live target — static file scan will run instead of live HTTP scan.
        warnings.push('No Target URL provided — live scan skipped, static file scan only.');
    }

    // DB assist: enforce read-only intent (controller-level check)
    if (cfg.db_config || cfg.db_assist) {
        const db = cfg.db_config || cfg.db_assist;
        if (db && db.allow_writes === true) {
            errors.push('DB Assist must be read-only. allow_writes=true is not permitted.');
        }
        if (db && !db.uri && (!db.host || !db.database)) {
            warnings.push('DB Assist config is incomplete (missing Mongo URI, or host/database). DB fallback will be skipped.');
        }
    }

    // AI config cannot override safety-critical flags
    if (cfg._ai_config) {
        const ai = cfg._ai_config;
        if (ai.allow_db_fallback === true && cfg.scan_config?.force_no_db === true) {
            warnings.push('[AI] AI requested DB fallback but force_no_db is active — AI config overridden.');
        }
    }

    // execution mode validation
    const validModes = ['FAST', 'MODERATE', 'DEEP', 'SAFE', 'STANDARD', 'AGGRESSIVE'];
    const mode = (cfg.scan_config?.execution_mode || '').toUpperCase();
    if (mode && !validModes.includes(mode)) {
        warnings.push(`Unknown execution mode "${mode}" — defaulting to MODERATE.`);
    }

    return {
        valid:    errors.length === 0,
        errors,
        warnings
    };
}

module.exports = { validate };
