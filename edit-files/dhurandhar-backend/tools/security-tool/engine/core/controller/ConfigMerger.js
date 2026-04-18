'use strict';
/**
 * core/controller/ConfigMerger.js
 * Merges UI config + AI config + safety defaults into a single execution config.
 *
 * Priority (highest → lowest):
 *  1. Safety defaults (cannot be overridden by AI)
 *  2. UI config (user-provided, authoritative for base settings)
 *  3. AI config (refines behavior within allowed bounds)
 *  4. System defaults (fallback values)
 */

'use strict';

/**
 * Merge all config sources into one final execution config.
 *
 * @param {object} uiConfig   - raw input from UI / HTTP request body
 * @param {object} aiConfig   - normalized AI config (from AIConfigNormalizer)
 * @returns {object} merged execution config ready for CoreController
 */
function merge(uiConfig, aiConfig) {
    const ui = uiConfig  || {};
    const ai = aiConfig  || {};

    // ── Base fields from UI (authoritative) ──────────────────────────────────
    const merged = {
        // Target
        base_url:   (ui.base_url || '').replace(/\/$/, ''),
        uat_url:    (ui.uat_url || ui.base_url || '').replace(/\/$/, ''),
        token:      ui.token   || null,
        community_token: ui.community_token || null,

        // Source inputs
        endpoints:   ui.endpoints   || '',
        openapi:     ui.openapi     || null,
        postman:     ui.postman     || null,
        har:         ui.har         || null,
        curl:        ui.curl        || null,
        repo_path:   ui.repo_path   || ui.repository_path || null,
        repo_paths:  Array.isArray(ui.repo_paths || ui.repository_paths)
            ? (ui.repo_paths || ui.repository_paths).filter(Boolean)
            : [],
        repo_target_urls: sanitizeRepoTargetUrls(ui.repo_target_urls || ui.repository_target_urls || null),
        git_config:  sanitizeGitConfig(ui.git_config || null),
        extraHeaders: ui.extraHeaders || {},

        // Already normalized endpoints (if prepare was called)
        normalizedEndpoints: ui.normalizedEndpoints || null,
        order:               ui.order               || null,

        // Profile and payloads
        profile:   ui.profile  || {},
        payloads:  ui.payloads || {},

        // DB assist (read-only enforced by SafetyValidator)
        db_config: sanitizeDbConfig(ui.db_assist || ui.db_config || null),

        // Scan config — UI first, AI may refine
        scan_config: buildScanConfig(ui.scan_config || {}, ai),

        // AI instruction (for logging/post-processing)
        ai_instruction: ui.ai_instruction || ui.instruction || null,

        // Auth credentials for auto-token acquisition (optional)
        // Used when no token is provided — engine tries to login automatically
        auth_creds: ui.auth_creds ? {
            email:    ui.auth_creds.email    || ui.auth_creds.username || null,
            password: ui.auth_creds.password || null,
            phone:    ui.auth_creds.phone    || null,
            username: ui.auth_creds.username || null
        } : null,

        // Report auto-save path (optional — defaults to <cwd>/reports/ if not set)
        report_save_path: ui.report_save_path || null,

        // Store normalized AI config for post-processing
        _ai_config: ai
    };

    return merged;
}

// ── scan_config assembly ──────────────────────────────────────────────────────

function buildScanConfig(uiScan, ai) {
    // AI execution_mode overrides UI only if explicitly set
    const uiMode = uiScan.execution_mode || 'MODERATE';
    const mode   = ai.execution_mode || uiMode;

    // AI category override — if AI specifies categories, merge with UI
    const uiCats = uiScan.enabled_categories || null;
    const aiCats = (ai.categories && ai.categories.length > 0) ? ai.categories : null;
    const enabledCategories = aiCats || uiCats || 'all';

    // AI fallback controls
    const allowPostFallback = ai.allow_post_fallback !== false; // default true
    const allowDbFallback   = ai.allow_db_fallback   !== false; // default true

    // AI danger guard
    const skipDangerous = ai.skip_dangerous || uiScan.skip_dangerous || false;

    return {
        execution_mode:     mode,
        enabled_categories: enabledCategories,
        test_no_auth:       uiScan.test_no_auth !== false,
        skip_dangerous:     skipDangerous,
        allow_post_fallback: allowPostFallback,
        allow_db_fallback:   allowDbFallback,
        use_memory_first:    ai.use_memory_first || false,
        skip_low_confidence: ai.skip_low_confidence || false,
        include_paths:       ai.include_paths || [],
        exclude_paths:       ai.exclude_paths || [],
        // Pass through any other UI scan settings
        ...Object.fromEntries(
            Object.entries(uiScan).filter(([k]) =>
                !['execution_mode','enabled_categories','skip_dangerous'].includes(k)
            )
        )
    };
}

// ── DB config sanitizer ───────────────────────────────────────────────────────

function sanitizeDbConfig(db) {
    if (!db) return null;
    return {
        uri:       db.uri      || db.url || db.connection_string || null,
        host:      db.host     || null,
        port:      db.port     || null,
        database:  db.database || db.db_name || null,
        user:      db.user     || db.username || null,
        password:  db.password || null,
        ssl:       db.ssl      || false,
        allow_writes: false    // ALWAYS false — read-only enforced here
    };
}

function sanitizeGitConfig(git) {
    if (!git || typeof git !== 'object') return null;
    const url = String(git.url || git.repo_url || git.clone_url || '').trim();
    if (!url) return null;
    return {
        url,
        branch:   String(git.branch || '').trim() || null,
        username: String(git.username || '').trim() || null,
        token:    String(git.token || git.password || '').trim() || null,
        sub_path: String(git.sub_path || git.path || '').trim().replace(/^\/+/, '') || null
    };
}

function sanitizeRepoTargetUrls(value) {
    if (!value || typeof value !== 'object') return {};
    return Object.fromEntries(
        Object.entries(value)
            .map(([k, v]) => [String(k), String(v || '').trim().replace(/\/$/, '')])
            .filter(([, v]) => v)
    );
}

module.exports = { merge };
