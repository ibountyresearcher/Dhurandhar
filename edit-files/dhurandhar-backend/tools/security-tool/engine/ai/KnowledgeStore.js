'use strict';
/**
 * engine/ai/KnowledgeStore.js
 * Multi-repo persistent knowledge store for Dhurandhar Security Tool.
 *
 * What it stores (per repo):
 *   - All routes with validators, model fields, payload shapes, auth info
 *   - Architecture summary (framework, entry points, file counts)
 *   - Security scan results summary (last scan findings)
 *   - Per-endpoint context for LLM payload generation
 *
 * Storage: app data/security-tool/knowledge-store/<repoId>.json
 *   repoId = sha256 of root_path (first 12 chars) + repo folder name
 *   e.g.: "ab12cd34ef56_ecommerce-backend.json"
 *
 * Usage:
 *   knowledgeStore.store(repoScanResult)       — save after repo scan
 *   knowledgeStore.list()                      — list all known repos
 *   knowledgeStore.getEndpointKnowledge(repoId, 'POST /register')
 *   knowledgeStore.getRepoKnowledge(repoId)    — full knowledge for Q&A
 *   knowledgeStore.findRepoForEndpoint('POST /register') — cross-repo lookup
 */

const fs     = require('fs');
const path   = require('path');
const crypto = require('crypto');
const { securityDataPath } = require('../data-dir');

const STORE_DIR = securityDataPath('knowledge-store');

// Ensure storage directory exists
try { fs.mkdirSync(STORE_DIR, { recursive: true }); } catch {}

// ── ID generation ──────────────────────────────────────────────────────────────

function repoId(rootPath) {
    const hash     = crypto.createHash('sha256').update(rootPath).digest('hex').slice(0, 12);
    const repoName = path.basename(rootPath).replace(/[^a-zA-Z0-9_-]/g, '_').slice(0, 40);
    return `${hash}_${repoName}`;
}

function repoFilePath(id) {
    return path.join(STORE_DIR, `${id}.json`);
}

// ── Index file (maps repoId → { name, path, scanned_at, endpoint_count }) ─────

const INDEX_FILE = path.join(STORE_DIR, 'index.json');

function loadIndex() {
    try {
        if (fs.existsSync(INDEX_FILE)) return JSON.parse(fs.readFileSync(INDEX_FILE, 'utf8'));
    } catch {}
    return {};
}

function saveIndex(index) {
    try { fs.writeFileSync(INDEX_FILE, JSON.stringify(index, null, 2), 'utf8'); } catch {}
}

// ── KnowledgeStore class ───────────────────────────────────────────────────────

class KnowledgeStore {
    constructor() {
        this._cache = new Map(); // repoId → knowledge (in-memory cache)
    }

    // ── Store repo knowledge after scan ───────────────────────────────────────

    /**
     * Store knowledge from a repo scan result.
     * Called automatically after /api/security/repository/scan.
     *
     * @param {object} scanResult  - Output from scanRepository()
     * @returns {string} repoId
     */
    store(scanResult) {
        if (!scanResult || !scanResult.ok || !scanResult.root_path) return null;

        const id       = repoId(scanResult.root_path);
        const repoName = path.basename(scanResult.root_path);

        // Build knowledge object
        const knowledge = {
            id,
            repo_name:    repoName,
            root_path:    scanResult.root_path,
            scanned_at:   new Date().toISOString(),
            stats:        scanResult.stats || {},
            architecture: this._extractArchitecture(scanResult),
            routes:       this._extractRoutes(scanResult),
            code_intelligence: scanResult.code_intelligence || null,
            endpoint_intelligence: scanResult.code_intelligence?.endpoint_intelligence || {},
            // Per-endpoint map for fast O(1) lookup
            endpoint_map: {}
        };

        // Build endpoint_map: "METHOD /path" → rich context
        knowledge.routes.forEach(r => {
            const key = `${r.method} ${r.route}`;
            knowledge.endpoint_map[key] = {
                validator:    r.validator    || null,
                model_fields: r.model_fields || [],
                test_data:    r.test_data    || [],
                payload:      r.payload      || null,
                auth_required: r.auth_required || false,
                query_params:  r.query_params  || [],
                path_params:   r.path_params   || [],
                headers:       r.headers       || [],
                tags:          r.tags          || [],
                sensitive:     r.sensitive     || false,
                controller_file: r.controller_file || null,
                service_file:    r.service_file    || null,
                code_flow:       r.code_flow       || null,
                db_model:        r.db_model        || null,
                business_summary: r.business_summary || null
            };
        });

        // Save to disk
        try {
            fs.writeFileSync(repoFilePath(id), JSON.stringify(knowledge, null, 2), 'utf8');
        } catch (e) {
            process.stderr.write('[KnowledgeStore] Save failed: ' + e.message + '\n');
        }

        // Update in-memory cache
        this._cache.set(id, knowledge);

        // Update index
        const index = loadIndex();
        index[id] = {
            id,
            repo_name:      repoName,
            root_path:      scanResult.root_path,
            scanned_at:     knowledge.scanned_at,
            endpoint_count: knowledge.routes.length,
            auth_routes:    knowledge.stats.auth_required_routes || 0
        };
        saveIndex(index);

        return id;
    }

    // ── Get all known repos ───────────────────────────────────────────────────

    list() {
        return Object.values(loadIndex());
    }

    // ── Get full knowledge for a repo (for Q&A) ───────────────────────────────

    getRepoKnowledge(id) {
        // Try cache first
        if (this._cache.has(id)) return this._cache.get(id);

        // Load from disk
        try {
            const file = repoFilePath(id);
            if (fs.existsSync(file)) {
                const knowledge = JSON.parse(fs.readFileSync(file, 'utf8'));
                this._cache.set(id, knowledge);
                return knowledge;
            }
        } catch {}
        return null;
    }

    // ── Get all repos knowledge (for multi-repo Q&A) ──────────────────────────

    getAllRepoKnowledge() {
        const index = loadIndex();
        return Object.keys(index)
            .map(id => this.getRepoKnowledge(id))
            .filter(Boolean);
    }

    // ── Per-endpoint context lookup (for LLM payload generation) ─────────────

    /**
     * Get rich context for a specific endpoint — used to help LLM generate accurate payloads.
     *
     * @param {string} endpointKey  "POST /register" format
     * @param {string} repoId       Optional: specific repo (if null, searches all)
     * @returns {object|null} { validator, model_fields, test_data, payload, ... }
     */
    getEndpointKnowledge(endpointKey, id = null) {
        if (id) {
            const knowledge = this.getRepoKnowledge(id);
            return knowledge?.endpoint_map?.[endpointKey] || null;
        }

        // Search all repos
        const index = loadIndex();
        for (const repoId of Object.keys(index)) {
            const knowledge = this.getRepoKnowledge(repoId);
            if (knowledge?.endpoint_map?.[endpointKey]) {
                return knowledge.endpoint_map[endpointKey];
            }
        }
        return null;
    }

    /**
     * Find which repo(s) contain a given endpoint.
     * Useful for cross-repo analysis.
     *
     * @param {string} endpointKey  "POST /register"
     * @returns {object[]} Array of { repo_name, root_path, context }
     */
    findRepoForEndpoint(endpointKey) {
        const results = [];
        const index   = loadIndex();

        for (const id of Object.keys(index)) {
            const knowledge = this.getRepoKnowledge(id);
            if (knowledge?.endpoint_map?.[endpointKey]) {
                results.push({
                    repo_name: knowledge.repo_name,
                    root_path: knowledge.root_path,
                    scanned_at: knowledge.scanned_at,
                    context:   knowledge.endpoint_map[endpointKey]
                });
            }
        }
        return results;
    }

    // ── Store scan findings (update knowledge with security results) ──────────

    /**
     * Update knowledge with security scan results.
     * Adds "last_scan" findings to each endpoint.
     *
     * @param {string}   id       repoId
     * @param {object[]} results  scan results array
     */
    updateScanFindings(id, results) {
        const knowledge = this.getRepoKnowledge(id);
        if (!knowledge) return;

        // Add scan findings summary
        const findings = {};
        results.forEach(r => {
            const key = `${r.method} ${r.route}`;
            if (!findings[key]) findings[key] = [];
            findings[key].push({
                test_type: r.testType,
                result:    r.result,
                category:  r.category,
                reason:    r.reason
            });
        });

        // Merge into endpoint_map
        Object.entries(findings).forEach(([key, tests]) => {
            if (knowledge.endpoint_map[key]) {
                knowledge.endpoint_map[key].last_scan_findings = tests;
            }
        });

        knowledge.last_security_scan = new Date().toISOString();
        knowledge.last_scan_summary  = {
            total:  results.length,
            pass:   results.filter(r => r.result === 'PASS').length,
            fail:   results.filter(r => r.result === 'FAIL').length,
            skip:   results.filter(r => r.result === 'SKIP').length
        };

        // Save updated knowledge
        try {
            fs.writeFileSync(repoFilePath(id), JSON.stringify(knowledge, null, 2), 'utf8');
            this._cache.set(id, knowledge);
        } catch {}
    }

    // ── Delete repo knowledge ─────────────────────────────────────────────────

    delete(id) {
        try {
            const file = repoFilePath(id);
            if (fs.existsSync(file)) fs.unlinkSync(file);
            this._cache.delete(id);
            const index = loadIndex();
            delete index[id];
            saveIndex(index);
            return true;
        } catch {
            return false;
        }
    }

    // ── Internal helpers ──────────────────────────────────────────────────────

    _extractArchitecture(scanResult) {
        const intelArch = scanResult.code_intelligence?.level5_architecture;
        if (intelArch) {
            return {
                ...intelArch,
                entry_points: scanResult.entry_files || [],
                total_files: scanResult.total_files || scanResult.files_scanned?.length || 0,
                route_files: scanResult.route_files_count || 0,
                has_tests: !!(scanResult.test_files_count > 0)
            };
        }
        return {
            framework:    this._detectFramework(scanResult),
            entry_points: (scanResult.entry_points || []).slice(0, 5),
            total_files:  scanResult.total_files || 0,
            route_files:  scanResult.route_files_count || 0,
            has_tests:    !!(scanResult.test_files_count > 0)
        };
    }

    _detectFramework(scanResult) {
        // Detect from file patterns or known markers in scan result
        if (scanResult.framework) return scanResult.framework;
        const paths = (scanResult.routes || []).map(r => r.controller_file || '').join(' ');
        if (paths.includes('controller') && paths.includes('service')) return 'MVC';
        if (paths.includes('handler'))     return 'Handler-based';
        return 'Express';
    }

    _extractRoutes(scanResult) {
        const routes = scanResult.routes || [];
        const endpointIntel = scanResult.code_intelligence?.endpoint_intelligence || {};
        const callgraph = scanResult.code_intelligence?.level3_callgraph || {};
        const business = scanResult.code_intelligence?.level4_business_logic || {};

        return routes.map(r => ({
            method:          r.method,
            route:           r.route,
            auth_required:   r.auth_required || false,
            sensitive:       r.sensitive     || false,
            tags:            r.tags          || [],
            path_params:     r.path_params   || [],
            query_params:    r.query_params  || [],
            headers:         r.headers       || [],
            payload:         r.payload       || null,
            validator:       this._extractValidator(r),
            model_fields:    this._extractModelFields(r),
            test_data:       this._extractTestData(r),
            controller_file: r.controller_file || null,
            service_file:    r.service_file    || null,
            service_function: r.service_function || null,
            code_flow:       callgraph[`${r.method} ${r.route}`] || null,
            db_model:        endpointIntel[`${r.method} ${r.route}`]?.db_model || null,
            business_summary: business[`${r.method} ${r.route}`]?.summary || endpointIntel[`${r.method} ${r.route}`]?.summary || null,
            unresolved:      r.unresolved    || []
        }));
    }

    _extractValidator(route) {
        // repo-scanner stores validator schemas in multiple places
        if (route.validator_schema)  return route.validator_schema;
        if (route.validation_schema) return route.validation_schema;
        if (route.joi_schema)        return route.joi_schema;
        if (route.zod_schema)        return route.zod_schema;

        // Build from payload shape if available
        if (route.payload && typeof route.payload === 'object') {
            const validator = {};
            Object.entries(route.payload).forEach(([field, val]) => {
                validator[field] = {
                    type:     typeof val,
                    required: true,
                    example:  val
                };
            });
            return Object.keys(validator).length > 0 ? validator : null;
        }
        return null;
    }

    _extractModelFields(route) {
        const fields = new Set();

        // From payload keys
        if (route.payload && typeof route.payload === 'object') {
            Object.keys(route.payload).forEach(k => fields.add(k));
        }

        // From query params
        if (route.query_params) {
            route.query_params.forEach(p => fields.add(p.name || p));
        }

        // From field_evidence (repo-scanner specific)
        if (route.field_evidence) {
            Object.keys(route.field_evidence).forEach(k => fields.add(k));
        }

        return [...fields];
    }

    _extractTestData(route) {
        // repo-scanner may find test fixtures
        if (route.test_fixtures && route.test_fixtures.length > 0) {
            return route.test_fixtures.slice(0, 3);
        }
        return [];
    }
}

// Singleton
const instance = new KnowledgeStore();
module.exports = { KnowledgeStore, knowledgeStore: instance };
