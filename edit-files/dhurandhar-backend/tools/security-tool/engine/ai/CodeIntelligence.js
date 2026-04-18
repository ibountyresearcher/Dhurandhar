'use strict';
/**
 * engine/ai/CodeIntelligence.js
 * Deep code understanding engine for Dhurandhar Security Tool.
 *
 * 6 Levels of understanding (builds on top of repo-scanner.js output):
 *
 *   Level 1 — Routes & APIs          (repo-scanner already does this — we enrich it)
 *   Level 2 — Request/Response Shape  (validators, models, payload shapes — improved)
 *   Level 3 — Code Flow               (function call graph, what calls what)
 *   Level 4 — Business Logic          (LLM summarizes each endpoint in plain English)
 *   Level 5 — Architecture Map        (service-to-service dependencies, shared auth)
 *   Level 6 — Database Schemas        (Mongoose, Sequelize, TypeORM, Prisma models)
 *
 * Input:  repo-scanner.js scanResult  (routes, controller bodies, service bodies)
 * Output: enriched knowledge object   (stored in KnowledgeStore)
 *
 * LLM (Ollama) is used only for Level 4 (business logic summaries).
 * Levels 1-3, 5-6 are pure static analysis — no LLM needed.
 */

const fs   = require('fs');
const path = require('path');

const { modelClient }    = require('./ModelClient');
const { knowledgeStore } = require('./KnowledgeStore');

// ── Constants ─────────────────────────────────────────────────────────────────

const CODE_EXTENSIONS = ['.js', '.ts', '.mjs', '.cjs'];
const SKIP_DIRS = new Set(['node_modules', '.git', 'dist', 'build', 'coverage', '.next']);

// Database ORM patterns
const DB_PATTERNS = {
    mongoose: {
        detect:  /new\s+(?:mongoose\.)?Schema\s*\(/,
        model:   /(?:mongoose\.model|model)\s*\(\s*['"`](\w+)['"`]/,
        field:   /(\w+)\s*:\s*\{[^}]*type\s*:\s*(String|Number|Boolean|Date|ObjectId|Mixed|Array)/gi,
        field2:  /(\w+)\s*:\s*(String|Number|Boolean|Date|mongoose\.Schema\.Types\.\w+)/g
    },
    sequelize: {
        detect: /DataTypes\.|sequelize\.define|Model\.init/,
        field:  /(\w+)\s*:\s*\{[^}]*type\s*:\s*DataTypes\.(\w+)/gi,
        field2: /(\w+)\s*:\s*DataTypes\.(\w+)/g
    },
    prisma: {
        detect: /from\s+['"`]@prisma\/client['"`]/,
        model:  /model\s+(\w+)\s*\{/g,
        field:  /^\s+(\w+)\s+(\w+)(\?)?/gm
    },
    typeorm: {
        detect: /@Entity|@Column|@PrimaryGeneratedColumn/,
        field:  /@Column[^)]*\)\s*(\w+)\s*:\s*(\w+)/g
    }
};

// HTTP client patterns (for service-to-service detection)
const HTTP_CLIENT_PATTERNS = [
    /axios\s*\.\s*(get|post|put|patch|delete)\s*\(\s*['"`]([^'"`]+)['"`]/gi,
    /fetch\s*\(\s*['"`]([^'"`]+)['"`]/gi,
    /http\s*\.\s*(get|post|request)\s*\(\s*['"`]([^'"`]+)['"`]/gi,
    /got\s*\.\s*(get|post)\s*\(\s*['"`]([^'"`]+)['"`]/gi,
    /request\s*\.\s*(get|post)\s*\(\s*['"`]([^'"`]+)['"`]/gi,
    /\$http\s*\.\s*(get|post)\s*\(\s*['"`]([^'"`]+)['"`]/gi,
];

// Environment variable patterns
const ENV_PATTERNS = [
    /process\.env\.(\w+)/g,
    /config\.(\w+)/g,
];

// ── Main entry point ──────────────────────────────────────────────────────────

/**
 * Perform deep analysis of a repository.
 * Enriches repo-scanner output with all 6 levels of understanding.
 *
 * @param {object}  scanResult   Output from scanRepository()
 * @param {object}  options      { llm: true/false, levels: [1,2,3,4,5,6] }
 * @returns {object}             Enriched knowledge object
 */
async function analyzeRepository(scanResult, options = {}) {
    if (!scanResult || !scanResult.ok) {
        return { ok: false, error: 'Invalid scan result' };
    }

    const useLLM  = options.llm !== false; // default true
    const levels  = options.levels || [1, 2, 3, 4, 5, 6];
    const rootPath = scanResult.root_path;

    const knowledge = {
        ok:           true,
        root_path:    rootPath,
        repo_name:    path.basename(rootPath),
        analyzed_at:  new Date().toISOString(),

        // Level 1: Routes (from repo-scanner, enriched)
        level1_routes: [],

        // Level 2: Request/Response shapes (validators + models)
        level2_schemas: {},

        // Level 3: Code flow (call graphs per endpoint)
        level3_callgraph: {},

        // Level 4: Business logic summaries (LLM)
        level4_business_logic: {},

        // Level 5: Architecture map (service dependencies)
        level5_architecture: {
            services:      [],
            dependencies:  [],
            shared_auth:   null,
            env_vars:      [],
            external_calls: []
        },

        // Level 6: Database schemas
        level6_database: {
            orm:     null,
            models:  {},
            summary: []
        },

        // Combined per-endpoint context (for LLM payload generation)
        endpoint_intelligence: {}
    };

    // Walk all source files once — used by multiple levels
    const allFiles = walkFiles(rootPath);

    // Level 1 — Enrich routes from scan result
    if (levels.includes(1)) {
        knowledge.level1_routes = buildLevel1(scanResult);
    }

    // Level 2 — Deep schema extraction
    if (levels.includes(2)) {
        knowledge.level2_schemas = buildLevel2(scanResult, allFiles, rootPath);
    }

    // Level 3 — Call graph
    if (levels.includes(3)) {
        knowledge.level3_callgraph = buildLevel3(scanResult, allFiles, rootPath);
    }

    // Level 5 — Architecture (before Level 4 so LLM has context)
    if (levels.includes(5)) {
        knowledge.level5_architecture = buildLevel5(scanResult, allFiles, rootPath);
    }

    // Level 6 — Database schemas
    if (levels.includes(6)) {
        knowledge.level6_database = buildLevel6(allFiles, rootPath);
    }

    // Level 4 — Business logic runs last. LLM is capped so large repos do not block UI fetches.
    if (levels.includes(4)) {
        knowledge.level4_business_logic = useLLM
            ? await buildLevel4(scanResult, knowledge, rootPath, options)
            : buildRuleBasedSummaries(scanResult, knowledge);
    }

    // Build combined per-endpoint intelligence
    knowledge.endpoint_intelligence = buildEndpointIntelligence(knowledge);

    return knowledge;
}

// ═══════════════════════════════════════════════════════════════════════════════
// LEVEL 1 — Routes & APIs (enrich repo-scanner output)
// ═══════════════════════════════════════════════════════════════════════════════

function buildLevel1(scanResult) {
    return (scanResult.routes || []).map(r => ({
        method:          r.method,
        route:           r.route,
        auth_required:   r.auth_required || false,
        sensitive:       r.sensitive     || false,
        tags:            r.tags          || [],
        version:         r.version       || null,
        path_params:     (r.path_params  || []).map(p => typeof p === 'string' ? { name: p } : p),
        query_params:    r.query_params  || [],
        headers:         r.headers       || [],
        payload:         r.payload       || null,
        controller_file: r.controller_file || null,
        controller_function: r.controller_function || null,
        service_file:    r.service_file || null,
        service_function: r.service_function || null,
        unresolved:      r.unresolved    || [],
        // Enrichments
        is_crud:         detectCrud(r.method, r.route),
        resource:        extractResource(r.route),
        http_semantics:  httpSemantics(r.method)
    }));
}

function detectCrud(method, route) {
    const m = method.toUpperCase();
    if (m === 'GET'    && !route.includes(':')) return 'LIST';
    if (m === 'GET'    &&  route.includes(':')) return 'READ';
    if (m === 'POST')                           return 'CREATE';
    if (m === 'PUT'    ||  m === 'PATCH')       return 'UPDATE';
    if (m === 'DELETE')                         return 'DELETE';
    return 'OTHER';
}

function extractResource(route) {
    const parts = route.split('/').filter(p => p && !p.startsWith(':'));
    return parts[parts.length - 1] || null;
}

function httpSemantics(method) {
    const map = {
        GET:    'Read data — should not modify state',
        POST:   'Create resource or trigger action',
        PUT:    'Replace entire resource',
        PATCH:  'Partial update of resource',
        DELETE: 'Remove resource'
    };
    return map[method.toUpperCase()] || method;
}

// ═══════════════════════════════════════════════════════════════════════════════
// LEVEL 2 — Request/Response Shapes (deep validator + model extraction)
// ═══════════════════════════════════════════════════════════════════════════════

function buildLevel2(scanResult, allFiles, rootPath) {
    const schemas = {};

    (scanResult.routes || []).forEach(route => {
        const key = `${route.method} ${route.route}`;
        const schema = {
            payload_fields:   extractPayloadFields(route),
            validator_rules:  extractValidatorRules(route),
            query_params:     route.query_params || [],
            path_params:      route.path_params  || [],
            response_shape:   null, // extracted below
            required_fields:  [],
            optional_fields:  []
        };

        // Separate required vs optional
        if (schema.validator_rules) {
            Object.entries(schema.validator_rules).forEach(([field, rules]) => {
                if (rules.required) schema.required_fields.push(field);
                else                schema.optional_fields.push(field);
            });
        } else if (schema.payload_fields) {
            schema.required_fields = Object.keys(schema.payload_fields);
        }

        schemas[key] = schema;
    });

    return schemas;
}

function extractPayloadFields(route) {
    if (!route.payload || typeof route.payload !== 'object') return null;
    if (Object.keys(route.payload).length === 0) return null;
    return route.payload;
}

function extractValidatorRules(route) {
    // repo-scanner stores validator info in multiple places
    const body = [
        route.controller_body || '',
        route.service_body    || '',
        ...((route.validation_bodies || []).map(v => v.body || ''))
    ].join('\n');

    if (!body.trim()) return null;

    const rules = {};

    // Joi patterns: Joi.string().email().required()
    const joiRe = /(\w+)\s*:\s*Joi\s*\.\s*(\w+)\s*\(([^)]*)\)((?:\s*\.\s*\w+\s*\([^)]*\))*)/g;
    let m;
    while ((m = joiRe.exec(body)) !== null) {
        const field  = m[1];
        const type   = m[2];
        const chain  = m[0];
        rules[field] = {
            type,
            required: chain.includes('.required()'),
            email:    chain.includes('.email()'),
            min:      extractNum(chain, 'min'),
            max:      extractNum(chain, 'max'),
            enum:     extractEnum(chain),
            source:   'joi'
        };
    }

    // Zod patterns: z.string().email()
    const zodRe = /(\w+)\s*:\s*z\s*\.\s*(\w+)\s*\(([^)]*)\)((?:\s*\.\s*\w+\s*\([^)]*\))*)/g;
    while ((m = zodRe.exec(body)) !== null) {
        const field = m[1];
        const chain = m[0];
        if (!rules[field]) {
            rules[field] = {
                type:     m[2],
                required: !chain.includes('.optional()'),
                email:    chain.includes('.email()'),
                min:      extractNum(chain, 'min'),
                max:      extractNum(chain, 'max'),
                source:   'zod'
            };
        }
    }

    // express-validator: body('email').isEmail().notEmpty()
    const evRe = /body\s*\(\s*['"`](\w+)['"`]\s*\)((?:\s*\.\s*\w+\s*\([^)]*\))*)/g;
    while ((m = evRe.exec(body)) !== null) {
        const field = m[1];
        const chain = m[0];
        if (!rules[field]) {
            rules[field] = {
                type:     detectFieldType(field, chain),
                required: chain.includes('notEmpty') || chain.includes('exists'),
                email:    chain.includes('isEmail'),
                min:      extractNum(chain, 'isLength.*min'),
                source:   'express-validator'
            };
        }
    }

    return Object.keys(rules).length > 0 ? rules : null;
}

function extractNum(str, keyword) {
    const re = new RegExp(keyword + '\\s*\\(\\s*(\\d+)');
    const m  = str.match(re);
    return m ? parseInt(m[1]) : null;
}

function extractEnum(str) {
    const m = str.match(/\.valid\s*\(\s*([^)]+)\)/);
    if (!m) return null;
    return m[1].split(',').map(s => s.trim().replace(/['"`]/g, ''));
}

function detectFieldType(field, chain) {
    if (chain.includes('isEmail') || field.toLowerCase().includes('email')) return 'email';
    if (chain.includes('isNumeric') || chain.includes('isInt'))             return 'number';
    if (chain.includes('isBoolean'))                                        return 'boolean';
    if (chain.includes('isURL'))                                            return 'url';
    if (field.toLowerCase().includes('phone'))                              return 'phone';
    if (field.toLowerCase().includes('password'))                           return 'password';
    return 'string';
}

// ═══════════════════════════════════════════════════════════════════════════════
// LEVEL 3 — Code Flow (function call graph)
// ═══════════════════════════════════════════════════════════════════════════════

function buildLevel3(scanResult, allFiles, rootPath) {
    const callgraph = {};

    (scanResult.routes || []).forEach(route => {
        const key  = `${route.method} ${route.route}`;
        const body = [
            route.controller_body || '',
            route.service_body    || ''
        ].join('\n');

        if (!body.trim()) {
            callgraph[key] = { calls: [], db_operations: [], returns: null, errors_handled: false };
            return;
        }

        callgraph[key] = {
            // What functions are called
            calls: extractFunctionCalls(body),
            // Database operations (find, create, update, delete)
            db_operations: extractDbOperations(body),
            // What the handler returns
            returns: extractReturnShape(body),
            // Error handling present?
            errors_handled: /try\s*\{|\.catch\s*\(|next\s*\(err/.test(body),
            // Async/await used?
            is_async: /async\s+function|async\s*\(|await\s/.test(body),
            // Status codes sent
            status_codes: extractStatusCodes(body),
            // Middleware-like checks
            guards: extractGuards(body)
        };
    });

    return callgraph;
}

function extractFunctionCalls(body) {
    const calls = new Set();
    // Method calls: something.method()
    const re = /\b([A-Za-z_$][\w$]*)\s*\.\s*([A-Za-z_$][\w$]*)\s*\(/g;
    let m;
    while ((m = re.exec(body)) !== null) {
        const obj  = m[1];
        const func = m[2];
        // Skip common non-interesting calls
        if (['console', 'JSON', 'Math', 'Object', 'Array', 'String', 'Number'].includes(obj)) continue;
        if (['log', 'error', 'warn', 'stringify', 'parse'].includes(func)) continue;
        calls.add(`${obj}.${func}()`);
    }
    return [...calls].slice(0, 20); // cap at 20 for readability
}

function extractDbOperations(body) {
    const ops = [];
    const patterns = [
        { re: /\b([A-Za-z_$][\w$]*)\s*\.\s*find\s*\(/g,          op: 'READ',   orm: 'mongoose/sequelize' },
        { re: /\b([A-Za-z_$][\w$]*)\s*\.\s*findOne\s*\(/g,       op: 'READ',   orm: 'mongoose/sequelize' },
        { re: /\b([A-Za-z_$][\w$]*)\s*\.\s*findById\s*\(/g,      op: 'READ',   orm: 'mongoose' },
        { re: /\b([A-Za-z_$][\w$]*)\s*\.\s*findAll\s*\(/g,       op: 'READ',   orm: 'sequelize' },
        { re: /\b([A-Za-z_$][\w$]*)\s*\.\s*create\s*\(/g,        op: 'CREATE', orm: 'mongoose/sequelize' },
        { re: /\b([A-Za-z_$][\w$]*)\s*\.\s*save\s*\(/g,          op: 'CREATE', orm: 'mongoose' },
        { re: /\b([A-Za-z_$][\w$]*)\s*\.\s*insertOne\s*\(/g,     op: 'CREATE', orm: 'mongodb' },
        { re: /\b([A-Za-z_$][\w$]*)\s*\.\s*updateOne\s*\(/g,     op: 'UPDATE', orm: 'mongodb/mongoose' },
        { re: /\b([A-Za-z_$][\w$]*)\s*\.\s*findByIdAndUpdate\s*\(/g, op: 'UPDATE', orm: 'mongoose' },
        { re: /\b([A-Za-z_$][\w$]*)\s*\.\s*update\s*\(/g,        op: 'UPDATE', orm: 'sequelize' },
        { re: /\b([A-Za-z_$][\w$]*)\s*\.\s*deleteOne\s*\(/g,     op: 'DELETE', orm: 'mongodb/mongoose' },
        { re: /\b([A-Za-z_$][\w$]*)\s*\.\s*findByIdAndDelete\s*\(/g, op: 'DELETE', orm: 'mongoose' },
        { re: /\b([A-Za-z_$][\w$]*)\s*\.\s*destroy\s*\(/g,       op: 'DELETE', orm: 'sequelize' },
    ];
    patterns.forEach(({ re, op, orm }) => {
        re.lastIndex = 0;
        let m;
        while ((m = re.exec(body)) !== null) {
            ops.push({ operation: op, orm, target: m[1] });
        }
    });
    const rawSqlRe = /\b(?:FROM|INTO|UPDATE|JOIN)\s+[`"']?([A-Za-z_][\w.]*)[`"']?/gi;
    let sql;
    while ((sql = rawSqlRe.exec(body)) !== null) {
        ops.push({ operation: 'RAW_SQL', orm: 'raw', target: sql[1] });
    }
    return ops;
}

function extractReturnShape(body) {
    // Find res.json({ ... }) patterns
    const jsonMatch = body.match(/res\s*\.\s*json\s*\(\s*(\{[^}]{0,200}\})/);
    if (jsonMatch) return jsonMatch[1].replace(/\s+/g, ' ').trim();

    // Find res.status(xxx).json(...)
    const statusMatch = body.match(/res\s*\.\s*status\s*\(\s*(\d+)\s*\)\s*\.\s*json\s*\(\s*(\{[^}]{0,150}\})/);
    if (statusMatch) return `${statusMatch[1]}: ${statusMatch[2].replace(/\s+/g, ' ')}`;

    return null;
}

function extractStatusCodes(body) {
    const codes = new Set();
    const re = /res\s*\.\s*status\s*\(\s*(\d{3})\s*\)/g;
    let m;
    while ((m = re.exec(body)) !== null) codes.add(parseInt(m[1]));
    if (/res\s*\.\s*json\s*\(/.test(body)) codes.add(200); // implicit 200
    return [...codes].sort();
}

function extractGuards(body) {
    const guards = [];
    if (/if\s*\(!?\s*\w+\s*\)\s*(?:return|throw)/.test(body))   guards.push('null_check');
    if (/role|permission|authorize/i.test(body))                  guards.push('role_check');
    if (/userId|user_id|ownerId/i.test(body))                     guards.push('ownership_check');
    if (/rateLimit|throttle/i.test(body))                         guards.push('rate_limit');
    return guards;
}

// ═══════════════════════════════════════════════════════════════════════════════
// LEVEL 4 — Business Logic (LLM summarizes each endpoint)
// ═══════════════════════════════════════════════════════════════════════════════

async function buildLevel4(scanResult, knowledge, rootPath, options = {}) {
    const summaries = {};
    const routes = scanResult.routes || [];
    const llmLimit = Number.isFinite(options.llm_route_limit) ? options.llm_route_limit : 20;

    if (routes.length > llmLimit) {
        const fallback = buildRuleBasedSummaries(scanResult, knowledge);
        fallback._meta = {
            source: 'rule_based',
            reason: `LLM endpoint summaries skipped for ${routes.length} routes; limit is ${llmLimit}`,
            route_count: routes.length,
            llm_route_limit: llmLimit
        };
        return fallback;
    }

    const available = await modelClient.isAvailable();
    if (!available || !modelClient._modelReady) {
        return buildRuleBasedSummaries(scanResult, knowledge);
    }

    // LLM-based summaries — batch to avoid too many calls
    for (const route of routes) {
        const key        = `${route.method} ${route.route}`;
        const callgraph  = knowledge.level3_callgraph[key] || {};
        const schema     = knowledge.level2_schemas[key]   || {};
        const dbModel    = findDbModelForRoute(route.route, knowledge.level6_database);

        const codeContext = buildCodeContext(route, callgraph, schema, dbModel);

        try {
            const summary = await modelClient._chat(
                `You are a code analyst. Given an API endpoint's code context, write a 1-2 sentence plain English summary of what this endpoint does. Be specific. Include: what data it expects, what it does with the data, what it returns. No markdown.`,
                `Endpoint: ${route.method} ${route.route}\n\nCode context:\n${codeContext}\n\nSummary:`
            );
            summaries[key] = {
                summary:      summary?.trim() || buildRuleBasedSummary(route, knowledge).summary,
                source:       'llm',
                code_context: codeContext.slice(0, 500)
            };
        } catch {
            summaries[key] = buildRuleBasedSummary(route, knowledge);
        }

        // Small delay to avoid hammering local Ollama
        await new Promise(r => setTimeout(r, 100));
    }

    return summaries;
}

function buildRuleBasedSummaries(scanResult, knowledge) {
    const summaries = {};
    (scanResult.routes || []).forEach(route => {
        const key = `${route.method} ${route.route}`;
        summaries[key] = buildRuleBasedSummary(route, knowledge);
    });
    return summaries;
}

function buildRuleBasedSummary(route, knowledge) {
    const key      = `${route.method} ${route.route}`;
    const crud     = detectCrud(route.method, route.route);
    const resource = extractResource(route.route) || 'resource';
    const auth     = route.auth_required ? 'Requires authentication.' : 'Public endpoint.';
    const callgraph = (knowledge.level3_callgraph || {})[key] || {};
    const dbOps    = callgraph.db_operations || [];
    const dbSummary = dbOps.length > 0 ? `Performs ${dbOps.map(d => d.operation).join(', ')} on database.` : '';

    const actionMap = {
        LIST:   `Returns list of ${resource}.`,
        READ:   `Returns a single ${resource} by ID.`,
        CREATE: `Creates a new ${resource}.`,
        UPDATE: `Updates an existing ${resource}.`,
        DELETE: `Deletes a ${resource}.`,
        OTHER:  `Handles ${route.method} request for ${route.route}.`
    };

    return {
        summary: `${actionMap[crud] || actionMap.OTHER} ${auth} ${dbSummary}`.trim(),
        source:  'rule_based'
    };
}

function buildCodeContext(route, callgraph, schema, dbModel) {
    const parts = [];
    if (route.controller_body) parts.push(`Controller:\n${route.controller_body.slice(0, 600)}`);
    if (route.service_body)    parts.push(`Service:\n${route.service_body.slice(0, 400)}`);
    if (callgraph.db_operations?.length) parts.push(`DB ops: ${JSON.stringify(callgraph.db_operations)}`);
    if (schema.validator_rules) parts.push(`Validation: ${JSON.stringify(schema.validator_rules).slice(0, 200)}`);
    if (dbModel) parts.push(`DB model: ${JSON.stringify(dbModel).slice(0, 200)}`);
    return parts.join('\n\n') || 'No code available';
}

function findDbModelForRoute(route, dbKnowledge) {
    if (!dbKnowledge || !dbKnowledge.models) return null;
    const resource = extractResource(route);
    if (!resource) return null;
    // Match model name to route resource (e.g. /users → User model)
    const singular = resource.replace(/s$/, '');
    const modelKey = Object.keys(dbKnowledge.models).find(k =>
        k.toLowerCase() === resource.toLowerCase() ||
        k.toLowerCase() === singular.toLowerCase()
    );
    return modelKey ? dbKnowledge.models[modelKey] : null;
}

// ═══════════════════════════════════════════════════════════════════════════════
// LEVEL 5 — Architecture Map (service dependencies, external calls)
// ═══════════════════════════════════════════════════════════════════════════════

function buildLevel5(scanResult, allFiles, rootPath) {
    const arch = {
        services:       [],
        dependencies:   [],
        shared_auth:    null,
        env_vars:       [],
        external_calls: [],
        framework:      detectFramework(allFiles, rootPath)
    };

    // Read all source files and extract HTTP calls + env vars
    const seenEnv   = new Set();
    const seenCalls = new Set();

    for (const filePath of allFiles) {
        if (!CODE_EXTENSIONS.includes(path.extname(filePath))) continue;
        let src = '';
        try { src = fs.readFileSync(filePath, 'utf8'); } catch { continue; }

        // Extract env vars
        const envRe = /process\.env\.(\w+)/g;
        let m;
        while ((m = envRe.exec(src)) !== null) {
            const name = m[1];
            if (!seenEnv.has(name)) {
                seenEnv.add(name);
                arch.env_vars.push({
                    name,
                    purpose: guessEnvPurpose(name),
                    file:    path.relative(rootPath, filePath)
                });
            }
        }

        // Extract external HTTP calls (service-to-service)
        HTTP_CLIENT_PATTERNS.forEach(pattern => {
            pattern.lastIndex = 0;
            let cm;
            while ((cm = pattern.exec(src)) !== null) {
                const url = cm[2] || cm[1] || '';
                if (!url || url.startsWith('/')) continue; // skip relative paths
                const key = url.split('?')[0];
                if (!seenCalls.has(key)) {
                    seenCalls.add(key);
                    arch.external_calls.push({
                        url:    key,
                        method: (cm[1] || 'GET').toUpperCase(),
                        file:   path.relative(rootPath, filePath),
                        type:   classifyExternalCall(key)
                    });
                }
            }
        });
    }

    // Detect shared auth patterns
    arch.shared_auth = detectSharedAuth(allFiles, rootPath);

    // Detect microservice patterns from package.json
    arch.services = detectServices(rootPath);

    // Build dependency graph from external calls
    arch.dependencies = buildDependencyMap(arch.external_calls, arch.services);

    return arch;
}

function guessEnvPurpose(name) {
    const n = name.toUpperCase();
    if (n.includes('JWT') || n.includes('SECRET') || n.includes('TOKEN')) return 'auth/secret';
    if (n.includes('DB') || n.includes('MONGO') || n.includes('SQL') || n.includes('DATABASE')) return 'database';
    if (n.includes('PORT'))                                                return 'server_config';
    if (n.includes('URL') || n.includes('HOST') || n.includes('BASE'))    return 'service_url';
    if (n.includes('KEY') || n.includes('API'))                            return 'api_key';
    if (n.includes('SMTP') || n.includes('EMAIL') || n.includes('MAIL'))  return 'email';
    if (n.includes('AWS') || n.includes('S3') || n.includes('BUCKET'))    return 'cloud_storage';
    if (n.includes('REDIS') || n.includes('CACHE'))                        return 'cache';
    return 'config';
}

function classifyExternalCall(url) {
    if (/auth|login|token/i.test(url))    return 'auth_service';
    if (/payment|stripe|razorpay/i.test(url)) return 'payment_service';
    if (/notification|email|sms/i.test(url)) return 'notification_service';
    if (/storage|s3|upload/i.test(url))   return 'storage_service';
    return 'external_service';
}

function detectSharedAuth(allFiles, rootPath) {
    for (const filePath of allFiles) {
        if (!CODE_EXTENSIONS.includes(path.extname(filePath))) continue;
        let src = '';
        try { src = fs.readFileSync(filePath, 'utf8'); } catch { continue; }
        if (/jwt\.verify|verifyToken|passport\.authenticate/i.test(src)) {
            const rel = path.relative(rootPath, filePath);
            return {
                file:   rel,
                type:   /passport/i.test(src) ? 'passport' : 'jwt',
                secret: /process\.env\.(JWT_SECRET|TOKEN_SECRET|SECRET_KEY)/i.test(src) ? 'env_based' : 'hardcoded_risk'
            };
        }
    }
    return null;
}

function detectServices(rootPath) {
    const services = [];
    try {
        const pkgPath = path.join(rootPath, 'package.json');
        if (fs.existsSync(pkgPath)) {
            const pkg = JSON.parse(fs.readFileSync(pkgPath, 'utf8'));
            services.push({
                name:    pkg.name    || path.basename(rootPath),
                version: pkg.version || 'unknown',
                main:    pkg.main    || 'index.js',
                scripts: Object.keys(pkg.scripts || {})
            });
        }
    } catch {}
    return services;
}

function buildDependencyMap(externalCalls, services) {
    return externalCalls.map(call => ({
        from:   services[0]?.name || 'this_service',
        to:     call.url,
        type:   call.type,
        method: call.method
    }));
}

function detectFramework(allFiles, rootPath) {
    try {
        const pkgPath = path.join(rootPath, 'package.json');
        if (fs.existsSync(pkgPath)) {
            const pkg = JSON.parse(fs.readFileSync(pkgPath, 'utf8'));
            const deps = { ...pkg.dependencies, ...pkg.devDependencies };
            if (deps.express)     return 'Express.js';
            if (deps.fastify)     return 'Fastify';
            if (deps.koa)         return 'Koa.js';
            if (deps.hapi)        return 'Hapi.js';
            if (deps.nestjs || deps['@nestjs/core']) return 'NestJS';
            if (deps.sails)       return 'Sails.js';
            if (deps.loopback)    return 'LoopBack';
        }
    } catch {}
    return 'Node.js';
}

// ═══════════════════════════════════════════════════════════════════════════════
// LEVEL 6 — Database Schemas (Mongoose, Sequelize, TypeORM, Prisma)
// ═══════════════════════════════════════════════════════════════════════════════

function buildLevel6(allFiles, rootPath) {
    const db = {
        orm:     null,
        models:  {},
        summary: []
    };

    for (const filePath of allFiles) {
        if (!CODE_EXTENSIONS.includes(path.extname(filePath))) continue;
        let src = '';
        try { src = fs.readFileSync(filePath, 'utf8'); } catch { continue; }

        const relFile = path.relative(rootPath, filePath);

        // Detect ORM
        if (!db.orm) {
            if (DB_PATTERNS.mongoose.detect.test(src))  db.orm = 'mongoose';
            else if (DB_PATTERNS.sequelize.detect.test(src)) db.orm = 'sequelize';
            else if (DB_PATTERNS.prisma.detect.test(src))    db.orm = 'prisma';
            else if (DB_PATTERNS.typeorm.detect.test(src))   db.orm = 'typeorm';
        }

        // Extract Mongoose schemas
        if (/new\s+(?:mongoose\.)?Schema\s*\(/.test(src)) {
            const modelName = extractMongooseModelName(src, filePath);
            const fields    = extractMongooseFields(src);
            if (modelName && fields.length > 0) {
                db.models[modelName] = {
                    file:   relFile,
                    orm:    'mongoose',
                    fields,
                    indexes:    extractIndexes(src),
                    timestamps: src.includes('timestamps: true')
                };
                db.summary.push(`${modelName} (${fields.length} fields) in ${relFile}`);
            }
        }

        // Extract Sequelize models
        if (/DataTypes\.\w+/.test(src) && /define\s*\(|Model\.init\s*\(/.test(src)) {
            const modelName = extractSequelizeModelName(src, filePath);
            const fields    = extractSequelizeFields(src);
            if (modelName && fields.length > 0) {
                db.models[modelName] = {
                    file:   relFile,
                    orm:    'sequelize',
                    fields,
                    timestamps: !src.includes('timestamps: false')
                };
                db.summary.push(`${modelName} (${fields.length} fields) in ${relFile}`);
            }
        }

        // Extract TypeORM entities
        if (/@Entity/.test(src)) {
            const modelName = extractTypeORMEntityName(src, filePath);
            const fields    = extractTypeORMFields(src);
            if (modelName) {
                db.models[modelName] = {
                    file:   relFile,
                    orm:    'typeorm',
                    fields
                };
                db.summary.push(`${modelName} (${fields.length} fields) in ${relFile}`);
            }
        }
    }

    return db;
}

function extractMongooseModelName(src, filePath) {
    const m = src.match(/(?:mongoose\.model|model)\s*\(\s*['"`](\w+)['"`]/);
    if (m) return m[1];
    // Fallback: filename
    const base = path.basename(filePath, path.extname(filePath));
    return base.charAt(0).toUpperCase() + base.slice(1).replace(/[Mm]odel$/, '');
}

function extractMongooseFields(src) {
    const fields = [];
    const seen   = new Set();

    // Pattern: fieldName: { type: String, required: true }
    const re1 = /(\w+)\s*:\s*\{[^}]*type\s*:\s*(String|Number|Boolean|Date|ObjectId|Mixed|Array|mongoose\.Schema\.Types\.\w+)[^}]*(required\s*:\s*(true|false))?[^}]*(enum\s*:\s*\[[^\]]*\])?/gi;
    let m;
    while ((m = re1.exec(src)) !== null) {
        const field = m[1];
        if (['type', 'default', 'index', 'unique', 'ref'].includes(field)) continue;
        if (seen.has(field)) continue;
        seen.add(field);
        fields.push({
            name:     field,
            type:     m[2].replace('mongoose.Schema.Types.', ''),
            required: m[3]?.includes('true') || false,
            enum:     extractArrayValues(m[5])
        });
    }

    // Pattern: fieldName: String (shorthand)
    const re2 = /(\w+)\s*:\s*(String|Number|Boolean|Date)\s*(?:,|\n)/g;
    while ((m = re2.exec(src)) !== null) {
        const field = m[1];
        if (['type', 'default', 'select'].includes(field)) continue;
        if (seen.has(field)) continue;
        seen.add(field);
        fields.push({ name: field, type: m[2], required: false });
    }

    return fields;
}

function extractSequelizeModelName(src, filePath) {
    const m = src.match(/sequelize\.define\s*\(\s*['"`](\w+)['"`]/) ||
              src.match(/class\s+(\w+)\s+extends\s+Model/);
    if (m) return m[1];
    return path.basename(filePath, path.extname(filePath));
}

function extractSequelizeFields(src) {
    const fields = [];
    const seen   = new Set();
    const re = /(\w+)\s*:\s*\{[^}]*type\s*:\s*DataTypes\.(\w+)/gi;
    let m;
    while ((m = re.exec(src)) !== null) {
        const field = m[1];
        if (seen.has(field)) continue;
        seen.add(field);
        fields.push({
            name: field,
            type: m[2],
            required: src.slice(m.index, m.index + 150).includes('allowNull: false')
        });
    }
    return fields;
}

function extractTypeORMEntityName(src, filePath) {
    const m = src.match(/class\s+(\w+)\s+extends\s+BaseEntity/) ||
              src.match(/export\s+class\s+(\w+)/);
    return m ? m[1] : path.basename(filePath, path.extname(filePath));
}

function extractTypeORMFields(src) {
    const fields = [];
    const re = /@Column[^)]*\)\s*\n\s*(\w+)\s*:\s*(\w+)/g;
    let m;
    while ((m = re.exec(src)) !== null) {
        fields.push({ name: m[1], type: m[2] });
    }
    return fields;
}

function extractIndexes(src) {
    const indexes = [];
    const re = /index\s*:\s*true|unique\s*:\s*true/g;
    let m;
    while ((m = re.exec(src)) !== null) indexes.push(m[0].split(':')[0].trim());
    return [...new Set(indexes)];
}

function extractArrayValues(str) {
    if (!str) return null;
    return str.replace(/\[|\]/g, '').split(',').map(s => s.trim().replace(/['"`]/g, ''));
}

// ═══════════════════════════════════════════════════════════════════════════════
// Combined endpoint intelligence (used by LLM for payload generation)
// ═══════════════════════════════════════════════════════════════════════════════

function buildEndpointIntelligence(knowledge) {
    const intel = {};

    (knowledge.level1_routes || []).forEach(route => {
        const key = `${route.method} ${route.route}`;

        intel[key] = {
            // Level 1
            method:        route.method,
            path:          route.route,
            auth_required: route.auth_required,
            crud:          route.is_crud,
            resource:      route.resource,
            tags:          route.tags,
            controller_file: route.controller_file,
            controller_function: route.controller_function,
            service_file: route.service_file,
            service_function: route.service_function,

            // Level 2 — Schema
            validator:     (knowledge.level2_schemas[key] || {}).validator_rules,
            required:      (knowledge.level2_schemas[key] || {}).required_fields || [],
            optional:      (knowledge.level2_schemas[key] || {}).optional_fields || [],
            payload_shape: (knowledge.level2_schemas[key] || {}).payload_fields,

            // Level 3 — Code flow
            db_operations:  ((knowledge.level3_callgraph || {})[key] || {}).db_operations,
            db_targets:      [ ...new Set((((knowledge.level3_callgraph || {})[key] || {}).db_operations || []).map(op => op.target).filter(Boolean)) ],
            status_codes:   ((knowledge.level3_callgraph || {})[key] || {}).status_codes,
            errors_handled: ((knowledge.level3_callgraph || {})[key] || {}).errors_handled,

            // Level 4 — Business logic
            summary: ((knowledge.level4_business_logic || {})[key] || {}).summary,

            // Level 6 — DB model
            db_model: findDbModelForRoute(route.route, knowledge.level6_database)
        };
    });

    return intel;
}

// ═══════════════════════════════════════════════════════════════════════════════
// File system utilities
// ═══════════════════════════════════════════════════════════════════════════════

function walkFiles(rootPath) {
    const files = [];
    function walk(dir) {
        let entries;
        try { entries = fs.readdirSync(dir); } catch { return; }
        for (const entry of entries) {
            if (SKIP_DIRS.has(entry)) continue;
            const full = path.join(dir, entry);
            let stat;
            try { stat = fs.statSync(full); } catch { continue; }
            if (stat.isDirectory()) { walk(full); continue; }
            files.push(full);
        }
    }
    walk(rootPath);
    return files;
}

// ── Export ────────────────────────────────────────────────────────────────────

module.exports = { analyzeRepository };
