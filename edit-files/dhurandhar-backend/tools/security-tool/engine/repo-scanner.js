'use strict';
/**
 * Full Repo Auto Route & Payload Scanner
 *
 * Repository-wide JS/TS route discovery engine for Dhurandhar.
 * Design goals:
 * - scan whole backend repositories, not a single route file
 * - resolve mounted prefixes and nested routers
 * - link routes to controllers/services when statically traceable
 * - extract payload/query/path/header evidence from real code usage
 * - return scan-ready data for the security engine
 *
 * Implementation note:
 * This intentionally stays dependency-free. The parser is static-analysis based
 * and prefers evidence-backed partial results over incorrect guesses.
 */

const fs = require('fs');
const path = require('path');

const { build: buildGraph, sort: sortGraph } = require('./dependency-graph');

const CODE_EXTENSIONS = ['.js', '.ts', '.mjs', '.cjs', '.jsx', '.tsx'];
const SKIP_DIRS = new Set([
    'node_modules', '.git', '.svn', '.hg', 'dist', 'build', 'coverage', 'tmp', 'temp', '.next', '.nuxt', '.turbo'
]);
const AUTH_PATTERNS = [
    /\bauthorize\b/i, /\bauth\b/i, /\bauthenticate\b/i, /\bjwt\b/i, /\bguard\b/i,
    /\bsession\b/i, /\bpassport\b/i, /\bprotected\b/i, /\bbearer\b/i
];
const HEADER_TYPE_HINTS = {
    authorization:     'string',
    'x-api-key':       'string',
    'x-client-id':     'string',
    'x-request-id':    'string',
    'cf-connecting-ip':'string',
    'x-real-ip':       'string',
    'x-forwarded-for': 'string'
};
// Generic tags applicable to any API type (REST, SaaS, e-commerce, fintech, healthcare, etc.)
const TAG_RULES = [
    { tag: 'Auth',         patterns: [/\/auth\b/i, /\/login\b/i, /\/logout\b/i, /\/register\b/i, /\/otp\b/i, /\/password\b/i, /token/i, /session/i, /\/signup\b/i] },
    { tag: 'User',         patterns: [/\/user(s)?\b/i, /\/profile\b/i, /\/account(s)?\b/i, /\/member(s)?\b/i, /\/customer(s)?\b/i] },
    { tag: 'Admin',        patterns: [/\/admin\b/i, /role/i, /permission/i, /\/manage\b/i, /\/dashboard\b/i] },
    { tag: 'Data',         patterns: [/\/data\b/i, /\/record(s)?\b/i, /\/item(s)?\b/i, /\/resource(s)?\b/i, /\/object(s)?\b/i] },
    { tag: 'Finance',      patterns: [/\/payment(s)?\b/i, /transaction/i, /wallet/i, /invoice/i, /\/order(s)?\b/i, /checkout/i, /billing/i, /subscription/i] },
    { tag: 'Upload',       patterns: [/\/upload\b/i, /\/image/i, /\/file/i, /\/photo/i, /\/media\b/i, /\/attachment/i, /s3/i, /\/document/i] },
    { tag: 'Search',       patterns: [/\/search\b/i, /\/filter\b/i, /\/query\b/i, /\/find\b/i, /\/lookup\b/i] },
    { tag: 'Notification', patterns: [/\/notif/i, /\/alert(s)?\b/i, /\/message(s)?\b/i, /\/email\b/i, /\/sms\b/i, /\/push\b/i] },
    { tag: 'Config',       patterns: [/\/config\b/i, /\/setting(s)?\b/i, /\/preference(s)?\b/i, /\/option(s)?\b/i] },
    { tag: 'Report',       patterns: [/\/report(s)?\b/i, /\/export\b/i, /\/analytic(s)?\b/i, /\/stat(s)?\b/i, /\/metric(s)?\b/i] },
    { tag: 'Health',       patterns: [/\/health\b/i, /\/status\b/i, /\/ping\b/i, /\/ready\b/i, /\/live\b/i] },
    { tag: 'Webhook',      patterns: [/\/webhook/i, /\/callback\b/i, /\/hook\b/i, /\/event(s)?\b/i] },
    { tag: 'Content',      patterns: [/\/content\b/i, /\/post(s)?\b/i, /\/article(s)?\b/i, /\/review(s)?\b/i, /\/comment(s)?\b/i, /\/feed\b/i] },
    { tag: 'Catalog',      patterns: [/\/product(s)?\b/i, /\/catalog\b/i, /\/item(s)?\b/i, /\/inventory\b/i, /\/stock\b/i, /\/collection\b/i] }
];
const SENSITIVE_RULES = [
    /\/login\b/i, /\/logout\b/i, /\/register\b/i, /\/password/i, /reset/i, /token/i, /session/i,
    /\/payment/i, /\/transaction/i, /\/order(s)?\b/i, /\/admin\b/i, /\/profile\b/i
];

function scanRepository(rootPath, options = {}) {
    const startedAt = Date.now();
    const absoluteRoot = path.resolve(rootPath || '.');
    const result = {
        ok: true,
        feature: 'Full Repo Auto Route & Payload Scanner',
        root_path: absoluteRoot,
        scanned_at: new Date().toISOString(),
        routes: [],
        stats: {
            total_routes: 0,
            methods: { GET: 0, POST: 0, PUT: 0, PATCH: 0, DELETE: 0, HEAD: 0, OPTIONS: 0 },
            auth_required_routes: 0,
            public_routes: 0,
            sensitive_routes: 0,
            by_tag: {},
            by_version: {},
        },
        files_scanned: [],
        entry_files: [],
        parse_errors: [],
        unresolved_routes: 0,
        scan_input: {
            routes: [],
            normalized_endpoints: [],
            payloads: {},
            extra_headers: {},
            order: [],
            cycles: [],
        },
        scan_ms: 0,
    };

    try {
        if (!dirExists(absoluteRoot)) {
            throw new Error(`Repository root not found: ${absoluteRoot}`);
        }

        const repo = buildRepositoryIndex(absoluteRoot, result);
        result.total_files = repo.files.length;
        result.route_files_count = repo.routeFiles.size;
        const traversed = new Set();
        const reachedFiles = new Set();
        const traces = [];

        result.entry_files = repo.entryFiles.map(f => toRelative(absoluteRoot, f));

        for (const entryFile of repo.entryFiles) {
            traverseModule(repo, entryFile, {
                prefix: '',
                middleware: [],
                entry_file: entryFile,
                stack: [],
            }, traversed, reachedFiles, traces);
        }

        // Fallback: route-like files that were not mounted from any bootstrap or index.
        for (const filePath of repo.routeFiles) {
            if (!repo.routeFiles.has(filePath)) continue;
            if (reachedFiles.has(filePath)) continue;
            traverseModule(repo, filePath, {
                prefix: guessFallbackPrefix(filePath, repo),
                middleware: [],
                entry_file: filePath,
                stack: [],
                fallback: true,
            }, traversed, reachedFiles, traces);
        }

        const deduped = mergeRouteTraces(traces, repo, absoluteRoot);
        const enriched = deduped.map(trace => enrichRoute(trace, repo, absoluteRoot));

        enriched.sort((a, b) => {
            if (a.route !== b.route) return a.route.localeCompare(b.route);
            if (a.method !== b.method) return a.method.localeCompare(b.method);
            return (a.route_line || 0) - (b.route_line || 0);
        });

        result.routes = enriched;
        result.unresolved_routes = enriched.filter(route => route.unresolved.length > 0).length;
        buildStats(result.stats, enriched);
        buildScanInput(result.scan_input, enriched);
    } catch (error) {
        result.ok = false;
        result.error = error.message;
    }

    result.scan_ms = Date.now() - startedAt;
    return result;
}

function buildRepositoryIndex(rootPath, result) {
    const files = walkCodeFiles(rootPath);
    const repo = {
        rootPath,
        files,
        routeFiles: new Set(),
        candidateRouteRoots: new Set(),
        candidateControllerRoots: new Set(),
        candidateServiceRoots: new Set(),
        bootstraps: new Set(),
        entryFiles: [],
        fileCache: new Map(),
        functionCache: new Map(),
        result,
    };

    for (const filePath of files) {
        const rel = toRelative(rootPath, filePath).replace(/\\/g, '/').toLowerCase();
        if (/(^|\/)(route|routes)(\/|$)/.test(rel)) {
            repo.routeFiles.add(filePath);
            repo.candidateRouteRoots.add(findNamedRoot(rootPath, filePath, ['routes', 'route']) || path.dirname(filePath));
        }
        if (/(^|\/)(controller|controllers)(\/|$)/.test(rel)) {
            repo.candidateControllerRoots.add(findNamedRoot(rootPath, filePath, ['controllers', 'controller']) || path.dirname(filePath));
        }
        if (/(^|\/)(service|services)(\/|$)/.test(rel)) {
            repo.candidateServiceRoots.add(findNamedRoot(rootPath, filePath, ['services', 'service']) || path.dirname(filePath));
        }
        if (isBootstrapFile(filePath)) {
            repo.bootstraps.add(filePath);
        }
    }

    const entrySet = new Set();
    for (const bootstrapFile of repo.bootstraps) {
        const info = getFileInfo(repo, bootstrapFile);
        if (info.actions.some(action => action.type === 'mount' || action.type === 'route' || action.type === 'middleware')) {
            entrySet.add(bootstrapFile);
        }
    }

    for (const routeRoot of repo.candidateRouteRoots) {
        for (const ext of CODE_EXTENSIONS) {
            const candidate = path.join(routeRoot, `index${ext}`);
            if (fileExists(candidate)) entrySet.add(candidate);
        }
    }

    if (entrySet.size === 0) {
        for (const routeFile of repo.routeFiles) entrySet.add(routeFile);
    }

    repo.entryFiles = [...entrySet];
    result.files_scanned = files.map(filePath => toRelative(rootPath, filePath));
    return repo;
}

function traverseModule(repo, filePath, state, traversed, reachedFiles, traces) {
    if (!filePath) return;
    const key = `${filePath}|${normalizeRoutePath(state.prefix)}`;
    if (traversed.has(key)) return;
    traversed.add(key);
    reachedFiles.add(filePath);

    const info = getFileInfo(repo, filePath);
    const currentMiddleware = [...state.middleware];
    let encounteredRouteOrMount = false;

    for (const action of info.actions) {
        if (action.type === 'middleware') {
            currentMiddleware.push(...action.middleware);
            continue;
        }

        if (action.type === 'mount') {
            encounteredRouteOrMount = true;
            const mountMiddleware = [...currentMiddleware, ...action.middleware];
            const nextPrefix = joinRoutePaths(state.prefix, action.prefix || '');
            if (action.targets.length === 0) {
                currentMiddleware.push(...action.middleware);
                continue;
            }
            for (const target of action.targets) {
                traverseModule(repo, target, {
                    prefix: nextPrefix,
                    middleware: mountMiddleware,
                    entry_file: state.entry_file,
                    stack: [...state.stack, filePath],
                    fallback: state.fallback || false,
                }, traversed, reachedFiles, traces);
            }
            continue;
        }

        if (action.type === 'route') {
            encounteredRouteOrMount = true;
            traces.push({
                file: filePath,
                entry_file: state.entry_file,
                fallback: state.fallback || false,
                method: action.method,
                route: joinRoutePaths(state.prefix, action.path),
                route_line: action.line,
                middleware: [...currentMiddleware, ...action.middleware],
                handlers: action.handlers,
                handler_sources: action.handler_sources,
                local_action: action,
                stack: [...state.stack],
            });
        }
    }

    if (!encounteredRouteOrMount && info.exportTargets.length > 0) {
        for (const target of info.exportTargets) {
            traverseModule(repo, target, {
                prefix: state.prefix,
                middleware: currentMiddleware,
                entry_file: state.entry_file,
                stack: [...state.stack, filePath],
                fallback: state.fallback || false,
            }, traversed, reachedFiles, traces);
        }
    }
}

function mergeRouteTraces(traces, repo, rootPath) {
    const map = new Map();
    for (const trace of traces) {
        const key = `${trace.method} ${trace.route}`;
        const existing = map.get(key);
        if (!existing) {
            map.set(key, { ...trace });
            continue;
        }

        existing.middleware = uniqueStrings([...existing.middleware, ...trace.middleware]);
        existing.handlers = existing.handlers.length >= trace.handlers.length ? existing.handlers : trace.handlers;
        existing.handler_sources = existing.handler_sources.length >= trace.handler_sources.length
            ? existing.handler_sources
            : trace.handler_sources;
        if (existing.fallback && !trace.fallback) {
            existing.file = trace.file;
            existing.entry_file = trace.entry_file;
            existing.route_line = trace.route_line;
            existing.fallback = false;
        }
        if (!existing.route_line && trace.route_line) existing.route_line = trace.route_line;
    }
    return [...map.values()];
}

function enrichRoute(trace, repo, rootPath) {
    const routeFileInfo = getFileInfo(repo, trace.file);
    const authRequired = hasAuthMiddleware(trace.middleware);
    const handlerResolution = resolveRouteHandler(trace, routeFileInfo, repo);
    const evidenceUsage = createEmptyUsage();

    collectUsageInto(evidenceUsage, analyzeRouteHandlerBodies(trace, routeFileInfo, repo));
    if (handlerResolution.controller_body) {
        collectUsageInto(evidenceUsage, extractRequestUsage(handlerResolution.controller_body, {
            filePath: handlerResolution.controller_file_abs,
            source: `controller:${handlerResolution.controller_function || 'unknown'}`,
        }));
    }
    for (const validation of handlerResolution.validation_bodies) {
        collectUsageInto(evidenceUsage, extractRequestUsage(validation.body, {
            filePath: validation.filePath,
            source: validation.source,
        }));
    }
    if (handlerResolution.service_body) {
        collectUsageInto(evidenceUsage, extractAliasUsage(handlerResolution.service_body, handlerResolution.service_param || 'payload', {
            filePath: handlerResolution.service_file_abs,
            source: `service:${handlerResolution.service_function || 'unknown'}`,
            target: 'body',
        }));
    }

    const payload = fieldMapToPayload(evidenceUsage.body);
    const queryParams = fieldMapToList(evidenceUsage.query);
    const headers = fieldMapToList(evidenceUsage.headers, true);
    const pathParams = buildPathParams(trace.route, evidenceUsage.params);
    const version = detectVersionFromRoute(trace.route, trace.file, repo);
    const tags = classifyRoute(trace.route, {
        controllerName: handlerResolution.controller_function || '',
        controllerFile: handlerResolution.controller_file || '',
        payloadKeys: Object.keys(flattenPayload(payload)),
    });
    const sensitiveReasons = getSensitiveReasons(trace, handlerResolution, tags);
    const unresolved = [];

    if (!handlerResolution.controller_file && !handlerResolution.inline_handler_found) {
        unresolved.push('controller_unresolved');
    }
    if (handlerResolution.inline_wrapper_unresolved) {
        unresolved.push('inline_wrapper_target_unresolved');
    }
    if (trace.fallback) unresolved.push('unmounted_route_fallback');

    return {
        route: normalizeRoutePath(trace.route),
        method: trace.method,
        version,
        route_file: toRelative(rootPath, trace.file),
        route_file_abs: trace.file,
        route_line: trace.route_line || null,
        entry_file: toRelative(rootPath, trace.entry_file || trace.file),
        controller_file: handlerResolution.controller_file ? toRelative(rootPath, handlerResolution.controller_file_abs) : null,
        controller_file_abs: handlerResolution.controller_file_abs || null,
        controller_function: handlerResolution.controller_function || null,
        service_file: handlerResolution.service_file ? toRelative(rootPath, handlerResolution.service_file_abs) : null,
        service_file_abs: handlerResolution.service_file_abs || null,
        service_function: handlerResolution.service_function || null,
        middleware: trace.middleware.map(cleanDisplayName),
        auth_required: authRequired,
        payload,
        query_params: queryParams,
        path_params: pathParams,
        headers,
        tags,
        sensitive: sensitiveReasons.length > 0,
        sensitive_reasons: sensitiveReasons,
        unresolved,
        evidence: {
            handlers: trace.handlers.map(cleanDisplayName),
            controller_ref: handlerResolution.handler_display || null,
            validation_sources: handlerResolution.validation_bodies.map(item => ({
                file: toRelative(rootPath, item.filePath),
                source: item.source,
            })),
        },
        // Used by deep repo intelligence. Keep capped so API payloads stay bounded.
        controller_body: capCode(handlerResolution.controller_body),
        service_body: capCode(handlerResolution.service_body),
        validation_bodies: handlerResolution.validation_bodies.map(item => ({
            filePath: item.filePath,
            source: item.source,
            body: capCode(item.body),
        })),
    };
}

function capCode(body, max = 8000) {
    if (!body) return null;
    const text = String(body);
    return text.length > max ? text.slice(0, max) + '\n/* truncated */' : text;
}

function buildStats(stats, routes) {
    for (const route of routes) {
        stats.total_routes++;
        stats.methods[route.method] = (stats.methods[route.method] || 0) + 1;
        stats.by_version[route.version] = (stats.by_version[route.version] || 0) + 1;
        if (route.auth_required) stats.auth_required_routes++;
        else stats.public_routes++;
        if (route.sensitive) stats.sensitive_routes++;
        for (const tag of route.tags) {
            stats.by_tag[tag] = (stats.by_tag[tag] || 0) + 1;
        }
    }
}

function buildScanInput(target, routes) {
    const normalizedEndpoints = [];
    const payloads = {};
    const extraHeaders = {};

    for (const route of routes) {
        const endpoint = {
            method: route.method,
            path: route.route,
            path_params: route.path_params.map(item => item.name),
            query_params: route.query_params.map(item => item.name),
            requires_auth: route.auth_required,
            requires_body: ['POST', 'PUT', 'PATCH'].includes(route.method),
            raw: `${route.method} ${route.route}`,
            tags: route.tags,
            sensitive: route.sensitive,
        };
        normalizedEndpoints.push(endpoint);

        target.routes.push({
            method: route.method,
            route: route.route,
            payload: route.payload,
            headers: route.headers,
            query_params: route.query_params,
            path_params: route.path_params,
            auth_required: route.auth_required,
            tags: route.tags,
            sensitive: route.sensitive,
        });

        if (Object.keys(route.payload).length > 0) {
            payloads[`${route.method} ${route.route}`] = buildPayloadTemplate(route.payload);
        }
        if (route.headers.length > 0) {
            extraHeaders[`${route.method} ${route.route}`] = route.headers.reduce((acc, item) => {
                acc[item.name] = placeholderForType(item.type);
                return acc;
            }, {});
        }
    }

    const { graph } = buildGraph(normalizedEndpoints);
    const { order, cycles } = sortGraph(graph, normalizedEndpoints);

    target.normalized_endpoints = normalizedEndpoints;
    target.payloads = payloads;
    target.extra_headers = extraHeaders;
    target.order = order;
    target.cycles = cycles;
}

function getFileInfo(repo, filePath) {
    if (repo.fileCache.has(filePath)) return repo.fileCache.get(filePath);

    const raw = readFileSafe(filePath, repo.result);
    const masked = maskComments(raw);
    const info = {
        filePath,
        raw,
        masked,
        imports: extractImports(filePath, masked),
        assignments: extractAssignments(masked),
        localFunctions: extractLocalFunctions(raw, masked),
        actions: [],
        exportTargets: [],
    };

    info.actions = extractActions(info);
    info.exportTargets = extractExportTargets(info);

    repo.fileCache.set(filePath, info);
    return info;
}

function extractActions(info) {
    const actions = [];
    const masked = info.masked;
    const source = info.raw;

    const directCallRe = /\b([A-Za-z_$][\w$]*)\s*\.\s*(use|get|post|put|patch|delete|head|options)\s*\(/g;
    let match;
    while ((match = directCallRe.exec(masked)) !== null) {
        const objectName = match[1];
        const method = match[2].toLowerCase();
        const openParenIndex = masked.indexOf('(', match.index);
        const closeParenIndex = findMatching(masked, openParenIndex, '(', ')');
        if (closeParenIndex < 0) continue;

        const args = source.slice(openParenIndex + 1, closeParenIndex);
        const line = getLineNumber(source, match.index);
        const parsed = method === 'use'
            ? parseUseAction(args, info, objectName, line, match.index)
            : parseRouteAction(args, info, objectName, method.toUpperCase(), line, match.index);
        if (parsed) actions.push(parsed);
        directCallRe.lastIndex = closeParenIndex + 1;
    }

    const routeChainRe = /\b([A-Za-z_$][\w$]*)\s*\.\s*route\s*\(/g;
    while ((match = routeChainRe.exec(masked)) !== null) {
        const objectName = match[1];
        const openParenIndex = masked.indexOf('(', match.index);
        const closeParenIndex = findMatching(masked, openParenIndex, '(', ')');
        if (closeParenIndex < 0) continue;

        const pathExpr = source.slice(openParenIndex + 1, closeParenIndex);
        const chainPath = evaluateStringExpression(pathExpr, info);
        if (!chainPath) continue;

        let cursor = closeParenIndex + 1;
        while (cursor < masked.length) {
            const segment = masked.slice(cursor);
            const chainMatch = segment.match(/^\s*\.\s*(get|post|put|patch|delete|head|options)\s*\(/);
            if (!chainMatch) break;
            const method = chainMatch[1].toUpperCase();
            const methodIndex = cursor + chainMatch.index + chainMatch[0].lastIndexOf('(');
            const argsOpenIndex = masked.indexOf('(', cursor);
            const argsCloseIndex = findMatching(masked, argsOpenIndex, '(', ')');
            if (argsCloseIndex < 0) break;
            const args = source.slice(argsOpenIndex + 1, argsCloseIndex);
            const splitArgs = splitTopLevel(args);
            actions.push({
                type: 'route',
                objectName,
                method,
                path: chainPath,
                middleware: splitArgs.slice(0, -1).map(normalizeHandlerExpression),
                handlers: splitArgs.map(normalizeHandlerExpression),
                handler_sources: splitArgs,
                line: getLineNumber(source, match.index),
                index: match.index,
            });
            cursor = argsCloseIndex + 1;
        }
    }

    return actions.sort((a, b) => a.index - b.index);
}

function parseUseAction(argsText, info, objectName, line, index) {
    const args = splitTopLevel(argsText).map(arg => arg.trim()).filter(Boolean);
    if (args.length === 0) return null;

    let prefix = '';
    let remaining = args;
    const firstString = evaluateStringExpression(args[0], info);
    if (firstString !== null) {
        prefix = firstString;
        remaining = args.slice(1);
    }

    const targets = [];
    const middleware = [];
    for (const arg of remaining) {
        const resolvedTargets = resolveModuleExpressions(arg, info);
        if (resolvedTargets.length > 0) {
            targets.push(...resolvedTargets);
            continue;
        }
        middleware.push(...expandHandlerExpressions(arg));
    }

    return {
        type: targets.length > 0 ? 'mount' : 'middleware',
        objectName,
        prefix,
        targets: uniqueStrings(targets),
        middleware: middleware.map(normalizeHandlerExpression),
        line,
        index,
    };
}

function parseRouteAction(argsText, info, objectName, method, line, index) {
    const args = splitTopLevel(argsText).map(arg => arg.trim()).filter(Boolean);
    if (args.length === 0) return null;
    const routePath = evaluateStringExpression(args[0], info);
    if (routePath === null) return null;

    const handlerExpressions = args.slice(1).flatMap(expandHandlerExpressions);
    if (handlerExpressions.length === 0) {
        return {
            type: 'route',
            objectName,
            method,
            path: routePath,
            middleware: [],
            handlers: [],
            handler_sources: [],
            line,
            index,
        };
    }

    return {
        type: 'route',
        objectName,
        method,
        path: routePath,
        middleware: handlerExpressions.slice(0, -1).map(normalizeHandlerExpression),
        handlers: handlerExpressions.map(normalizeHandlerExpression),
        handler_sources: handlerExpressions,
        line,
        index,
    };
}

function extractExportTargets(info) {
    const targets = [];
    const patterns = [
        /module\.exports\s*=\s*([^;]+);?/g,
        /export\s+default\s+([^;]+);?/g,
    ];
    for (const re of patterns) {
        let match;
        while ((match = re.exec(info.masked)) !== null) {
            const expr = info.raw.slice(match.index + match[0].indexOf(match[1]), match.index + match[0].indexOf(match[1]) + match[1].length);
            targets.push(...resolveModuleExpressions(expr, info));
        }
    }
    return uniqueStrings(targets);
}

function extractImports(filePath, masked) {
    const imports = {};
    let match;

    const defaultImportRe = /import\s+([A-Za-z_$][\w$]*)\s+from\s+['"`]([^'"`]+)['"`]/g;
    while ((match = defaultImportRe.exec(masked)) !== null) {
        imports[match[1]] = {
            source: match[2],
            resolved: resolveModulePath(filePath, match[2]),
            imported: 'default',
        };
    }

    const namedImportRe = /import\s*\{([^}]+)\}\s*from\s*['"`]([^'"`]+)['"`]/g;
    while ((match = namedImportRe.exec(masked)) !== null) {
        const source = match[2];
        const resolved = resolveModulePath(filePath, source);
        for (const part of match[1].split(',')) {
            const trimmed = part.trim();
            if (!trimmed) continue;
            const aliasMatch = trimmed.match(/^([A-Za-z_$][\w$]*)(?:\s+as\s+([A-Za-z_$][\w$]*))?$/);
            if (!aliasMatch) continue;
            const importedName = aliasMatch[1];
            const localName = aliasMatch[2] || importedName;
            imports[localName] = { source, resolved, imported: importedName };
        }
    }

    const requireRe = /(?:const|let|var)\s+([A-Za-z_$][\w$]*)\s*=\s*require\s*\(\s*['"`]([^'"`]+)['"`]\s*\)/g;
    while ((match = requireRe.exec(masked)) !== null) {
        imports[match[1]] = {
            source: match[2],
            resolved: resolveModulePath(filePath, match[2]),
            imported: 'default',
        };
    }

    const requireObjectRe = /(?:const|let|var)\s*\{([^}]+)\}\s*=\s*require\s*\(\s*['"`]([^'"`]+)['"`]\s*\)/g;
    while ((match = requireObjectRe.exec(masked)) !== null) {
        const source = match[2];
        const resolved = resolveModulePath(filePath, source);
        for (const part of match[1].split(',')) {
            const trimmed = part.trim();
            if (!trimmed) continue;
            const aliasMatch = trimmed.match(/^([A-Za-z_$][\w$]*)(?::\s*([A-Za-z_$][\w$]*))?$/);
            if (!aliasMatch) continue;
            const importedName = aliasMatch[1];
            const localName = aliasMatch[2] || importedName;
            imports[localName] = { source, resolved, imported: importedName };
        }
    }

    return imports;
}

function extractAssignments(masked) {
    const assignments = {};
    const assignmentRe = /(?:const|let|var)\s+([A-Za-z_$][\w$]*)\s*=\s*([^;]+);/g;
    let match;
    while ((match = assignmentRe.exec(masked)) !== null) {
        assignments[match[1]] = match[2].trim();
    }
    return assignments;
}

function extractLocalFunctions(raw, masked) {
    const functions = {};
    const patterns = [
        /function\s+([A-Za-z_$][\w$]*)\s*\(([^)]*)\)\s*\{/g,
        /(?:const|let|var)\s+([A-Za-z_$][\w$]*)\s*=\s*(?:async\s*)?\(([^)]*)\)\s*=>\s*\{/g,
        /(?:const|let|var)\s+([A-Za-z_$][\w$]*)\s*=\s*(?:async\s*)?function\s*\(([^)]*)\)\s*\{/g,
    ];

    for (const re of patterns) {
        let match;
        while ((match = re.exec(masked)) !== null) {
            const bodyStart = masked.indexOf('{', match.index);
            const bodyEnd = findMatching(masked, bodyStart, '{', '}');
            if (bodyStart < 0 || bodyEnd < 0) continue;
            functions[match[1]] = {
                params: splitTopLevel(match[2]).map(part => part.trim()).filter(Boolean),
                body: raw.slice(bodyStart + 1, bodyEnd),
                line: getLineNumber(raw, match.index),
            };
        }
    }
    return functions;
}

function resolveModuleExpressions(expr, info) {
    const value = String(expr || '').trim();
    if (!value) return [];

    if (value.startsWith('[') && value.endsWith(']')) {
        return uniqueStrings(splitTopLevel(value.slice(1, -1)).flatMap(item => resolveModuleExpressions(item, info)));
    }

    const literalRequire = value.match(/^require\s*\(\s*['"`]([^'"`]+)['"`]\s*\)$/);
    if (literalRequire) {
        const resolved = resolveModulePath(info.filePath, literalRequire[1]);
        return resolved ? [resolved] : [];
    }

    if (info.assignments[value]) {
        return resolveModuleExpressions(info.assignments[value], info);
    }

    if (info.imports[value] && info.imports[value].resolved) {
        return [info.imports[value].resolved];
    }

    return [];
}

function evaluateStringExpression(expr, info) {
    const value = String(expr || '').trim();
    if (!value) return null;

    if ((value.startsWith('`') && value.endsWith('`') && !value.includes('${')) ||
        ((value.startsWith('\'') && value.endsWith('\'')) || (value.startsWith('"') && value.endsWith('"')))) {
        return normalizeRoutePath(value.slice(1, -1));
    }

    if (info.assignments[value]) {
        return evaluateStringExpression(info.assignments[value], info);
    }

    return null;
}

function resolveRouteHandler(trace, routeFileInfo, repo) {
    const resolution = {
        handler_display: null,
        controller_file: null,
        controller_file_abs: null,
        controller_function: null,
        controller_body: null,
        service_file: null,
        service_file_abs: null,
        service_function: null,
        service_body: null,
        service_param: null,
        inline_handler_found: false,
        inline_wrapper_unresolved: false,
        validation_bodies: [],
    };

    const handlers = trace.handler_sources.length > 0 ? trace.handler_sources : trace.handlers;
    for (let i = handlers.length - 1; i >= 0; i--) {
        const expr = handlers[i];
        const candidate = resolveHandlerExpression(expr, routeFileInfo, repo);
        if (!candidate) continue;

        resolution.handler_display = candidate.display;
        if (candidate.inline_body) resolution.inline_handler_found = true;
        if (candidate.controller_file_abs) {
            resolution.controller_file_abs = candidate.controller_file_abs;
            resolution.controller_file = candidate.controller_file_abs;
            resolution.controller_function = candidate.controller_function;
            resolution.controller_body = candidate.controller_body;
            resolution.validation_bodies = candidate.validation_bodies || [];
            if (candidate.service_file_abs) {
                resolution.service_file_abs = candidate.service_file_abs;
                resolution.service_file = candidate.service_file_abs;
                resolution.service_function = candidate.service_function;
                resolution.service_body = candidate.service_body;
                resolution.service_param = candidate.service_param;
            }
            return resolution;
        }

        if (candidate.inline_body) {
            const nested = resolveNestedCalls(candidate.inline_body, routeFileInfo, repo);
            resolution.validation_bodies = nested.validation_bodies;
            if (nested.controller_file_abs) {
                resolution.controller_file_abs = nested.controller_file_abs;
                resolution.controller_file = nested.controller_file_abs;
                resolution.controller_function = nested.controller_function;
                resolution.controller_body = nested.controller_body;
                resolution.service_file_abs = nested.service_file_abs;
                resolution.service_file = nested.service_file_abs;
                resolution.service_function = nested.service_function;
                resolution.service_body = nested.service_body;
                resolution.service_param = nested.service_param;
                return resolution;
            }
            resolution.inline_wrapper_unresolved = true;
        }
    }

    return resolution;
}

function resolveHandlerExpression(expr, info, repo) {
    const value = String(expr || '').trim();
    if (!value) return null;

    if (looksLikeFunctionExpression(value)) {
        return {
            display: 'inline_handler',
            inline_body: extractBodyFromFunctionExpression(value),
        };
    }

    const localFn = info.localFunctions[value];
    if (localFn) {
        return {
            display: value,
            inline_body: localFn.body,
        };
    }

    const memberMatch = value.match(/^([A-Za-z_$][\w$]*)\s*\.\s*([A-Za-z_$][\w$]*)$/);
    if (memberMatch) {
        const objectName = memberMatch[1];
        const functionName = memberMatch[2];
        const imported = info.imports[objectName];
        if (imported && imported.resolved) {
            return resolveFunctionReference(imported.resolved, functionName, repo, value);
        }
    }

    const imported = info.imports[value];
    if (imported && imported.resolved) {
        const targetName = imported.imported === 'default' ? null : imported.imported;
        return resolveFunctionReference(imported.resolved, targetName || value, repo, value, imported.imported === 'default');
    }

    return null;
}

function resolveNestedCalls(body, info, repo) {
    const result = {
        controller_file_abs: null,
        controller_function: null,
        controller_body: null,
        service_file_abs: null,
        service_function: null,
        service_body: null,
        service_param: null,
        validation_bodies: [],
    };

    const calls = extractImportedCalls(body, info);
    for (const call of calls) {
        if (call.kind === 'validation') {
            const validationFn = resolveFunctionReference(call.filePath, call.functionName, repo, call.display, call.defaultImport);
            if (validationFn && validationFn.controller_body) {
                result.validation_bodies.push({
                    filePath: call.filePath,
                    source: call.display,
                    body: validationFn.controller_body,
                });
            }
            continue;
        }
        if (call.kind === 'controller') {
            const resolved = resolveFunctionReference(call.filePath, call.functionName, repo, call.display, call.defaultImport);
            if (resolved && resolved.controller_file_abs) {
                return { ...result, ...resolved };
            }
        }
        if (call.kind === 'service' && !result.service_file_abs) {
            const resolved = resolveFunctionReference(call.filePath, call.functionName, repo, call.display, call.defaultImport);
            if (resolved && resolved.controller_body) {
                result.service_file_abs = resolved.controller_file_abs;
                result.service_function = resolved.controller_function;
                result.service_body = resolved.controller_body;
                result.service_param = resolved.primary_param || 'payload';
            }
        }
    }

    return result;
}

function resolveFunctionReference(filePath, functionName, repo, displayName, defaultImport = false) {
    if (!filePath) return null;
    const fileRole = classifyFileRole(filePath);
    const resolvedFn = findFunctionDefinition(repo, filePath, functionName, defaultImport);
    if (!resolvedFn) return null;

    const response = {
        display: displayName,
        controller_file_abs: filePath,
        controller_function: resolvedFn.name,
        controller_body: resolvedFn.body,
        primary_param: resolvedFn.params[0] || null,
        validation_bodies: [],
    };

    if (fileRole === 'service') {
        response.service_file_abs = filePath;
        response.service_function = resolvedFn.name;
        response.service_body = resolvedFn.body;
        response.service_param = resolvedFn.params[0] || null;
        return response;
    }

    const fileInfo = getFileInfo(repo, filePath);
    const nested = traceNestedReferences(resolvedFn.body, fileInfo, repo, resolvedFn);
    response.validation_bodies = nested.validation_bodies;
    if (nested.service_file_abs) {
        response.service_file_abs = nested.service_file_abs;
        response.service_function = nested.service_function;
        response.service_body = nested.service_body;
        response.service_param = nested.service_param;
    }
    return response;
}

function traceNestedReferences(body, fileInfo, repo) {
    const result = { validation_bodies: [] };
    const calls = extractImportedCalls(body, fileInfo);
    for (const call of calls) {
        const resolved = resolveFunctionReference(call.filePath, call.functionName, repo, call.display, call.defaultImport);
        if (!resolved) continue;

        if (call.kind === 'validation') {
            result.validation_bodies.push({
                filePath: call.filePath,
                source: call.display,
                body: resolved.controller_body,
            });
            continue;
        }

        if (call.kind === 'service' && !result.service_file_abs) {
            result.service_file_abs = resolved.controller_file_abs;
            result.service_function = resolved.controller_function;
            result.service_body = resolved.controller_body;
            result.service_param = resolved.primary_param || 'payload';
        }
    }
    return result;
}

function findFunctionDefinition(repo, filePath, functionName, defaultImport = false) {
    const cacheKey = `${filePath}|${functionName || 'default'}|${defaultImport ? 'default' : 'named'}`;
    if (repo.functionCache.has(cacheKey)) return repo.functionCache.get(cacheKey);

    const raw = readFileSafe(filePath, repo.result);
    const masked = maskComments(raw);
    const candidates = [];

    if (functionName) {
        candidates.push(
            new RegExp(`exports\\.${escapeRegExp(functionName)}\\s*=\\s*(?:async\\s+)?function\\s*\\(([^)]*)\\)\\s*\\{`, 'g'),
            new RegExp(`module\\.exports\\.${escapeRegExp(functionName)}\\s*=\\s*(?:async\\s+)?function\\s*\\(([^)]*)\\)\\s*\\{`, 'g'),
            new RegExp(`(?:const|let|var)\\s+${escapeRegExp(functionName)}\\s*=\\s*(?:async\\s*)?function\\s*\\(([^)]*)\\)\\s*\\{`, 'g'),
            new RegExp(`(?:const|let|var)\\s+${escapeRegExp(functionName)}\\s*=\\s*(?:async\\s*)?\\(([^)]*)\\)\\s*=>\\s*\\{`, 'g'),
            new RegExp(`function\\s+${escapeRegExp(functionName)}\\s*\\(([^)]*)\\)\\s*\\{`, 'g'),
            new RegExp(`(?:async\\s+)?${escapeRegExp(functionName)}\\s*\\(([^)]*)\\)\\s*\\{`, 'g'),
            new RegExp(`static\\s+(?:async\\s+)?${escapeRegExp(functionName)}\\s*\\(([^)]*)\\)\\s*\\{`, 'g'),
            new RegExp(`${escapeRegExp(functionName)}\\s*:\\s*(?:async\\s*)?function\\s*\\(([^)]*)\\)\\s*\\{`, 'g'),
            new RegExp(`${escapeRegExp(functionName)}\\s*:\\s*(?:async\\s*)?\\(([^)]*)\\)\\s*=>\\s*\\{`, 'g')
        );
    }

    if (defaultImport) {
        const defaultClassMatch = masked.match(/class\s+([A-Za-z_$][\w$]*)/);
        if (defaultClassMatch && functionName) {
            candidates.unshift(new RegExp(`static\\s+(?:async\\s+)?${escapeRegExp(functionName)}\\s*\\(([^)]*)\\)\\s*\\{`, 'g'));
        }
        candidates.unshift(
            /export\s+default\s+(?:async\s+)?function\s*([A-Za-z_$][\w$]*)?\s*\(([^)]*)\)\s*\{/g
        );
    }

    for (const re of candidates) {
        re.lastIndex = 0;
        const match = re.exec(masked);
        if (!match) continue;
        const bodyStart = masked.indexOf('{', match.index);
        const bodyEnd = findMatching(masked, bodyStart, '{', '}');
        if (bodyStart < 0 || bodyEnd < 0) continue;
        const paramsIndex = match.length > 2 ? 2 : 1;
        const params = splitTopLevel(match[paramsIndex] || '').map(part => part.trim()).filter(Boolean);
        const name = functionName || match[1] || 'default';
        const found = {
            name,
            params,
            body: raw.slice(bodyStart + 1, bodyEnd),
        };
        repo.functionCache.set(cacheKey, found);
        return found;
    }

    repo.functionCache.set(cacheKey, null);
    return null;
}

function analyzeRouteHandlerBodies(trace, routeFileInfo, repo) {
    const usage = createEmptyUsage();
    const handlers = trace.handler_sources.length > 0 ? trace.handler_sources : trace.handlers;
    for (const expr of handlers) {
        if (looksLikeFunctionExpression(expr)) {
            collectUsageInto(usage, extractRequestUsage(extractBodyFromFunctionExpression(expr), {
                filePath: routeFileInfo.filePath,
                source: 'route:inline_handler',
            }));
            continue;
        }
        const localFn = routeFileInfo.localFunctions[expr];
        if (localFn) {
            collectUsageInto(usage, extractRequestUsage(localFn.body, {
                filePath: routeFileInfo.filePath,
                source: `route:${expr}`,
            }));
        }
    }
    return usage;
}

function extractImportedCalls(body, fileInfo) {
    const calls = [];
    const memberRe = /\b([A-Za-z_$][\w$]*)\s*\.\s*([A-Za-z_$][\w$]*)\s*\(/g;
    let match;
    while ((match = memberRe.exec(body)) !== null) {
        const imported = fileInfo.imports[match[1]];
        if (!imported || !imported.resolved) continue;
        const role = classifyFileRole(imported.resolved);
        if (role === 'route') continue;
        calls.push({
            kind: role,
            filePath: imported.resolved,
            functionName: match[2],
            display: `${match[1]}.${match[2]}`,
            defaultImport: imported.imported === 'default',
        });
    }

    const directCallRe = /\b([A-Za-z_$][\w$]*)\s*\(/g;
    while ((match = directCallRe.exec(body)) !== null) {
        const name = match[1];
        const imported = fileInfo.imports[name];
        if (!imported || !imported.resolved) continue;
        const role = classifyFileRole(imported.resolved);
        if (role === 'route') continue;
        calls.push({
            kind: role,
            filePath: imported.resolved,
            functionName: imported.imported === 'default' ? name : imported.imported,
            display: name,
            defaultImport: imported.imported === 'default',
        });
    }

    return dedupeCalls(calls);
}

function dedupeCalls(calls) {
    const seen = new Set();
    return calls.filter(call => {
        const key = `${call.kind}|${call.filePath}|${call.functionName}|${call.display}`;
        if (seen.has(key)) return false;
        seen.add(key);
        return true;
    });
}

function extractRequestUsage(body, meta = {}) {
    const usage = createEmptyUsage();
    const aliases = {
        body: new Set(['req.body']),
        query: new Set(['req.query']),
        params: new Set(['req.params']),
        headers: new Set(['req.headers']),
    };
    const destructuredAliases = {
        body: {},
        query: {},
        params: {},
        headers: {},
    };

    const destructureRe = /(?:const|let|var)\s*\{([^}]+)\}\s*=\s*(req\.(?:body|query|params|headers)|[A-Za-z_$][\w$]*)/g;
    let match;
    while ((match = destructureRe.exec(body)) !== null) {
        const root = classifyAliasRoot(match[2], aliases);
        if (!root) continue;
        for (const part of splitTopLevel(match[1])) {
            const cleaned = part.trim().replace(/\s*=.+$/, '');
            if (!cleaned) continue;
            const aliasMatch = cleaned.match(/^([A-Za-z_$][\w$]*)(?::\s*([A-Za-z_$][\w$]*))?$/);
            if (!aliasMatch) continue;
            const fieldName = aliasMatch[1];
            const localName = aliasMatch[2] || fieldName;
            destructuredAliases[root][localName] = fieldName;
            upsertField(usage[root], fieldName, inferFieldType(fieldName), false, meta);
        }
    }

    const aliasRe = /(?:const|let|var)\s+([A-Za-z_$][\w$]*)\s*=\s*(req\.(?:body|query|params|headers))(?:\s+as\s+[A-Za-z_$][\w$<>, ]+)?/g;
    while ((match = aliasRe.exec(body)) !== null) {
        const localName = match[1];
        const rootExpr = match[2];
        const root = rootExpr.replace('req.', '');
        aliases[root].add(localName);
    }

    collectDirectAccesses(usage.body, body, aliases.body, meta);
    collectDirectAccesses(usage.query, body, aliases.query, meta);
    collectDirectAccesses(usage.params, body, aliases.params, meta);
    collectHeaderAccesses(usage.headers, body, aliases.headers, meta);
    collectGetHeaderCalls(usage.headers, body, meta);
    markDestructuredRequired(body, destructuredAliases, usage);
    inferTypesFromBody(body, destructuredAliases, usage);
    collectSchemaHints(body, usage, meta);

    return usage;
}

function extractAliasUsage(body, rootAlias, meta = {}) {
    const usage = createEmptyUsage();
    const aliases = new Set([rootAlias]);
    const aliasRe = new RegExp(`(?:const|let|var)\\s+([A-Za-z_$][\\w$]*)\\s*=\\s*${escapeRegExp(rootAlias)}(?:\\s+as\\s+[A-Za-z_$][\\w$<>, ]+)?`, 'g');
    let match;
    while ((match = aliasRe.exec(body)) !== null) aliases.add(match[1]);
    collectDirectAccesses(usage.body, body, aliases, meta);
    inferTypesFromBody(body, { body: {} }, usage);
    return usage;
}

function collectDirectAccesses(targetMap, body, aliases, meta) {
    for (const alias of aliases) {
        const re = new RegExp(`\\b${escapeRegExp(alias)}(?:\\?\\.|\\.)(([A-Za-z_$][\\w$]*)(?:(?:\\?\\.|\\.)[A-Za-z_$][\\w$]*)*)`, 'g');
        let match;
        while ((match = re.exec(body)) !== null) {
            const fieldPath = normalizeOptionalPath(match[1]);
            if (!fieldPath) continue;
            upsertField(targetMap, fieldPath, inferFieldType(fieldPath.split('.').pop()), false, meta);
        }

        const bracketRe = new RegExp(`\\b${escapeRegExp(alias)}\\s*\\[\\s*['"\`]([^'"\`]+)['"\`]\\s*\\]`, 'g');
        while ((match = bracketRe.exec(body)) !== null) {
            upsertField(targetMap, match[1], inferFieldType(match[1]), false, meta);
        }
    }
}

function collectHeaderAccesses(targetMap, body, aliases, meta) {
    collectDirectAccesses(targetMap, body, aliases, meta);
    for (const key of Object.keys(targetMap)) {
        if (targetMap[key].type === 'unknown') {
            targetMap[key].type = HEADER_TYPE_HINTS[key.toLowerCase()] || 'string';
        }
    }
}

function collectGetHeaderCalls(targetMap, body, meta) {
    const re = /\breq\.(?:get|header)\(\s*['"`]([^'"`]+)['"`]\s*\)/g;
    let match;
    while ((match = re.exec(body)) !== null) {
        const headerName = match[1].toLowerCase();
        upsertField(targetMap, headerName, HEADER_TYPE_HINTS[headerName] || 'string', false, meta);
    }
}

function collectSchemaHints(body, usage, meta) {
    const expressValidatorRe = /\b(?:body|query|param|header)\(\s*['"`]([^'"`]+)['"`]\s*\)([\s\S]{0,120}?)(?:\.notEmpty\(\)|\.exists\(\)|\.is[A-Z]\w+\(\)|\.optional\(\))/g;
    let match;
    while ((match = expressValidatorRe.exec(body)) !== null) {
        const fieldName = match[1];
        const chain = match[2] || '';
        const target = body.includes(`body('${fieldName}')`) || body.includes(`body("${fieldName}")`) ? usage.body
            : body.includes(`query('${fieldName}')`) || body.includes(`query("${fieldName}")`) ? usage.query
            : body.includes(`param('${fieldName}')`) || body.includes(`param("${fieldName}")`) ? usage.params
            : usage.headers;
        upsertField(target, fieldName, inferValidatorType(chain) || inferFieldType(fieldName), /\.notEmpty\(\)|\.exists\(\)/.test(chain), meta);
    }

    const joiKeyRe = /([A-Za-z_$][\w$]*)\s*:\s*(?:Joi|z|yup)\.(string|number|boolean|array|object)\([^)]*\)([\s\S]{0,80}?)(?:,|\n|\})/g;
    while ((match = joiKeyRe.exec(body)) !== null) {
        upsertField(usage.body, match[1], normalizeSchemaType(match[2]), /\.required\(\)/.test(match[3] || ''), meta);
    }
}

function markDestructuredRequired(body, destructuredAliases, usage) {
    for (const [root, aliases] of Object.entries(destructuredAliases)) {
        for (const [localName, fieldName] of Object.entries(aliases)) {
            const requiredRe = new RegExp(`if\\s*\\(\\s*!${escapeRegExp(localName)}\\s*\\)`, 'g');
            if (requiredRe.test(body)) {
                upsertField(usage[root], fieldName, usage[root][fieldName]?.type || inferFieldType(fieldName), true);
            }
        }
    }

    const directRequiredPatterns = [
        { root: 'body', re: /if\s*\(\s*!req\.body(?:\?\.|\.)([A-Za-z_$][\w$]*(?:\.[A-Za-z_$][\w$]*)*)\s*\)/g },
        { root: 'query', re: /if\s*\(\s*!req\.query(?:\?\.|\.)([A-Za-z_$][\w$]*(?:\.[A-Za-z_$][\w$]*)*)\s*\)/g },
        { root: 'params', re: /if\s*\(\s*!req\.params(?:\?\.|\.)([A-Za-z_$][\w$]*(?:\.[A-Za-z_$][\w$]*)*)\s*\)/g },
    ];
    for (const pattern of directRequiredPatterns) {
        let match;
        while ((match = pattern.re.exec(body)) !== null) {
            const fieldPath = normalizeOptionalPath(match[1]);
            upsertField(usage[pattern.root], fieldPath, usage[pattern.root][fieldPath]?.type || inferFieldType(fieldPath), true);
        }
    }
}

function inferTypesFromBody(body, destructuredAliases, usage) {
    for (const [root, aliases] of Object.entries(destructuredAliases)) {
        for (const [localName, fieldName] of Object.entries(aliases)) {
            const patterns = [
                { re: new RegExp(`Boolean\\(\\s*${escapeRegExp(localName)}\\s*\\)`), type: 'boolean' },
                { re: new RegExp(`Number\\(\\s*${escapeRegExp(localName)}\\s*\\)`), type: 'number' },
                { re: new RegExp(`parseInt\\(\\s*${escapeRegExp(localName)}\\s*,?`), type: 'number' },
                { re: new RegExp(`Array\\.isArray\\(\\s*${escapeRegExp(localName)}\\s*\\)`), type: 'array' },
            ];
            for (const pattern of patterns) {
                if (pattern.re.test(body)) {
                    upsertField(usage[root], fieldName, pattern.type, usage[root][fieldName]?.required || false);
                }
            }
        }
    }
}

function buildPathParams(routePath, discovered) {
    const result = [];
    const seen = new Set();
    const re = /:([A-Za-z_$][\w$]*)/g;
    let match;
    while ((match = re.exec(routePath)) !== null) {
        const name = match[1];
        const existing = discovered[name];
        result.push({
            name,
            type: existing?.type || 'string',
            required: true,
            source: existing?.evidence?.[0]?.source || 'route_path',
        });
        seen.add(name);
    }
    for (const [name, meta] of Object.entries(discovered)) {
        if (seen.has(name)) continue;
        result.push({
            name,
            type: meta.type || 'string',
            required: meta.required !== false,
            source: meta.evidence?.[0]?.source || 'code_usage',
        });
    }
    return result;
}

function fieldMapToPayload(fieldMap) {
    const payload = {};
    const entries = Object.entries(fieldMap).sort(([a], [b]) => a.localeCompare(b));
    for (const [fieldPath, meta] of entries) {
        assignNested(payload, fieldPath.split('.'), meta.type || 'unknown');
    }
    return payload;
}

function fieldMapToList(fieldMap) {
    return Object.entries(fieldMap)
        .sort(([a], [b]) => a.localeCompare(b))
        .map(([name, meta]) => ({
            name,
            type: meta.type || 'unknown',
            required: !!meta.required,
            source: meta.evidence?.[0]?.source || 'code_usage',
        }));
}

function classifyRoute(routePath, context = {}) {
    const tags = [];
    const haystack = [routePath, context.controllerName, context.controllerFile, ...(context.payloadKeys || [])].join(' ').toLowerCase();
    for (const rule of TAG_RULES) {
        if (rule.patterns.some(pattern => pattern.test(haystack))) {
            tags.push(rule.tag);
        }
    }
    return tags.length > 0 ? uniqueStrings(tags) : ['General'];
}

function getSensitiveReasons(trace, handlerResolution, tags) {
    const reasons = [];
    if (['DELETE', 'PUT', 'PATCH'].includes(trace.method)) reasons.push(`method:${trace.method}`);
    if (SENSITIVE_RULES.some(rule => rule.test(trace.route))) reasons.push('path_sensitive_pattern');
    if (tags.includes('Auth') || tags.includes('Payments') || tags.includes('Admin')) reasons.push(`tag:${tags.find(tag => ['Auth', 'Payments', 'Admin'].includes(tag))}`);
    if ((handlerResolution.controller_function || '').match(/login|register|password|token|delete|update/i)) {
        reasons.push('controller_sensitive_pattern');
    }
    return uniqueStrings(reasons);
}

function hasAuthMiddleware(middlewareList) {
    return middlewareList.some(item => AUTH_PATTERNS.some(pattern => pattern.test(String(item))));
}

function buildPayloadTemplate(payload) {
    if (payload === null || typeof payload !== 'object' || Array.isArray(payload)) {
        return placeholderForType(String(payload));
    }
    const template = {};
    for (const [key, value] of Object.entries(payload)) {
        if (value && typeof value === 'object' && !Array.isArray(value)) {
            template[key] = buildPayloadTemplate(value);
        } else {
            template[key] = placeholderForType(value);
        }
    }
    return template;
}

function placeholderForType(type) {
    if (typeof type !== 'string') return null;
    const normalized = type.toLowerCase();
    if (normalized.includes('email')) return 'test@example.com';
    if (normalized.includes('password')) return 'TestPassword123!';
    if (normalized.includes('phone')) return '+6281234567890';
    if (normalized === 'number') return 1;
    if (normalized === 'boolean') return true;
    if (normalized === 'array') return [];
    if (normalized === 'object') return {};
    return 'test_value';
}

function inferFieldType(name) {
    const field = String(name || '').toLowerCase();
    if (!field) return 'unknown';
    if (/password|pwd|pass/.test(field)) return 'string';
    if (/email/.test(field)) return 'string';
    if (/phone|mobile|contact/.test(field)) return 'string';
    if (/count|page|limit|offset|qty|quantity|amount|price|score|rating|total/.test(field)) return 'number';
    if (/^is_|^has_|enabled|active|visible|deleted|verified|admin/.test(field)) return 'boolean';
    if (/list|items|ids|images|files/.test(field)) return 'array';
    if (/meta|payload|profile|address|config|settings|data/.test(field)) return 'object';
    return 'unknown';
}

function inferValidatorType(chain) {
    if (/\.isInt\(\)|\.toInt\(\)|\.isNumeric\(\)/.test(chain)) return 'number';
    if (/\.isBoolean\(\)|\.toBoolean\(\)/.test(chain)) return 'boolean';
    if (/\.isArray\(\)/.test(chain)) return 'array';
    if (/\.isObject\(\)/.test(chain)) return 'object';
    return 'string';
}

function normalizeSchemaType(type) {
    const t = String(type || '').toLowerCase();
    if (['string', 'number', 'boolean', 'array', 'object'].includes(t)) return t;
    return 'unknown';
}

function normalizeHandlerExpression(expr) {
    return cleanDisplayName(String(expr || '').trim()) || 'anonymous';
}

function cleanDisplayName(value) {
    const trimmed = String(value || '').trim().replace(/\s+/g, ' ');
    if (looksLikeFunctionExpression(trimmed)) return 'inline_handler';
    return trimmed;
}

function looksLikeFunctionExpression(expr) {
    const value = String(expr || '').trim();
    return /^(?:async\s+)?function\b/.test(value) || /=>\s*\{/.test(value) || /\(\s*req\s*,\s*res/.test(value);
}

function extractBodyFromFunctionExpression(expr) {
    const value = String(expr || '');
    const openBrace = value.indexOf('{');
    if (openBrace < 0) return value;
    const closeBrace = findMatching(value, openBrace, '{', '}');
    if (closeBrace < 0) return value.slice(openBrace + 1);
    return value.slice(openBrace + 1, closeBrace);
}

function expandHandlerExpressions(expr) {
    const value = String(expr || '').trim();
    if (!value) return [];
    if (value.startsWith('[') && value.endsWith(']')) {
        return splitTopLevel(value.slice(1, -1)).flatMap(item => expandHandlerExpressions(item));
    }
    return [value];
}

function createEmptyUsage() {
    return { body: {}, query: {}, params: {}, headers: {} };
}

function collectUsageInto(target, incoming) {
    for (const key of ['body', 'query', 'params', 'headers']) {
        for (const [field, meta] of Object.entries(incoming[key] || {})) {
            upsertField(target[key], field, meta.type, meta.required, ...(meta.evidence || []));
        }
    }
}

function upsertField(targetMap, fieldPath, type = 'unknown', required = false, ...evidenceItems) {
    if (!fieldPath) return;
    if (!targetMap[fieldPath]) {
        targetMap[fieldPath] = { type: type || 'unknown', required: !!required, evidence: [] };
    }
    if (targetMap[fieldPath].type === 'unknown' && type && type !== 'unknown') {
        targetMap[fieldPath].type = type;
    }
    if (required) targetMap[fieldPath].required = true;
    for (const item of evidenceItems.flat()) {
        if (item && typeof item === 'object') targetMap[fieldPath].evidence.push(item);
    }
}

function assignNested(obj, parts, value) {
    let cursor = obj;
    for (let i = 0; i < parts.length; i++) {
        const part = parts[i];
        if (i === parts.length - 1) {
            cursor[part] = value;
            return;
        }
        if (!cursor[part] || typeof cursor[part] !== 'object' || Array.isArray(cursor[part])) {
            cursor[part] = {};
        }
        cursor = cursor[part];
    }
}

function flattenPayload(payload, prefix = '', out = {}) {
    for (const [key, value] of Object.entries(payload || {})) {
        const current = prefix ? `${prefix}.${key}` : key;
        if (value && typeof value === 'object' && !Array.isArray(value)) {
            flattenPayload(value, current, out);
        } else {
            out[current] = value;
        }
    }
    return out;
}

function detectVersionFromRoute(routePath, filePath, repo) {
    const routeMatch = routePath.match(/^\/(v\d+)(?:\/|$)/i);
    if (routeMatch) return routeMatch[1].toLowerCase();

    const rel = toRelative(repo.rootPath, filePath).replace(/\\/g, '/');
    const fileMatch = rel.match(/\/(v\d+)(?:\/|$)/i);
    if (fileMatch) return fileMatch[1].toLowerCase();
    return 'default';
}

function guessFallbackPrefix(filePath, repo) {
    const rel = toRelative(repo.rootPath, filePath).replace(/\\/g, '/');
    const match = rel.match(/\/(v\d+)(?:\/|$)/i);
    return match ? `/${match[1].toLowerCase()}` : '';
}

function normalizeOptionalPath(value) {
    return String(value || '').replace(/\?\./g, '.').replace(/^\./, '').replace(/\.+/g, '.');
}

function normalizeRoutePath(value) {
    if (value === null || value === undefined) return '/';
    const trimmed = String(value).trim();
    if (!trimmed) return '/';
    const withSlash = trimmed.startsWith('/') ? trimmed : `/${trimmed}`;
    return withSlash.replace(/\/+/g, '/').replace(/\/$/, '') || '/';
}

function joinRoutePaths(base, local) {
    const joined = `${normalizeRoutePath(base)}/${String(local || '').replace(/^\/+/, '')}`;
    return normalizeRoutePath(joined);
}

function walkCodeFiles(rootPath) {
    const results = [];
    const stack = [rootPath];
    while (stack.length > 0) {
        const current = stack.pop();
        let entries = [];
        try {
            entries = fs.readdirSync(current, { withFileTypes: true });
        } catch {
            continue;
        }
        for (const entry of entries) {
            if (entry.name.startsWith('.') && entry.name !== '.env') continue;
            const fullPath = path.join(current, entry.name);
            if (entry.isDirectory()) {
                if (SKIP_DIRS.has(entry.name)) continue;
                stack.push(fullPath);
                continue;
            }
            if (CODE_EXTENSIONS.includes(path.extname(entry.name))) {
                results.push(fullPath);
            }
        }
    }
    return results;
}

function resolveModulePath(fromFile, request) {
    if (!request || !request.startsWith('.')) return null;
    const base = path.resolve(path.dirname(fromFile), request);
    const candidates = [
        base,
        ...CODE_EXTENSIONS.map(ext => `${base}${ext}`),
        ...CODE_EXTENSIONS.map(ext => path.join(base, `index${ext}`)),
    ];
    for (const candidate of candidates) {
        if (fileExists(candidate)) return candidate;
    }
    return null;
}

function classifyFileRole(filePath) {
    const normalized = filePath.replace(/\\/g, '/').toLowerCase();
    if (/(^|\/)(controller|controllers)(\/|$)/.test(normalized)) return 'controller';
    if (/(^|\/)(service|services)(\/|$)/.test(normalized)) return 'service';
    if (/(^|\/)(validation|validations|validator|validators|middleware|middlewares)(\/|$)/.test(normalized)) return 'validation';
    if (/(^|\/)(route|routes)(\/|$)/.test(normalized)) return 'route';
    return 'unknown';
}

function classifyAliasRoot(expr, aliases) {
    if (expr === 'req.body' || aliases.body.has(expr)) return 'body';
    if (expr === 'req.query' || aliases.query.has(expr)) return 'query';
    if (expr === 'req.params' || aliases.params.has(expr)) return 'params';
    if (expr === 'req.headers' || aliases.headers.has(expr)) return 'headers';
    return null;
}

function isBootstrapFile(filePath) {
    const base = path.basename(filePath).toLowerCase();
    return ['server.js', 'server.ts', 'app.js', 'app.ts', 'index.js', 'index.ts', 'main.js', 'main.ts'].includes(base);
}

function readFileSafe(filePath, result) {
    try {
        return fs.readFileSync(filePath, 'utf8');
    } catch (error) {
        if (result) {
            result.parse_errors.push({ file: filePath, error: error.message });
        }
        return '';
    }
}

function dirExists(targetPath) {
    try { return fs.statSync(targetPath).isDirectory(); } catch { return false; }
}

function fileExists(targetPath) {
    try { return fs.statSync(targetPath).isFile(); } catch { return false; }
}

function findNamedRoot(rootPath, filePath, names) {
    let current = path.dirname(filePath);
    while (current.startsWith(rootPath)) {
        if (names.includes(path.basename(current))) return current;
        const next = path.dirname(current);
        if (next === current) break;
        current = next;
    }
    return null;
}

function toRelative(rootPath, filePath) {
    return path.relative(rootPath, filePath).replace(/\\/g, '/');
}

function maskComments(source) {
    return source
        .replace(/\/\*[\s\S]*?\*\//g, match => match.replace(/[^\n]/g, ' '))
        .replace(/(^|[^:])\/\/[^\n]*/g, match => match[0] + match.slice(1).replace(/[^\n]/g, ' '));
}

function splitTopLevel(source) {
    const parts = [];
    let current = '';
    let paren = 0;
    let brace = 0;
    let bracket = 0;
    let quote = null;
    for (let i = 0; i < source.length; i++) {
        const ch = source[i];
        const prev = source[i - 1];
        if (quote) {
            current += ch;
            if (ch === quote && prev !== '\\') quote = null;
            continue;
        }
        if (ch === '\'' || ch === '"' || ch === '`') {
            quote = ch;
            current += ch;
            continue;
        }
        if (ch === '(') paren++;
        if (ch === ')') paren--;
        if (ch === '{') brace++;
        if (ch === '}') brace--;
        if (ch === '[') bracket++;
        if (ch === ']') bracket--;
        if (ch === ',' && paren === 0 && brace === 0 && bracket === 0) {
            parts.push(current.trim());
            current = '';
            continue;
        }
        current += ch;
    }
    if (current.trim()) parts.push(current.trim());
    return parts;
}

function findMatching(source, startIndex, openChar, closeChar) {
    let depth = 0;
    let quote = null;
    for (let i = startIndex; i < source.length; i++) {
        const ch = source[i];
        const prev = source[i - 1];
        if (quote) {
            if (ch === quote && prev !== '\\') quote = null;
            continue;
        }
        if (ch === '\'' || ch === '"' || ch === '`') {
            quote = ch;
            continue;
        }
        if (ch === openChar) depth++;
        else if (ch === closeChar) depth--;
        if (depth === 0) return i;
    }
    return -1;
}

function getLineNumber(source, index) {
    return source.slice(0, index).split('\n').length;
}

function uniqueStrings(values) {
    return [...new Set(values.filter(Boolean))];
}

function escapeRegExp(value) {
    return String(value).replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
}

module.exports = {
    scanRepository,
    buildPayloadTemplate,
};
