'use strict';
/**
 * PART 5 — Dependency Graph
 * Builds a DAG of endpoint dependencies and returns topological execution order.
 */

const { inferProvides, inferRequires } = require('./normalizer');

/**
 * Build dependency graph from normalized endpoints.
 * @param {object[]} endpoints
 * @returns {object} { graph, provides_map, requires_map }
 */
function build(endpoints) {
    const provides_map = {}; // variable → endpoint that provides it
    const requires_map = {}; // endpoint_key → variables it needs

    // First pass: collect what each endpoint provides
    endpoints.forEach(ep => {
        const key      = `${ep.method} ${ep.path}`;
        const provides = inferProvides(ep);
        provides.forEach(v => {
            if (!provides_map[v]) provides_map[v] = [];
            provides_map[v].push(key);
        });
    });

    // Second pass: map requires
    endpoints.forEach(ep => {
        const key      = `${ep.method} ${ep.path}`;
        const requires = inferRequires(ep);
        requires_map[key] = requires;
    });

    // Build adjacency list: key → [deps]
    const graph = {};
    endpoints.forEach(ep => {
        const key  = `${ep.method} ${ep.path}`;
        graph[key] = [];
        const reqs = requires_map[key] || [];
        reqs.forEach(req => {
            // Find which endpoints provide this variable
            const providers = (provides_map[req] || []).concat(provides_map[`${req}.id`] || []);
            providers.forEach(provider => {
                if (provider !== key && !graph[key].includes(provider)) {
                    graph[key].push(provider);
                }
            });
        });
    });

    return { graph, provides_map, requires_map };
}

/**
 * Topological sort using Kahn's algorithm.
 * Returns sorted endpoint keys in execution order.
 * @param {object} graph - adjacency list { key: [dep_keys] }
 * @param {object[]} endpoints
 * @returns {{ order: string[], cycles: string[][] }}
 */
function sort(graph, endpoints) {
    const keys    = endpoints.map(ep => `${ep.method} ${ep.path}`);
    const inDegree = {};
    keys.forEach(k => { inDegree[k] = 0; });

    // Count in-degrees (how many endpoints depend ON this one)
    keys.forEach(k => {
        (graph[k] || []).forEach(dep => {
            // dep must run BEFORE k, so dep has lower order
            // In Kahn's: we need reverse: who depends on what
        });
    });

    // Build reverse graph: dep → [endpoints that need dep]
    const revGraph = {};
    keys.forEach(k => { revGraph[k] = []; });
    keys.forEach(k => {
        (graph[k] || []).forEach(dep => {
            if (!revGraph[dep]) revGraph[dep] = [];
            revGraph[dep].push(k);
            inDegree[k] = (inDegree[k] || 0) + 1;
        });
    });

    // Kahn's BFS
    const queue  = keys.filter(k => (inDegree[k] || 0) === 0);
    const order  = [];
    const visited = new Set();

    while (queue.length > 0) {
        const node = queue.shift();
        if (visited.has(node)) continue;
        visited.add(node);
        order.push(node);

        (revGraph[node] || []).forEach(dependent => {
            inDegree[dependent]--;
            if (inDegree[dependent] === 0) queue.push(dependent);
        });
    }

    // Detect cycles — any unvisited nodes
    const cycleNodes = keys.filter(k => !visited.has(k));
    const cycles     = detectCycles(graph, cycleNodes);

    // Add cycled nodes at end (best effort)
    cycleNodes.forEach(k => { if (!order.includes(k)) order.push(k); });

    return { order, cycles };
}

/**
 * Detect cycles using DFS.
 */
function detectCycles(graph, candidates) {
    const cycles = [];
    const visited = new Set();
    const stack   = new Set();

    function dfs(node, path) {
        if (stack.has(node)) {
            const cycleStart = path.indexOf(node);
            cycles.push(path.slice(cycleStart));
            return;
        }
        if (visited.has(node)) return;
        visited.add(node);
        stack.add(node);
        path.push(node);
        (graph[node] || []).forEach(dep => dfs(dep, [...path]));
        stack.delete(node);
    }

    candidates.forEach(k => dfs(k, []));
    return cycles;
}

/**
 * Get direct dependencies of an endpoint.
 */
function getDependencies(key, graph) {
    return graph[key] || [];
}

/**
 * Check if all dependencies of an endpoint are resolved.
 */
function canExecute(key, graph, resolved) {
    const deps = graph[key] || [];
    return deps.every(dep => resolved.has(dep));
}

module.exports = { build, sort, detectCycles, getDependencies, canExecute };
