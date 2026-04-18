'use strict';

const fs = require('fs');
const path = require('path');
const crypto = require('crypto');
const { execFileSync } = require('child_process');
const { securityDataPath } = require('./data-dir');

function sanitizeGitConfig(input = {}) {
    const url = String(input.url || input.repo_url || input.clone_url || '').trim();
    const branch = String(input.branch || '').trim();
    const username = String(input.username || '').trim();
    const token = String(input.token || input.password || '').trim();
    const sub_path = String(input.sub_path || input.path || '').trim().replace(/^\/+/, '');
    return { url, branch, username, token, sub_path };
}

function authUrl(cfg) {
    if (!cfg.token || !/^https:\/\//i.test(cfg.url)) return cfg.url;
    const url = new URL(cfg.url);
    url.username = encodeURIComponent(cfg.username || 'x-access-token');
    url.password = encodeURIComponent(cfg.token);
    return url.toString();
}

function redactUrl(url) {
    try {
        const parsed = new URL(url);
        if (parsed.password || parsed.username) {
            parsed.username = parsed.username ? '***' : '';
            parsed.password = parsed.password ? '***' : '';
        }
        return parsed.toString();
    } catch {
        return String(url || '').replace(/:\/\/[^/@]+@/, '://***@');
    }
}

function runGit(args, options = {}) {
    return execFileSync('git', args, {
        encoding: 'utf8',
        stdio: ['ignore', 'pipe', 'pipe'],
        timeout: options.timeout || 30000,
        env: {
            ...process.env,
            GIT_TERMINAL_PROMPT: '0',
            GIT_ASKPASS: 'echo'
        }
    });
}

function testGitConnection(input = {}) {
    const cfg = sanitizeGitConfig(input);
    if (!cfg.url) return { ok: false, error: 'Git repository URL is required' };
    const target = authUrl(cfg);
    try {
        const args = ['ls-remote', '--heads', target];
        if (cfg.branch) args.push(cfg.branch);
        const output = runGit(args, { timeout: 30000 });
        const heads = output.split('\n').filter(Boolean).slice(0, 20).map(line => {
            const parts = line.trim().split(/\s+/);
            return parts[1] ? parts[1].replace(/^refs\/heads\//, '') : null;
        }).filter(Boolean);
        return {
            ok: true,
            message: cfg.branch ? `Git connected; branch "${cfg.branch}" is reachable` : 'Git connected; repository is reachable',
            repo_url: redactUrl(target),
            branch: cfg.branch || null,
            heads
        };
    } catch (e) {
        return {
            ok: false,
            error: cleanGitError(e.stderr || e.message),
            repo_url: redactUrl(target),
            branch: cfg.branch || null
        };
    }
}

function checkoutGitRepository(input = {}) {
    const cfg = sanitizeGitConfig(input);
    if (!cfg.url) throw new Error('Git repository URL is required');

    const hash = crypto.createHash('sha256')
        .update(`${cfg.url}|${cfg.branch || 'default'}|${cfg.sub_path || ''}`)
        .digest('hex')
        .slice(0, 12);
    const repoName = repoNameFromUrl(cfg.url);
    const cloneRoot = securityDataPath('git-checkouts', `${hash}_${repoName}`);
    const target = authUrl(cfg);

    fs.mkdirSync(path.dirname(cloneRoot), { recursive: true });
    if (!fs.existsSync(path.join(cloneRoot, '.git'))) {
        const args = ['clone', '--depth', '1'];
        if (cfg.branch) args.push('--branch', cfg.branch);
        args.push(target, cloneRoot);
        runGit(args, { timeout: 120000 });
    } else {
        runGit(['-C', cloneRoot, 'fetch', '--depth', '1', 'origin', cfg.branch || 'HEAD'], { timeout: 120000 });
        if (cfg.branch) runGit(['-C', cloneRoot, 'checkout', cfg.branch], { timeout: 30000 });
        runGit(['-C', cloneRoot, 'pull', '--ff-only'], { timeout: 120000 });
    }

    const scanPath = cfg.sub_path ? path.join(cloneRoot, cfg.sub_path) : cloneRoot;
    if (!fs.existsSync(scanPath)) {
        throw new Error(`Git checkout succeeded, but scan subfolder not found: ${cfg.sub_path}`);
    }

    return {
        ok: true,
        root_path: scanPath,
        checkout_path: cloneRoot,
        repo_url: redactUrl(target),
        branch: cfg.branch || null,
        sub_path: cfg.sub_path || null
    };
}

function repoNameFromUrl(url) {
    const cleaned = String(url || '').replace(/\.git$/i, '').split('/').pop() || 'repo';
    return cleaned.replace(/[^a-zA-Z0-9_-]/g, '_').slice(0, 50) || 'repo';
}

function cleanGitError(message) {
    return String(message || 'Git command failed')
        .replace(/https:\/\/[^/@\s]+@/g, 'https://***@')
        .replace(/https:\/\/[^/\s]+:[^/@\s]+@/g, 'https://***:***@')
        .trim();
}

module.exports = { sanitizeGitConfig, testGitConnection, checkoutGitRepository };
