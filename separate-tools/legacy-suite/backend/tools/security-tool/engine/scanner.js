'use strict';
/**
 * PART 8 — Security Scanner
 * Runs all 12 categories + patterns against a real HTTP response.
 * IMPORTANT: Category logic, patterns, and rules are kept EXACTLY
 * as defined in security_testing_tool_v3.html — no changes.
 */

// ── AUTH RESULT INTERPRETATION (from v3 rules — unchanged) ──────────────────
const AUTH_PASS_CODES = [401, 403, 402, 405, 429];
const AUTH_FAIL_CODES = [200, 201, 202, 203, 204];

function interpretNoAuth(statusCode) {
    if (AUTH_PASS_CODES.includes(statusCode)) return 'PASS';
    if (AUTH_FAIL_CODES.includes(statusCode)) return 'FAIL';
    return 'PASS-N/A';
}

// ── PII PATTERNS (from v3 — unchanged) ──────────────────────────────────────
const PII_PATTERNS = {
    email:       /\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Z|a-z]{2,}\b/,
    phone:       /(\+62|62|0)[0-9]{8,13}/,
    nik:         /\b[0-9]{16}\b/,
    credit_card: /\b(?:4[0-9]{12}(?:[0-9]{3})?|5[1-5][0-9]{14}|3[47][0-9]{13})\b/,
    jwt:         /eyJ[A-Za-z0-9_-]+\.eyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]*/,
    ip:          /\b(?:(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)\.){3}(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)\b/
};

// ── SENSITIVE DATA PATTERNS (from v3 — unchanged) ────────────────────────────
const SDE_PATTERNS = [
    { name: 'API Key',         regex: /(api[_-]?key|apikey)\s*[:=]\s*["']?[A-Za-z0-9_\-]{16,}/i },
    { name: 'AWS Credential',  regex: /(AKIA[0-9A-Z]{16}|aws[_-]?secret)/i },
    { name: 'JWT Token',       regex: /eyJ[A-Za-z0-9_-]+\.eyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]*/ },
    { name: 'Private Key',     regex: /-----BEGIN (RSA |EC )?PRIVATE KEY-----/ },
    { name: 'Password Field',  regex: /"password"\s*:\s*"[^"]{3,}"/ },
    { name: 'MongoDB URI',     regex: /mongodb(\+srv)?:\/\/[^"'\s]+/ },
    { name: 'Internal URL',    regex: /https?:\/\/(localhost|10\.|192\.168\.|172\.1[6-9]\.|172\.2[0-9]\.|172\.3[01]\.)/ }
];

// ── ACCOUNT SAFETY PATTERNS (from v3 — unchanged) ────────────────────────────
const DANGEROUS_PATTERNS = [
    '/delete', '/remove', '/destroy', '/deactivate',
    '/ban', '/suspend', '/reset-password', '/change-password'
];

function isDangerous(route, category) {
    const safetyCats = ['ato', 'rate', 'dos'];
    if (!safetyCats.includes(category)) return false;
    return DANGEROUS_PATTERNS.some(p => route.toLowerCase().includes(p));
}

// ── CORE ANALYSIS (per category, from v3 logic — unchanged) ─────────────────

function analyzeATO(method, route, statusCode, data) {
    const dataStr  = JSON.stringify(data || '');
    const findings = [];

    if (method === 'POST' && /otp|verify/.test(route) && statusCode === 200) {
        if (/otp|code|token/.test(dataStr)) findings.push('OTP value exposed in response');
    }
    if (/user.?id|account.?id/.test(route) && statusCode === 200) {
        findings.push('User ID manipulation endpoint accessible');
    }
    if (/logout|signout/.test(route) && statusCode === 200) {
        if (!/(invalid|expired|revoked)/.test(dataStr.toLowerCase())) {
            findings.push('Token may still be valid after logout');
        }
    }
    if (/reset.?password|forgot/.test(route) && statusCode === 200) {
        findings.push('Password reset endpoint accessible — verify token validation');
    }
    return findings;
}

function analyzeBAC(method, route, statusCode, data, testType, config = {}) {
    const findings = [];
    const dataStr  = JSON.stringify(data || '');

    if (testType === 'NO_AUTH') {
        return []; // handled by interpretNoAuth
    }

    if (/admin/.test(route) && statusCode === 200) {
        findings.push('Admin endpoint accessible by community token');
    }
    if ((method === 'DELETE' || method === 'PUT') && statusCode === 200) {
        findings.push(`${method} operation allowed — verify ownership check`);
    }
    if (/internal|private|system/.test(route) && statusCode === 200) {
        findings.push('Internal endpoint exposed');
    }
    return findings;
}

function analyzeIDOR(method, route, statusCode, data) {
    const findings = [];
    if (statusCode === 200 && /:\d+|\/\d+/.test(route)) {
        findings.push('Direct object reference accessible — verify ownership');
    }
    return findings;
}

function analyzePII(method, route, statusCode, data, config = {}) {
    if (statusCode !== 200 || !data) return [];
    const dataStr  = JSON.stringify(data);
    const findings = [];
    const checks   = config.pii_checks || Object.keys(PII_PATTERNS);

    checks.forEach(type => {
        const pattern = PII_PATTERNS[type];
        if (pattern && pattern.test(dataStr)) {
            findings.push(`PII detected: ${type} found in response`);
        }
    });

    // Custom sensitive keys
    (config.sensitive_keys || []).forEach(key => {
        if (new RegExp(`"${key}"\\s*:\\s*"[^"]+"`, 'i').test(dataStr)) {
            findings.push(`Sensitive field exposed: ${key}`);
        }
    });

    return findings;
}

function analyzeSDE(method, route, statusCode, data) {
    if (statusCode !== 200 || !data) return [];
    const dataStr  = JSON.stringify(data);
    const findings = [];

    SDE_PATTERNS.forEach(p => {
        if (p.regex.test(dataStr)) {
            findings.push(`Sensitive data exposed: ${p.name}`);
        }
    });
    return findings;
}

function analyzeBLA(method, route, statusCode, data) {
    const findings = [];
    if (method === 'PUT' && /price|amount|total/.test(route) && statusCode === 200) {
        findings.push('Price/amount modification endpoint accessible');
    }
    if (/voucher|coupon|promo/.test(route) && statusCode === 200) {
        findings.push('Voucher/promo endpoint accessible — verify abuse prevention');
    }
    if (/order.*status|status.*order/.test(route) && method === 'PUT' && statusCode === 200) {
        findings.push('Order status modification accessible — verify state machine');
    }
    return findings;
}

function analyzeMASS(method, route, statusCode, data, sentBody, config = {}) {
    if (!sentBody || statusCode !== 200) return [];
    const findings       = [];
    const restrictedFields = config.restricted_fields || ['is_admin', 'role', 'points', 'balance'];
    const sentKeys       = Object.keys(typeof sentBody === 'object' ? sentBody : {});

    restrictedFields.forEach(field => {
        if (sentKeys.includes(field)) {
            findings.push(`Mass assignment: restricted field '${field}' accepted`);
        }
    });
    return findings;
}

function analyzeAUTH(method, route, statusCode, testType) {
    if (testType !== 'NO_AUTH') return [];
    // Handled by interpretNoAuth, but add context
    if (AUTH_FAIL_CODES.includes(statusCode)) {
        return [`Endpoint accessible without authentication (${statusCode})`];
    }
    return [];
}

function analyzeNoSQL(method, route, statusCode, data) {
    const findings = [];
    if (statusCode === 200 && (/search|filter|query/.test(route))) {
        findings.push('Filter/query endpoint accessible — verify NoSQL injection protection');
    }
    return findings;
}

function analyzeXSS(method, route, statusCode, data) {
    if (!data) return [];
    const dataStr  = JSON.stringify(data);
    const findings = [];

    if (/<script[\s>]/i.test(dataStr))            findings.push('Potential XSS: <script> tag in response');
    if (/javascript:/i.test(dataStr))             findings.push('Potential XSS: javascript: URI in response');
    if (/<[a-z]+\s+on\w+=/i.test(dataStr))        findings.push('Potential XSS: event handler attribute in response');
    if (/{{.*?}}/g.test(dataStr))                 findings.push('Potential template injection: {{ }} in response');
    return findings;
}

function analyzeRATE(method, route, statusCode, requestCount) {
    const findings = [];
    // Rate limiting is stateful — basic check
    if (/login|otp|verify|register/.test(route) && statusCode !== 429 && requestCount > 1) {
        findings.push('Rate limiting may be absent — manual verification recommended');
    }
    return findings;
}

function analyzeDoS(method, route, statusCode, data) {
    const findings = [];
    if (/limit=\d{4,}|page_size=\d{4,}/.test(route)) {
        findings.push('Unbounded pagination parameter detected');
    }
    if (/export|report|analytics/.test(route) && statusCode === 200) {
        findings.push('Heavy data export endpoint accessible — verify size limits');
    }
    return findings;
}

// ── CATEGORY DISPATCHER ──────────────────────────────────────────────────────
const DISPATCHERS = {
    ato:  (m, r, s, d, t, c, b)  => analyzeATO(m, r, s, d),
    bac:  (m, r, s, d, t, c, b)  => analyzeBAC(m, r, s, d, t, c),
    idor: (m, r, s, d, t, c, b)  => analyzeIDOR(m, r, s, d),
    pii:  (m, r, s, d, t, c, b)  => analyzePII(m, r, s, d, c),
    sde:  (m, r, s, d, t, c, b)  => analyzeSDE(m, r, s, d),
    bla:  (m, r, s, d, t, c, b)  => analyzeBLA(m, r, s, d),
    mass: (m, r, s, d, t, c, b)  => analyzeMASS(m, r, s, d, b, c),
    auth: (m, r, s, d, t, c, b)  => analyzeAUTH(m, r, s, t),
    nosql:(m, r, s, d, t, c, b)  => analyzeNoSQL(m, r, s, d),
    xss:  (m, r, s, d, t, c, b)  => analyzeXSS(m, r, s, d),
    rate: (m, r, s, d, t, c, b)  => analyzeRATE(m, r, s, 1),
    dos:  (m, r, s, d, t, c, b)  => analyzeDoS(m, r, s, d),
};

/**
 * Run all enabled categories against an endpoint response.
 *
 * @param {object} endpoint         - normalized endpoint
 * @param {string} resolvedPath     - path with params filled
 * @param {object} withAuthResp     - { status, body, headers }
 * @param {object|null} noAuthResp  - response without token
 * @param {object} scanConfig       - { enabled_categories, pii_checks, restricted_fields, skip_dangerous, execution_mode }
 * @param {object|null} sentBody    - body that was sent
 * @param {number} testId           - counter
 * @returns {object[]} array of result objects
 */
function scanEndpoint(endpoint, resolvedPath, withAuthResp, noAuthResp, scanConfig, sentBody, testId) {
    const results     = [];
    const categories  = scanConfig.enabled_categories || Object.keys(DISPATCHERS);
    let   idCounter   = testId;

    categories.forEach(cat => {
        const dispatcher = DISPATCHERS[cat.toLowerCase()];
        if (!dispatcher) return;

        // Skip dangerous routes in SAFE mode
        if (scanConfig.skip_dangerous && isDangerous(resolvedPath, cat.toLowerCase())) {
            results.push(makeResult(++idCounter, endpoint, resolvedPath, cat, 'SKIP',
                null, null, 'Skipped — dangerous route in safe mode'));
            return;
        }

        // ── WITH_AUTH test ─────────────────────────────────────────────────
        if (withAuthResp) {
            const findings = dispatcher(
                endpoint.method, resolvedPath,
                withAuthResp.status, withAuthResp.body,
                'WITH_AUTH', scanConfig, sentBody
            );

            if (findings.length > 0) {
                findings.forEach(f => {
                    results.push(makeResult(++idCounter, endpoint, resolvedPath, cat, 'FAIL',
                        withAuthResp.status, 'WITH_AUTH', f));
                });
            } else {
                results.push(makeResult(++idCounter, endpoint, resolvedPath, cat, 'PASS',
                    withAuthResp.status, 'WITH_AUTH', 'No issues detected'));
            }
        }

        // ── NO_AUTH test ───────────────────────────────────────────────────
        if (noAuthResp && scanConfig.test_no_auth !== false) {
            const authResult = interpretNoAuth(noAuthResp.status);

            // For AUTH category, also run dispatcher findings
            const authFindings = dispatcher(
                endpoint.method, resolvedPath,
                noAuthResp.status, noAuthResp.body,
                'NO_AUTH', scanConfig, null
            );

            const finalResult = authResult === 'FAIL' || authFindings.length > 0 ? 'FAIL' : authResult;
            const explanation = authResult === 'FAIL'
                ? `Accessible without auth (${noAuthResp.status})`
                : authFindings[0] || `Correctly rejected (${noAuthResp.status})`;

            results.push(makeResult(++idCounter, endpoint, resolvedPath, cat, finalResult,
                noAuthResp.status, 'NO_AUTH', explanation));
        }
    });

    return results;
}

function makeResult(id, endpoint, resolvedPath, category, result, statusCode, testType, explanation) {
    return {
        testId:      id,
        method:      endpoint.method,
        route:       resolvedPath,
        category:    category.toUpperCase(),
        testType:    testType,
        result,
        statusCode:  statusCode || 0,
        explanation,
        pattern:     explanation
    };
}

module.exports = { scanEndpoint, interpretNoAuth, isDangerous, PII_PATTERNS, SDE_PATTERNS };
