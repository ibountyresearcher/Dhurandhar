'use strict';
/**
 * PART 10 — Reporter
 * Generates CSV, FAIL report, and JIRA-format output from scan results.
 * Template/format kept exactly as specified in the requirements.
 */

// ── CSV REPORT ───────────────────────────────────────────────────────────────

/**
 * Generate CSV string from scan results.
 * Columns: Testcase ID, Route, Method, Category, Pattern, Result, Explanation
 */
function toCSV(results) {
    const header = ['Testcase ID', 'Route', 'Method', 'Category', 'Test Type', 'Pattern Source', 'Result', 'Status Code', 'Pattern / Explanation'];
    const rows   = results.map(r => [
        r.testId,
        csvEscape(r.route),
        r.method,
        r.category,
        r.testType || '',
        r.pattern_source || 'PREDEFINED_PATTERN',
        r.result,
        r.statusCode,
        csvEscape(r.explanation || r.pattern || '')
    ]);
    return [header, ...rows].map(row => row.join(',')).join('\n');
}

function csvEscape(val) {
    const s = String(val || '');
    if (/[",\n\r]/.test(s)) return `"${s.replace(/"/g, '""')}"`;
    return s;
}

// ── FAIL REPORT ──────────────────────────────────────────────────────────────

/**
 * Generate detailed FAIL report (Markdown).
 * Includes: full request, full response, headers, payload, status, cURL.
 * Replaces localhost with UAT URL in cURL commands.
 *
 * @param {object[]} results     - scan result objects
 * @param {object[]} requestLog  - parallel array with { req, withAuthResp, noAuthResp, curl_with_auth, curl_no_auth }
 * @param {string}   uatUrl      - UAT base URL for cURL substitution
 */
function toFailReport(results, requestLog, uatUrl) {
    const fails = results.filter(r => r.result === 'FAIL');
    if (fails.length === 0) return '# FAIL Report\n\nNo failures detected.';

    const lines = [
        '# FAIL Report',
        `Generated: ${new Date().toISOString()}`,
        `Total Failures: ${fails.length}`,
        ''
    ];

    fails.forEach((r, i) => {
        const log = (requestLog || []).find(l =>
            l && l.method === r.method && l.route === r.route
        ) || {};

        lines.push(`---`);
        lines.push(`## [${i + 1}] TC-${r.testId} | ${r.category} | ${r.result}`);
        lines.push('');
        lines.push(`**Route:** \`${r.method} ${r.route}\``);
        lines.push(`**Category:** ${r.category}`);
        lines.push(`**Test Type:** ${r.testType || 'N/A'}`);
        lines.push(`**Pattern Used:** ${r.pattern_source || 'PREDEFINED_PATTERN'}${r.learned_pattern_name ? ` — ${r.learned_pattern_name}` : ''}`);
        lines.push(`**Status Code:** ${r.statusCode}`);
        lines.push(`**Finding:** ${r.explanation || r.pattern || ''}`);
        lines.push('');

        // Request details
        const resp = r.testType === 'NO_AUTH' ? log.noAuthResp : log.withAuthResp;
        if (resp) {
            lines.push('### Request Headers');
            lines.push('```');
            Object.entries(log.reqHeaders || {}).forEach(([k, v]) => {
                lines.push(`${k}: ${v}`);
            });
            lines.push('```');
            lines.push('');

            if (log.reqBody) {
                lines.push('### Request Body');
                lines.push('```json');
                lines.push(typeof log.reqBody === 'string' ? log.reqBody : JSON.stringify(log.reqBody, null, 2));
                lines.push('```');
                lines.push('');
            }

            lines.push('### Response');
            lines.push(`**Status:** ${resp.status}`);
            lines.push('');
            lines.push('**Response Headers:**');
            lines.push('```');
            Object.entries(resp.headers || {}).forEach(([k, v]) => {
                lines.push(`${k}: ${v}`);
            });
            lines.push('```');
            lines.push('');

            const bodyStr = resp.body
                ? (typeof resp.body === 'string' ? resp.body : JSON.stringify(resp.body, null, 2))
                : '(empty)';
            lines.push('**Response Body:**');
            lines.push('```json');
            lines.push(bodyStr.slice(0, 4096)); // cap at 4KB
            if (bodyStr.length > 4096) lines.push('... (truncated)');
            lines.push('```');
            lines.push('');
        }

        // cURL
        const curl = r.testType === 'NO_AUTH' ? log.curl_no_auth : log.curl_with_auth;
        if (curl) {
            const displayCurl = uatUrl
                ? curl.replace(/https?:\/\/localhost(:\d+)?/g, uatUrl.replace(/\/$/, ''))
                : curl;
            lines.push('### Reproduce (cURL)');
            lines.push('```bash');
            lines.push(displayCurl);
            lines.push('```');
            lines.push('');
        }
    });

    return lines.join('\n');
}

// ── JIRA REPORT ──────────────────────────────────────────────────────────────

/**
 * Generate JIRA-format bug tickets from FAIL results.
 * Format: Title, Steps to Reproduce, Actual Result, Expected Result, Impact
 */
function toJIRA(results, requestLog, uatUrl) {
    const fails = results.filter(r => r.result === 'FAIL');
    if (fails.length === 0) return '// No failures — no JIRA tickets generated.';

    const tickets = [];

    fails.forEach((r, i) => {
        const log  = (requestLog || []).find(l => l && l.method === r.method && l.route === r.route) || {};
        const curl = r.testType === 'NO_AUTH' ? log.curl_no_auth : log.curl_with_auth;
        const displayCurl = curl && uatUrl
            ? curl.replace(/https?:\/\/localhost(:\d+)?/g, uatUrl.replace(/\/$/, ''))
            : (curl || `${r.method} ${r.route}`);

        const title    = `[${r.category}] ${r.explanation || r.pattern || 'Security issue detected'} — ${r.method} ${r.route}`;
        const impact   = deriveImpact(r.category);
        const expected = deriveExpected(r.category, r.testType);

        tickets.push([
            `=== JIRA TICKET ${i + 1} ===`,
            '',
            `*Title:* ${title}`,
            '',
            '*Environment:*',
            `- Endpoint: ${r.method} ${r.route}`,
            `- Category: ${r.category}`,
            `- Test Type: ${r.testType || 'N/A'}`,
            `- Status Code Received: ${r.statusCode}`,
            '',
            '*Steps to Reproduce:*',
            `1. Send the following HTTP request:`,
            `{code:bash}`,
            displayCurl,
            `{code}`,
            `2. Observe the response.`,
            '',
            '*Actual Result:*',
            `Server returned HTTP ${r.statusCode}. ${r.explanation || r.pattern || ''}`,
            '',
            '*Expected Result:*',
            expected,
            '',
            '*Impact:*',
            impact,
            '',
            '*Severity:* ' + deriveSeverity(r.category),
            ''
        ].join('\n'));
    });

    return tickets.join('\n');
}

function deriveImpact(category) {
    const impacts = {
        ATO:   'Account takeover — attacker may gain unauthorized access to user accounts.',
        BAC:   'Broken access control — unauthorized users can access restricted resources.',
        IDOR:  'Insecure direct object reference — attacker may access/modify other users\' data.',
        PII:   'Personal data exposure — user PII visible in API response, potential GDPR/PDPA violation.',
        SDE:   'Sensitive data exposure — credentials, keys, or internal URLs exposed in response.',
        BLA:   'Business logic abuse — financial or operational data may be manipulated.',
        MASS:  'Mass assignment — attacker may elevate privileges or modify restricted fields.',
        AUTH:  'Missing authentication — endpoint accessible without a valid token.',
        NOSQL: 'NoSQL injection — query manipulation may bypass filters or access unauthorized data.',
        XSS:   'Cross-site scripting — malicious scripts may execute in the browser context.',
        RATE:  'No rate limiting — endpoint vulnerable to brute force or enumeration attacks.',
        DOS:   'Denial of service — unbounded requests may exhaust server resources.',
    };
    return impacts[category.toUpperCase()] || 'Security vulnerability detected.';
}

function deriveExpected(category, testType) {
    if (testType === 'NO_AUTH') return 'Server should reject the request with HTTP 401 or 403.';
    const expected = {
        ATO:   'Sensitive values (OTP, token) must not appear in the response body.',
        BAC:   'Access should be restricted to authorized roles only.',
        IDOR:  'Server should validate resource ownership before returning data.',
        PII:   'PII fields should be masked or omitted from API responses.',
        SDE:   'Sensitive credentials and internal URLs must not appear in responses.',
        BLA:   'Business logic operations should enforce server-side validation.',
        MASS:  'Restricted fields (role, is_admin, balance) must be rejected.',
        AUTH:  'All authenticated endpoints must return 401/403 without a valid token.',
        NOSQL: 'Query parameters must be sanitized against injection payloads.',
        XSS:   'User-supplied data must be properly escaped before inclusion in responses.',
        RATE:  'Sensitive endpoints must enforce rate limiting (e.g., 429 after N attempts).',
        DOS:   'Pagination and export endpoints must enforce maximum size limits.',
    };
    return expected[category.toUpperCase()] || 'Endpoint should behave securely.';
}

function deriveSeverity(category) {
    const high   = ['ATO', 'BAC', 'IDOR', 'SDE', 'AUTH', 'MASS'];
    const medium = ['PII', 'BLA', 'NOSQL', 'XSS'];
    const low    = ['RATE', 'DOS'];
    const cat    = (category || '').toUpperCase();
    if (high.includes(cat))   return 'High';
    if (medium.includes(cat)) return 'Medium';
    if (low.includes(cat))    return 'Low';
    return 'Medium';
}

// ── SUMMARY STATS ────────────────────────────────────────────────────────────

/**
 * Compute summary statistics from results array.
 */
function summarize(results) {
    const total    = results.length;
    const pass     = results.filter(r => r.result === 'PASS').length;
    const fail     = results.filter(r => r.result === 'FAIL').length;
    const skip     = results.filter(r => r.result === 'SKIP').length;
    const passNA   = results.filter(r => r.result === 'PASS-N/A').length;

    const byCategory = {};
    results.forEach(r => {
        if (!byCategory[r.category]) byCategory[r.category] = { PASS: 0, FAIL: 0, SKIP: 0, 'PASS-N/A': 0 };
        byCategory[r.category][r.result] = (byCategory[r.category][r.result] || 0) + 1;
    });

    return { total, pass, fail, skip, passNA, byCategory };
}

module.exports = { toCSV, toFailReport, toJIRA, summarize };
