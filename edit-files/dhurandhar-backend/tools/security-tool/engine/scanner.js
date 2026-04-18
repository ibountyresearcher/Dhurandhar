'use strict';
/**
 * Security Scanner — Categories & Pattern Engine
 * Updated from real-world issues: Hackers_Issues.xml, SC_Issues.xml,
 * remaining_DOP_SC_SOC_issues.xml, QA Security Guidelines.
 *
 * TOP PRIORITY: BLA, ATO, PII, Injection (NoSQL/SQL), XSS — 100% coverage.
 */

// ── AUTH RESULT INTERPRETATION ────────────────────────────────────────────────
const AUTH_PASS_CODES = [401, 403, 402, 405, 429];
const AUTH_FAIL_CODES = [200, 201, 202, 203, 204];

function interpretNoAuth(statusCode) {
    if (AUTH_PASS_CODES.includes(statusCode)) return 'PASS';
    if (AUTH_FAIL_CODES.includes(statusCode)) return 'FAIL';
    return 'PASS-N/A';
}

// ── PII PATTERNS ──────────────────────────────────────────────────────────────
const PII_PATTERNS = {
    email:           /\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Z|a-z]{2,}\b/,
    phone:           /(\+[1-9][0-9]{0,3}[\s\-]?)?(\(?\d{2,4}\)?[\s\-]?)?\d{3,5}[\s\-]?\d{4,6}/,
    national_id:     /\b[0-9]{8,20}\b/,
    credit_card:     /\b(?:4[0-9]{12}(?:[0-9]{3})?|5[1-5][0-9]{14}|3[47][0-9]{13})\b/,
    jwt:             /eyJ[A-Za-z0-9_-]+\.eyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]*/,
    ip:              /\b(?:(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)\.){3}(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)\b/,
    // Hashed password in API response — enables offline brute-force (SBH-56)
    hashed_password: /\$2[ab]\$\d{2}\$[A-Za-z0-9\.\/]{53}|\$argon2[id]+\$[^\s"]{20,}|sha256:[a-f0-9]{64}/,
    // Business KPI leak — cost/margin data exposed (SBH-55, DOP internal)
    cost_price:      /"(?:cost[_-]?price|purchase[_-]?price|margin|markup|profit[_-]?margin)"\s*:\s*[\d.]+/i,
    // Internal staff/admin identity leak
    internal_id:     /"(?:admin_id|staff_id|internal_user_id|employee_id)"\s*:\s*["']?[^"',\s]{3,}/i
};

// ── SENSITIVE DATA EXPOSURE PATTERNS ─────────────────────────────────────────
const SDE_PATTERNS = [
    { name: 'API Key',              regex: /(api[_-]?key|apikey)\s*[:=]\s*["']?[A-Za-z0-9_\-]{16,}/i },
    { name: 'AWS Credential',       regex: /(AKIA[0-9A-Z]{16}|aws[_-]?secret)/i },
    { name: 'Google API Key',       regex: /AIza[0-9A-Za-z\-_]{35}/i },
    { name: 'Firebase Credential',  regex: /firebase[_-]?(?:api[_-]?key|auth|token)\s*[:=]\s*["']?[A-Za-z0-9_\-]{20,}/i },
    { name: 'JWT Token',            regex: /eyJ[A-Za-z0-9_-]+\.eyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]*/ },
    { name: 'Private Key',          regex: /-----BEGIN (RSA |EC )?PRIVATE KEY-----/ },
    // Hashed password in JSON response (SBH-56)
    { name: 'Hashed Password',      regex: /"\$2[ab]\$\d{2}\$[A-Za-z0-9\.\/]{53}"|"\$argon2[id]+\$[^\s"]{20,}"/ },
    { name: 'Password Field',       regex: /"password"\s*:\s*"[^"]{3,}"/ },
    { name: 'MongoDB URI',          regex: /mongodb(\+srv)?:\/\/[^"'\s]+/ },
    { name: 'Internal URL',         regex: /https?:\/\/(localhost|10\.|192\.168\.|172\.1[6-9]\.|172\.2[0-9]\.|172\.3[01]\.)/ },
    // Kibana/ES credential leak (SC-661)
    { name: 'Kibana/ES Credential', regex: /elastic[_-]?(?:search|password|token|user)\s*[:=]\s*["']?[A-Za-z0-9_\-]{8,}/i },
    { name: 'SMTP Credential',      regex: /smtp[_-]?(?:user|pass|password|auth)\s*[:=]\s*["']?[^\s"']{6,}/i },
    // Business intelligence leak (DOP/SC internal)
    { name: 'Cost/Margin Data',     regex: /"(?:cost_price|purchase_price|margin|markup|base_price)"\s*:\s*\d/ }
];

// ── BLA: Payment/Shipping Bypass Field Patterns ───────────────────────────────
// Direct business revenue loss — highest priority
const BLA_BYPASS_FIELDS = [
    'bypass_payment', 'free_shipping',   'direct_update',  'is_free',
    'skip_payment',   'payment_skip',    'override_price', 'price_override',
    'force_free',     'admin_override',  'bypass_checkout','gwp_free',
    'complimentary',  'waive_fee',       'fee_waived',     'is_complimentary',
    'no_charge',      'zero_price',      'free_item'
];

// ── MASS ASSIGNMENT RESTRICTED FIELDS ────────────────────────────────────────
const MASS_RESTRICTED_FIELDS = [
    // Privilege/role elevation (MA-002)
    'is_admin', 'role', 'admin', 'superuser', 'account_type', 'user_type',
    // Payment bypass flags (MA-001, BLA-001/002)
    'bypass_payment', 'free_shipping', 'direct_update', 'is_free',
    'skip_payment', 'override_price', 'force_free', 'fee_waived',
    // Points/balance manipulation
    'points', 'balance', 'tier', 'credit_balance', 'soco_points',
    'credit', 'wallet_balance', 'loyalty_points', 'reward_points',
    'cashback', 'referral_credit',
    // Verification bypass
    'verified', 'kyc_verified', 'is_verified', 'is_seller', 'is_partner'
];

// ── NOSQL OPERATOR PATTERNS ───────────────────────────────────────────────────
const NOSQL_OPERATOR_PATTERNS = [
    /\[\$gt\]|\$gt[=:]/i,    /\[\$ne\]|\$ne[=:]/i,
    /\[\$nin\]|\$nin[=:[]/i, /\[\$in\]|\$in[=:[]/i,
    /\[\$or\]|\$or[=:[]/i,   /\[\$and\]|\$and[=:[]/i,
    /\[\$where\]|\$where=/i, /\[\$regex\]|\$regex=/i,
    /\[\$exists\]/i
];

// ── DANGEROUS ROUTE PATTERNS ──────────────────────────────────────────────────
const DANGEROUS_PATTERNS = [
    '/delete', '/remove', '/destroy', '/deactivate',
    '/ban', '/suspend', '/reset-password', '/change-password'
];

function isDangerous(route, category) {
    const safetyCats = ['ato', 'rate', 'dos'];
    if (!safetyCats.includes(category)) return false;
    return DANGEROUS_PATTERNS.some(p => route.toLowerCase().includes(p));
}

// ─────────────────────────────────────────────────────────────────────────────
// CATEGORY ANALYZERS
// ─────────────────────────────────────────────────────────────────────────────

// ── ATO — Account Takeover ────────────────────────────────────────────────────
function analyzeATO(method, route, statusCode, data) {
    const dataStr  = JSON.stringify(data || '');
    const routeLow = route.toLowerCase();
    const findings = [];

    // OTP value exposed in response body
    if (method === 'POST' && /otp|verify/.test(routeLow) && statusCode === 200) {
        if (/"otp"|"code"|"token"/.test(dataStr)) {
            findings.push('ATO: OTP/token value exposed in response body — client must never receive raw OTP');
        }
    }

    // ATO-002: user_id in OTP/auth response — attacker can substitute victim user_id
    if (method === 'POST' && /otp|verify.?otp|auth.*verify|login/.test(routeLow) && statusCode === 200) {
        if (/"user_?id"\s*:/.test(dataStr)) {
            findings.push('ATO: user_id in auth/OTP response — verify server derives identity from validated OTP, not from client-supplied user_id field');
        }
    }

    // ATO-001: OTP channel field visible — attacker can tamper sms/whatsapp to redirect OTP
    if (method === 'POST' && /otp|send.?otp|auth/.test(routeLow) && statusCode === 200) {
        if (/"channel"\s*:\s*"(?:sms|whatsapp|email)"/.test(dataStr)) {
            findings.push('ATO: OTP channel field in response — verify channel cannot be client-tampered to redirect OTP to attacker-controlled medium');
        }
    }

    // User ID manipulation endpoint accessible
    if (/user.?id|account.?id/.test(routeLow) && statusCode === 200) {
        findings.push('ATO: User ID manipulation endpoint accessible — verify IDOR protection');
    }

    // Logout without server-side token invalidation (ATO-003)
    if (/logout|signout/.test(routeLow) && statusCode === 200) {
        if (!/(invalid|expired|revoked|blacklisted)/.test(dataStr.toLowerCase())) {
            findings.push('ATO: Logout succeeded — verify JWT is server-side invalidated (revocation list / token version), not just client-discarded');
        }
    }

    // Password reset — verify token + rate limiting
    if (/reset.?password|forgot/.test(routeLow) && statusCode === 200) {
        findings.push('ATO: Password reset endpoint accessible — verify token expiry, single-use enforcement, and rate limiting');
    }

    // ATO-004: Email enumeration via distinct error message
    if (/forgot.?password|forgot|login/.test(routeLow) && [400, 404, 422].includes(statusCode)) {
        if (/user not found|email not found|not registered|no account/i.test(dataStr)) {
            findings.push('ATO: Email enumeration — distinct error message reveals whether email is registered (use generic message for all cases)');
        }
    }

    // ATO-008: Phone/email change without OTP re-verification
    if (/(phone|email).*(update|change|edit)|(update|change|edit).*(phone|email)/.test(routeLow) && method === 'PUT' && statusCode === 200) {
        findings.push('ATO: Phone/email change endpoint — verify OTP re-verification is enforced on the new contact before applying change');
    }

    // ATO-003: Password change — verify JWT invalidation
    if (/change.?password|update.?password/.test(routeLow) && method === 'POST' && statusCode === 200) {
        findings.push('ATO: Password change succeeded — verify all existing JWTs are invalidated server-side (token version increment or revocation list)');
    }

    return findings;
}

// ── BAC — Broken Access Control ───────────────────────────────────────────────
function analyzeBAC(method, route, statusCode, data, testType, config = {}) {
    const findings = [];
    const dataStr  = JSON.stringify(data || '');
    const routeLow = route.toLowerCase();

    if (testType === 'NO_AUTH') return []; // handled by interpretNoAuth

    // Admin endpoint accessible by community token
    if (/admin/.test(routeLow) && statusCode === 200) {
        findings.push('BAC: Admin endpoint accessible by community token — verify RBAC enforcement');
    }

    // DELETE/PUT allowed — verify ownership not just authentication
    if ((method === 'DELETE' || method === 'PUT') && statusCode === 200) {
        findings.push(`BAC: ${method} operation allowed — verify server enforces ownership check (IDOR-safe, not just authenticated)`);
    }

    // Internal/debug/staff endpoints exposed in production (ROLE-003)
    if (/\/internal\/|\/debug\/|\/private\/|\/staff\/|\/management\//.test(routeLow) && statusCode === 200) {
        findings.push('BAC: Internal/debug/staff endpoint accessible — must be blocked or IP-restricted in production');
    }

    // Seller accessing buyer data (ROLE-002)
    if (/seller|partner|vendor/.test(routeLow) && statusCode === 200) {
        if (/"order_id"|"buyer_id"|"customer_id"|"buyer_email"/.test(dataStr)) {
            findings.push('BAC: Seller/partner endpoint returning buyer order data — verify role-based data segregation');
        }
    }

    return findings;
}

// ── IDOR — Insecure Direct Object Reference ───────────────────────────────────
function analyzeIDOR(method, route, statusCode, data) {
    const findings = [];
    if (statusCode !== 200) return findings;

    const segments = route.split('/').filter(Boolean);

    const numericIdSegs = segments.filter(seg => {
        if (!/^\d+$/.test(seg)) return false;
        const n = parseInt(seg, 10);
        const segIdx = segments.indexOf(seg);
        if (n <= 20 && segIdx <= 1) return false;
        if (seg.length > 20) return false;
        return true;
    });

    // MongoDB ObjectId in path (IDOR-001 root cause)
    const mongoIdSegs = segments.filter(seg => /^[0-9a-f]{24}$/i.test(seg));

    const hasParamPattern = /\/:\w+id\b/i.test(route);

    // IDOR-001 + NOSQL-001: MongoDB operator in URL — cross-user cursor enumeration
    if (NOSQL_OPERATOR_PATTERNS.some(p => p.test(route))) {
        findings.push('IDOR CRITICAL: MongoDB operator in URL ($gt/$ne/$nin) — enables cursor-based enumeration of all records, bypassing ownership filters');
        return findings;
    }

    if (numericIdSegs.length === 0 && mongoIdSegs.length === 0 && !hasParamPattern) return findings;

    const dataStr = JSON.stringify(data || '');
    const hasUserSpecificData = [
        /"user_?id"/, /"account_?id"/, /"owner_?id"/, /"member_?id"/,
        /"email"/, /"phone"/, /"created_by"/, /"username"/, /"address"/, /"full_?name"/
    ].some(p => p.test(dataStr));

    const hasObjectData = data !== null && typeof data === 'object' &&
        (Array.isArray(data) ? data.length > 0 : Object.keys(data).length > 0);

    // Bulk cross-user data dump (IDOR-001)
    if (Array.isArray(data) && data.length > 20 && hasUserSpecificData) {
        findings.push('IDOR CRITICAL: Bulk response with PII (email/phone/address) — possible cross-user data dump via ID/cursor manipulation');
    } else if (hasUserSpecificData) {
        findings.push('IDOR: Object returns user-specific PII (email/phone/address/user_id) — verify server-side ownership enforcement');
    } else if (hasObjectData && (numericIdSegs.length > 0 || mongoIdSegs.length > 0)) {
        findings.push('IDOR: Direct object reference accessible — verify server-side ownership check (not just authentication)');
    }

    return findings;
}

// ── PII — Personally Identifiable Information ─────────────────────────────────
function analyzePII(method, route, statusCode, data, config = {}) {
    if (statusCode !== 200 || !data) return [];
    const dataStr  = JSON.stringify(data);
    const routeLow = route.toLowerCase();
    const findings = [];
    const checks   = config.pii_checks || Object.keys(PII_PATTERNS);

    checks.forEach(type => {
        const pattern = PII_PATTERNS[type];
        if (!pattern || !pattern.test(dataStr)) return;

        if (type === 'hashed_password') {
            findings.push('PII/SDE CRITICAL: Hashed password ($2b/$argon2/sha256) in response — enables offline brute-force; remove password field from API serializer');
        } else if (type === 'cost_price') {
            findings.push('PII: Business KPI data (cost_price/margin/markup) in response — competitor intelligence risk');
        } else if (type === 'internal_id') {
            findings.push('PII: Internal staff/admin ID in response — targeted phishing/social engineering risk');
        } else {
            findings.push(`PII detected: ${type} found in response`);
        }
    });

    // Custom sensitive keys from scan config
    (config.sensitive_keys || []).forEach(key => {
        if (new RegExp(`"${key}"\\s*:\\s*"[^"]+"`, 'i').test(dataStr)) {
            findings.push(`PII: Sensitive field '${key}' exposed in response`);
        }
    });

    // PII-002: Admin/staff role data returned (SC-659)
    if (/"role"\s*:\s*"(?:admin|super_admin|staff|internal|superuser)"/.test(dataStr)) {
        findings.push('PII: Admin/staff role data in response — verify endpoint is restricted to admin roles');
    }

    // PII-003: Voucher/promo codes in listing (SC-659)
    if (/voucher|promo/.test(routeLow) && /"(?:code|voucher_code)"\s*:\s*"[A-Za-z0-9]{4,}"/.test(dataStr)) {
        findings.push('PII: Voucher/promo codes in response — verify expired/used codes are filtered and not exposed in bulk');
    }

    // PII-004: Draft/unpublished content exposed (SBH-55)
    if (/"status"\s*:\s*"(?:draft|unpublished|inactive|hidden|pending_review)"/i.test(dataStr)) {
        findings.push('PII: Draft/unpublished content returned — verify visibility rules enforce published-only for public-facing endpoints');
    }

    return findings;
}

// ── SDE — Sensitive Data Exposure ─────────────────────────────────────────────
function analyzeSDE(method, route, statusCode, data) {
    if (statusCode !== 200 || !data) return [];
    const dataStr  = JSON.stringify(data);
    const findings = [];

    SDE_PATTERNS.forEach(p => {
        if (p.regex.test(dataStr)) {
            findings.push(`SDE: ${p.name} exposed in response`);
        }
    });
    return findings;
}

// ── BLA — Business Logic Abuse ────────────────────────────────────────────────
// TOP PRIORITY: Direct revenue/business impact
function analyzeBLA(method, route, statusCode, data, config = {}, sentBody = null) {
    const findings = [];
    const dataStr  = JSON.stringify(data || '');
    const routeLow = route.toLowerCase();

    // ── BLA-001/002: Payment/shipping bypass flags in sent body ───────────────
    // HIGHEST PRIORITY — bypass_payment, free_shipping, direct_update, is_free
    if (sentBody && typeof sentBody === 'object' && ['POST', 'PUT', 'PATCH'].includes(method) && statusCode === 200) {
        const sentKeysLow = Object.keys(sentBody).map(k => k.toLowerCase());
        BLA_BYPASS_FIELDS.forEach(field => {
            if (sentKeysLow.includes(field.toLowerCase())) {
                findings.push(`BLA CRITICAL: '${field}' bypass field accepted in ${method} — payment/shipping/fee validation likely bypassed`);
            }
        });
    }

    // ── Zero-total on checkout/order response (BLA-001) ───────────────────────
    if (/checkout|order|cart|payment|purchase/.test(routeLow) && statusCode === 200) {
        if (/"(?:total|grand_total|total_price|final_price|amount_due|payable_amount)"\s*:\s*0\b/.test(dataStr)) {
            findings.push('BLA CRITICAL: Checkout/order returned zero total amount — payment bypass likely accepted');
        }
        if (/"(?:shipping_fee|shipping_cost|delivery_fee|shipping_charge)"\s*:\s*0\b/.test(dataStr) && method !== 'GET') {
            findings.push('BLA: Zero shipping fee on order response — verify free_shipping flag was not injected via mass assignment');
        }
    }

    // ── Price/amount mutation endpoint ────────────────────────────────────────
    if (method === 'PUT' && /price|amount|total|discount|fee/.test(routeLow) && statusCode === 200) {
        findings.push('BLA: Price/fee modification endpoint accessible — verify server recalculates from trusted data sources');
    }

    // ── BLA-004: Bank/promo cross-application ─────────────────────────────────
    if (/promo|voucher|bank/.test(routeLow) && /apply|use|redeem|claim|activate/.test(routeLow) && statusCode === 200) {
        findings.push('BLA: Promo/bank voucher redemption — verify promo is validated against actual payment method used (no cross-bank application)');
    }

    // ── Voucher/coupon/promo abuse prevention ─────────────────────────────────
    if (/voucher|coupon|promo|discount/.test(routeLow) && statusCode === 200) {
        findings.push('BLA: Voucher/promo endpoint — verify single-use, expiry, payment method matching, and user eligibility');
    }

    // ── BLA-005: Order modification post-placement ────────────────────────────
    if (['PUT', 'PATCH'].includes(method) && /\/order\//.test(routeLow) && statusCode === 200) {
        findings.push('BLA: Order modification endpoint — verify order status blocks editing after placement (state machine enforcement)');
    }

    // ── GWP (Gift With Purchase) ID manipulation ──────────────────────────────
    // Direct business loss: free product claimed via ID manipulation
    if (/gwp|gift.?with.?purchase|free.?gift|complimentary|freebie/.test(routeLow) && statusCode === 200) {
        findings.push('BLA CRITICAL: GWP/gift endpoint accessible — verify GWP ID cannot be manipulated to claim unauthorized free products');
    }

    // ── BLA-006: Flash sale / limited-quantity race condition ─────────────────
    if (/flash.?sale|flash|limited.?qty|claim/.test(routeLow) && method === 'POST' && statusCode === 200) {
        findings.push('BLA: Flash sale/limited item claim — verify atomic server-side stock decrement to prevent race condition overselling');
    }

    // ── Order status state machine ─────────────────────────────────────────────
    if (/order.*status|status.*order/.test(routeLow) && method === 'PUT' && statusCode === 200) {
        findings.push('BLA: Order status modification — verify state machine blocks invalid transitions (e.g. completed→pending)');
    }

    // ── Points/loyalty server-side calculation ────────────────────────────────
    if (/points|loyalty|reward|cashback|soco.?point/.test(routeLow) && ['POST', 'PUT'].includes(method) && statusCode === 200) {
        findings.push('BLA: Points/loyalty endpoint — verify server calculates values, not trusting client-supplied amounts');
    }

    // ── MGM / Referral abuse ──────────────────────────────────────────────────
    if (/referral|mgm|member.?get.?member|invite/.test(routeLow) && method === 'POST' && statusCode === 200) {
        findings.push('BLA: Referral/MGM endpoint — verify self-referral prevention and duplicate-claim detection');
    }

    return findings;
}

// ── MASS ASSIGNMENT ───────────────────────────────────────────────────────────
function analyzeMASS(method, route, statusCode, data, sentBody, config = {}) {
    if (!sentBody || statusCode !== 200) return [];
    const findings         = [];
    const restrictedFields = config.restricted_fields || MASS_RESTRICTED_FIELDS;
    const sentKeysLow      = Object.keys(typeof sentBody === 'object' ? sentBody : {}).map(k => k.toLowerCase());

    restrictedFields.forEach(field => {
        if (sentKeysLow.includes(field.toLowerCase())) {
            findings.push(`Mass Assignment: restricted field '${field}' accepted — server must enforce a strict field whitelist`);
        }
    });
    return findings;
}

// ── AUTH — Missing Authentication ─────────────────────────────────────────────
function analyzeAUTH(method, route, statusCode, testType) {
    if (testType !== 'NO_AUTH') return [];
    if (AUTH_FAIL_CODES.includes(statusCode)) {
        return [`AUTH: Endpoint accessible without authentication (HTTP ${statusCode}) — missing or bypassed auth middleware`];
    }
    return [];
}

// ── NOSQL INJECTION ───────────────────────────────────────────────────────────
function analyzeNoSQL(method, route, statusCode, data) {
    const findings = [];
    const routeLow = route.toLowerCase();

    // NOSQL-001: MongoDB operator in URL — cursor/filter injection
    if (NOSQL_OPERATOR_PATTERNS.some(p => p.test(route))) {
        findings.push('NoSQL CRITICAL: MongoDB operator in URL ($gt/$ne/$nin/$where) — cross-user data enumeration or auth bypass possible');
    }

    // Search/filter/query endpoint — verify injection protection
    if (statusCode === 200 && /search|filter|query|find/.test(routeLow)) {
        findings.push('NoSQL: Filter/query endpoint — verify MongoDB operator injection is blocked ($gt, $ne, $where, $regex operators)');
    }

    // Bulk user data response — possible cursor/NoSQL-injection data dump (IDOR-001)
    if (statusCode === 200 && Array.isArray(data) && data.length > 50) {
        const dataStr = JSON.stringify(data);
        if (/"email"|"phone"|"address"|"user_id"/.test(dataStr)) {
            findings.push('NoSQL: Large bulk user PII dataset returned — verify NoSQL cursor injection is not enabling cross-user data dump');
        }
    }

    // NOSQL-002: Login endpoint — verify operator injection bypass blocked
    if (/login|auth\/sign/.test(routeLow) && method === 'POST' && statusCode === 200) {
        findings.push('NoSQL: Login returned 200 — verify server rejects MongoDB operator payloads ({"email":{"$gt":""},"password":{"$gt":""}})');
    }

    return findings;
}

// ── SQL INJECTION ─────────────────────────────────────────────────────────────
function analyzeSQLi(method, route, statusCode, data) {
    const findings = [];
    const dataStr  = JSON.stringify(data || '');
    const sqlErrors = [
        /sql syntax/i, /mysql/i, /mariadb/i, /postgres/i, /sqlite/i,
        /ora-\d+/i, /odbc/i, /sequelize/i, /knex/i, /syntax error at or near/i,
        /pg\s+error|pg\.query/i, /typeorm.*error|prisma.*error/i,
        /unclosed quotation|unterminated string literal/i
    ];

    if (sqlErrors.some(p => p.test(dataStr))) {
        findings.push('SQLi CRITICAL: SQL error signature in response — SQL injection point likely present');
    }
    return findings;
}

// ── SSRF ──────────────────────────────────────────────────────────────────────
function analyzeSSRF(method, route, statusCode, data) {
    const findings = [];
    const dataStr  = JSON.stringify(data || '');
    if (/127\.0\.0\.1|localhost|169\.254\.169\.254|metadata\.google|internal\-service/i.test(dataStr)) {
        findings.push('SSRF: Internal host / cloud metadata URL in response — SSRF vulnerability likely');
    }
    return findings;
}

// ── XSS — Cross-Site Scripting + SSTI ────────────────────────────────────────
function analyzeXSS(method, route, statusCode, data) {
    if (!data) return [];
    const dataStr  = JSON.stringify(data);
    const routeLow = route.toLowerCase();
    const findings = [];

    // Reflected/stored script tag
    if (/<script[\s>]/i.test(dataStr))     findings.push('XSS: <script> tag in response — reflected or stored XSS possible');

    // javascript: URI (XSS-001: callback_url reflection)
    if (/javascript:/i.test(dataStr))      findings.push('XSS: javascript: URI in response — check callback_url/redirect_url for open redirect + XSS');

    // Inline event handlers (onload, onerror, onclick)
    if (/<[a-z]+\s+on\w+=/i.test(dataStr)) findings.push('XSS: Inline event handler attribute (onload/onerror/onclick) in response — potential stored XSS');

    // href/src/action with javascript:
    if (/<[a-z]+\s+(?:href|src|action)\s*=\s*["']?javascript:/i.test(dataStr)) {
        findings.push('XSS CRITICAL: javascript: URI in href/src/action — direct XSS execution');
    }

    // SSTI: Handlebars / Jinja2 — from SSTI-001 (poll/email template injection)
    if (/\{\{.*?\}\}/g.test(dataStr))      findings.push('XSS/SSTI: {{}} template expression in response — verify SSTI protection (Handlebars/Jinja2)');

    // SSTI: JavaScript template literal
    if (/\$\{[^}]+\}/g.test(dataStr))      findings.push('SSTI: ${} expression in response — possible JavaScript template injection');

    // SSTI: ERB/EJS
    if (/<%[=\-]?[^%]+%>/g.test(dataStr))  findings.push('SSTI: <%=%> ERB/EJS expression in response — server-side template injection possible');

    // XSS-001: Redirect/callback URL endpoints — must validate against allowlist
    if (/callback_url|redirect_url|next_url|return_url|oauth.*callback/.test(routeLow) && statusCode === 200) {
        findings.push('XSS/Open Redirect: URL redirect parameter endpoint — verify callback_url validated against strict allowlist, javascript: URIs must be rejected');
    }

    return findings;
}

// ── RATE LIMITING ─────────────────────────────────────────────────────────────
function analyzeRATE(method, route, statusCode, requestCount) {
    const findings = [];
    if (/login|otp|verify|register|forgot|reset|password|search/.test(route) && statusCode !== 429 && requestCount > 1) {
        findings.push('RATE: No 429 on sensitive auth/search endpoint — rate limiting may be absent; verify server-side throttling');
    }
    return findings;
}

// ── DoS — Denial of Service ───────────────────────────────────────────────────
function analyzeDoS(method, route, statusCode, data) {
    const findings = [];

    // DOS-001: Unbounded pagination (SC_Issues 2025)
    if (/limit=\d{4,}|page_size=\d{4,}|per_page=\d{4,}|size=\d{4,}/.test(route)) {
        findings.push('DoS CRITICAL: Unbounded pagination parameter — single request can dump millions of records and OOM the server');
    }

    // Heavy export/bulk endpoints
    if (/export|report|analytics|bulk|download/.test(route.toLowerCase()) && statusCode === 200) {
        findings.push('DoS: Heavy data export/bulk endpoint accessible — verify maximum row/file size limits enforced');
    }

    // DOS-002: Deeply nested filters
    if (/filter\[.*\[.*\[|query\[.*\[.*\[/.test(route)) {
        findings.push('DoS: Deeply nested filter/query parameter — may cause regex backtracking or parser CPU spike');
    }

    // Server not enforcing page size cap
    if (Array.isArray(data) && data.length > 1000) {
        findings.push('DoS: Response array >1000 items — verify server enforces a maximum page size cap');
    }

    return findings;
}

// ── CATEGORY DISPATCHER ──────────────────────────────────────────────────────
// bla dispatcher passes sentBody (b) and config (c) for bypass field detection
const DISPATCHERS = {
    ato:   (m, r, s, d, t, c, b) => analyzeATO(m, r, s, d),
    bac:   (m, r, s, d, t, c, b) => analyzeBAC(m, r, s, d, t, c),
    idor:  (m, r, s, d, t, c, b) => analyzeIDOR(m, r, s, d),
    pii:   (m, r, s, d, t, c, b) => analyzePII(m, r, s, d, c),
    sde:   (m, r, s, d, t, c, b) => analyzeSDE(m, r, s, d),
    bla:   (m, r, s, d, t, c, b) => analyzeBLA(m, r, s, d, c, b),
    mass:  (m, r, s, d, t, c, b) => analyzeMASS(m, r, s, d, b, c),
    auth:  (m, r, s, d, t, c, b) => analyzeAUTH(m, r, s, t),
    nosql: (m, r, s, d, t, c, b) => analyzeNoSQL(m, r, s, d),
    sqli:  (m, r, s, d, t, c, b) => analyzeSQLi(m, r, s, d),
    ssrf:  (m, r, s, d, t, c, b) => analyzeSSRF(m, r, s, d),
    xss:   (m, r, s, d, t, c, b) => analyzeXSS(m, r, s, d),
    rate:  (m, r, s, d, t, c, b) => analyzeRATE(m, r, s, 1),
    dos:   (m, r, s, d, t, c, b) => analyzeDoS(m, r, s, d),
};

/**
 * Run all enabled categories against an endpoint response.
 */
function scanEndpoint(endpoint, resolvedPath, withAuthResp, noAuthResp, scanConfig, sentBody, testId) {
    const results    = [];
    const categories = scanConfig.enabled_categories || Object.keys(DISPATCHERS);
    let   idCounter  = testId;

    categories.forEach(cat => {
        const dispatcher = DISPATCHERS[cat.toLowerCase()];
        if (!dispatcher) return;

        if (scanConfig.skip_dangerous && isDangerous(resolvedPath, cat.toLowerCase())) {
            results.push(makeResult(++idCounter, endpoint, resolvedPath, cat, 'SKIP',
                null, null, 'Skipped — dangerous route in safe mode'));
            return;
        }

        // WITH_AUTH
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

        // NO_AUTH
        if (noAuthResp && scanConfig.test_no_auth !== false) {
            const authResult   = interpretNoAuth(noAuthResp.status);
            const authFindings = dispatcher(
                endpoint.method, resolvedPath,
                noAuthResp.status, noAuthResp.body,
                'NO_AUTH', scanConfig, null
            );
            const finalResult  = authResult === 'FAIL' || authFindings.length > 0 ? 'FAIL' : authResult;
            const explanation  = authResult === 'FAIL'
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
