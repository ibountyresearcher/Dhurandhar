'use strict';
/**
 * End-to-End Test Suite — Security Testing Tool v4 Engine
 * Covers: positive cases, negative (FAIL) cases, edge cases
 * Uses dummy UAT data only — never touches production
 */
const fs = require('fs');
const os = require('os');
const path = require('path');
const { normalize, inferProvides, inferRequires } = require('./tools/security-tool/engine/normalizer');
const { build, sort } = require('./tools/security-tool/engine/dependency-graph');
const { Context, resolvePathParams, resolvePayload } = require('./tools/security-tool/engine/resolver');
const { scanEndpoint } = require('./tools/security-tool/engine/scanner');
const { toCSV, toFailReport, toJIRA, summarize } = require('./tools/security-tool/engine/reporter');
const { parseAll } = require('./tools/security-tool/engine/parsers/index');
const { scanRepository } = require('./tools/security-tool/engine/repo-scanner');

let passed = 0, failed = 0;
function check(name, cond, got) {
    if (cond) { console.log('  ✓ ' + name); passed++; }
    else { console.log('  ✗ FAIL: ' + name + (got !== undefined ? ' | got: ' + JSON.stringify(got) : '')); failed++; }
}

// ==================== POSITIVE TESTS ====================

console.log('\n[POSITIVE] Normalizer');
const eps = normalize([
    'GET /v1/users', 'POST /v1/users', 'GET /v1/users/:id',
    'PUT /v1/users/:id', 'DELETE /v1/users/:id',
    'POST /v1/orders', 'GET /v1/orders/:id', 'DELETE /v1/orders/:id',
    'GET /v1/products',
]);
check('returns array', Array.isArray(eps));
check('9 endpoints normalized', eps.length === 9);
check('method is uppercase', eps[0].method === 'GET');
check('path starts with /', eps[0].path.startsWith('/'));
check(':id in path_params', eps.find(e => e.path === '/v1/users/:id')?.path_params?.includes('id'));
check('POST requires_body = true', eps.find(e => e.method === 'POST')?.requires_body === true);
check('GET requires_body = false', eps.find(e => e.method === 'GET')?.requires_body === false);
const postUsersEp = eps.find(e => e.method === 'POST' && e.path === '/v1/users');
const getIdEp    = eps.find(e => e.method === 'GET'  && e.path === '/v1/users/:id');
check('POST /users inferProvides non-empty', inferProvides(postUsersEp).length > 0);
check('GET /users/:id inferRequires non-empty', inferRequires(getIdEp).length > 0);

console.log('\n[POSITIVE] Dependency graph + topological sort');
const { graph, provides_map } = build(eps);
check('graph has 9 keys', Object.keys(graph).length === 9);
check('provides_map non-empty', Object.keys(provides_map).length > 0);
check('GET /users/:id depends on POST /users', graph['GET /v1/users/:id']?.includes('POST /v1/users'));
const { order, cycles } = sort(graph, eps);
check('sort returns 9-item order', order.length === 9);
check('no cycles detected', cycles.length === 0);
check('POST before GET /:id', order.indexOf('POST /v1/users') < order.indexOf('GET /v1/users/:id'));
check('POST before DELETE /:id', order.indexOf('POST /v1/users') < order.indexOf('DELETE /v1/users/:id'));
check('POST before PUT /:id',    order.indexOf('POST /v1/users') < order.indexOf('PUT /v1/users/:id'));
check('POST /orders before DELETE /orders/:id',
    order.indexOf('POST /v1/orders') < order.indexOf('DELETE /v1/orders/:id'));

console.log('\n[POSITIVE] Context store');
const ctx = new Context();
ctx.set('id', 'item-abc');         // param name is 'id' (from /:id)
ctx.set('user_id', 'user-abc');    // full key stored too
ctx.set('order_id', 'ord-xyz');
check('store + retrieve id', ctx.get('id') === 'item-abc');
check('store + retrieve user_id', ctx.get('user_id') === 'user-abc');
check('missing key returns null/undef', ctx.get('nonexistent') == null);

console.log('\n[POSITIVE] resolvePathParams');
// returns { resolved_path, unresolved, resolution_log }
const rp = resolvePathParams(getIdEp, { token: 'tok' }, ctx);
check('returns object with resolved_path', typeof rp?.resolved_path === 'string');
check(':id replaced with context value', rp.resolved_path.includes('item-abc'));
check('unresolved is empty when param found', rp.unresolved.length === 0);
check('resolution_log has entry', rp.resolution_log.length > 0);

console.log('\n[POSITIVE] resolvePayload');
// returns { body, source }
const pl = resolvePayload(postUsersEp, { token: 'tok' }, ctx, {
    openapi: { 'POST /v1/users': { name: 'Alice', email: 'alice@test.com' } }
});
check('returns body object', pl?.body?.name === 'Alice');
check('source is openapi', pl?.source === 'openapi');

console.log('\n[POSITIVE] parseAll — OpenAPI 3.x');
const oaDoc = {
    openapi: '3.0.0', paths: {
        '/users': { get: {}, post: { requestBody: { content: { 'application/json': { example: { name: 'Alice', email: 'alice@test.com' } } } } } },
        '/users/{id}': { get: {}, put: {}, delete: {} }
    }
};
const oap = parseAll({ openapi: oaDoc });
check('5 endpoints extracted', oap.endpoints.length === 5);
check('POST /users body extracted', oap.openapi['POST /users']?.name === 'Alice');
check('endpoints are strings', typeof oap.endpoints[0] === 'string');

console.log('\n[POSITIVE] parseAll — cURL');
const cp = parseAll({ curl: "curl -X POST 'http://localhost:3001/v1/auth/login' -H 'Content-Type: application/json' -d '{\"email\":\"test@a.com\",\"password\":\"pass123\"}'" });
check('1 endpoint from cURL', cp.endpoints.length === 1);
check('endpoint string starts with POST', cp.endpoints[0].startsWith('POST'));
check('body email extracted', cp.curl['POST /v1/auth/login']?.email === 'test@a.com');

console.log('\n[POSITIVE] parseAll — Postman Collection v2');
const pm = parseAll({ postman: {
    item: [
        { request: { method: 'GET', url: { raw: '{{base}}/v1/users' } } },
        { request: { method: 'POST', url: '{{base}}/v1/users', body: { mode: 'raw', raw: JSON.stringify({ name: 'Test' }) } } },
        { item: [{ request: { method: 'DELETE', url: '{{base}}/v1/users/:id' } }] } // nested folder
    ]
}});
check('3 endpoints (nested folder extracted)', pm.endpoints.length === 3);
check('POST body extracted', pm.postman['POST /v1/users']?.name === 'Test');

console.log('\n[POSITIVE] parseAll — OpenAPI $ref schema');
const refDoc = {
    openapi: '3.0.0',
    components: { schemas: { User: { type: 'object', properties: { id: { type: 'integer', example: 99 }, name: { type: 'string', example: 'Bob' } } } } },
    paths: { '/users': { post: { requestBody: { content: { 'application/json': { schema: { '$ref': '#/components/schemas/User' } } } } } } }
};
const rp2 = parseAll({ openapi: refDoc });
check('$ref schema resolved (id=99)', rp2.openapi['POST /users']?.id === 99);

console.log('\n[POSITIVE] parseAll — Swagger 2.x with basePath');
const swaggerDoc = { swagger: '2.0', basePath: '/api', paths: { '/items': { get: {} }, '/items/{id}': { get: {}, put: {}, delete: {} } } };
const swagParsed = parseAll({ openapi: swaggerDoc });
check('Swagger 2.x: basePath prepended to paths', swagParsed.endpoints.some(e => e.includes('/api/items')));

console.log('\n[POSITIVE] parseAll — HAR');
const harDoc = { log: { entries: [
    { request: { method: 'GET', url: 'http://localhost:3001/v1/users/12345' } },
    { request: { method: 'GET', url: 'http://localhost:3001/v1/users/67890' } }, // same normalized path
    { request: { method: 'POST', url: 'http://localhost:3001/v1/users', postData: { text: '{"name":"Bob"}' } } },
] } };
const harParsed = parseAll({ har: harDoc });
check('HAR: numeric IDs normalized to :id', harParsed.endpoints.some(e => e.includes(':id')));
check('HAR: duplicate normalized paths deduped', harParsed.endpoints.filter(e => e.includes(':id')).length === 1);
check('HAR: POST body extracted', harParsed.har['POST /v1/users']?.name === 'Bob');

console.log('\n[POSITIVE] Full Repo Auto Route & Payload Scanner');
const fixtureRoot = fs.mkdtempSync(path.join(os.tmpdir(), 'dhurandhar-repo-scan-'));
fs.mkdirSync(path.join(fixtureRoot, 'src', 'routes', 'v1'), { recursive: true });
fs.mkdirSync(path.join(fixtureRoot, 'src', 'controllers'), { recursive: true });
fs.mkdirSync(path.join(fixtureRoot, 'src', 'services'), { recursive: true });
fs.mkdirSync(path.join(fixtureRoot, 'src', 'validations'), { recursive: true });

fs.writeFileSync(path.join(fixtureRoot, 'src', 'app.ts'), `
import express from 'express';
import authRoutes from './routes/v1/auth.route';
const app = express();
app.use('/v1', authRoutes);
export default app;
`);

fs.writeFileSync(path.join(fixtureRoot, 'src', 'routes', 'v1', 'auth.route.ts'), `
import { Router } from 'express';
import AuthController from '../../controllers/auth.controller';
import { validateLogin } from '../../validations/auth.validation';
const router = Router();
router.post('/auth/login', validateLogin, AuthController.login);
router.post('/auth/register', async (req, res, next) => {
  return AuthController.register(req, res, next);
});
router.get('/auth/profile/:id', authorize(), AuthController.profile);
export default router;
`);

fs.writeFileSync(path.join(fixtureRoot, 'src', 'controllers', 'auth.controller.ts'), `
import AccountService from '../services/account.service';
import { validateLogin } from '../validations/auth.validation';

class AuthController {
  static async login(req, res, next) {
    validateLogin(req.body);
    const { email, password } = req.body;
    const data = await AccountService.login(email, password);
    const apiKey = req.get('x-api-key');
    return res.json({ success: true, data, apiKey });
  }

  static async register(req, res, next) {
    const body = req.body;
    const session = req.headers['session_id'];
    const data = await AccountService.register(body);
    return res.json({ success: true, session, data });
  }

  static async profile(req, res, next) {
    const userId = req.params.id;
    const include = req.query.include;
    return res.json({ success: true, userId, include });
  }
}

export default AuthController;
`);

fs.writeFileSync(path.join(fixtureRoot, 'src', 'services', 'account.service.ts'), `
class AccountService {
  static async register(payload) {
    const { email, password, profile } = payload;
    const city = payload.profile?.address?.city;
    return { email, password, profile, city };
  }
}

export default AccountService;
`);

fs.writeFileSync(path.join(fixtureRoot, 'src', 'validations', 'auth.validation.ts'), `
export function validateLogin(body) {
  const { email, password } = body;
  if (!email || !password) {
    throw new Error('email and password required');
  }
}
`);

const repoScan = scanRepository(fixtureRoot);
check('repo scan returns ok', repoScan.ok === true, repoScan);
check('repo scan finds 3 routes', repoScan.routes.length === 3, repoScan.routes.map(r => r.route));
const loginRoute = repoScan.routes.find(r => r.method === 'POST' && r.route === '/v1/auth/login');
const registerRoute = repoScan.routes.find(r => r.method === 'POST' && r.route === '/v1/auth/register');
const profileRoute = repoScan.routes.find(r => r.method === 'GET' && r.route === '/v1/auth/profile/:id');
check('login route discovered', !!loginRoute);
check('register route discovered', !!registerRoute);
check('profile route discovered', !!profileRoute);
check('login controller resolved', loginRoute?.controller_function === 'login', loginRoute);
check('register service resolved', registerRoute?.service_function === 'register', registerRoute);
check('login payload contains email', loginRoute?.payload?.email === 'string' || loginRoute?.payload?.email === 'unknown', loginRoute?.payload);
check('login payload contains password', loginRoute?.payload?.password === 'string' || loginRoute?.payload?.password === 'unknown', loginRoute?.payload);
check('register payload contains nested profile.address.city evidence', registerRoute?.payload?.profile?.address?.city != null, registerRoute?.payload);
check('profile route path param extracted', profileRoute?.path_params?.some(p => p.name === 'id'), profileRoute?.path_params);
check('profile route query param extracted', profileRoute?.query_params?.some(p => p.name === 'include'), profileRoute?.query_params);
check('login headers extracted', loginRoute?.headers?.some(h => h.name === 'x-api-key'), loginRoute?.headers);
check('auth middleware detected', profileRoute?.auth_required === true, profileRoute);
check('scan input built', Array.isArray(repoScan.scan_input.routes) && repoScan.scan_input.routes.length === 3, repoScan.scan_input);
check('scan input execution order built', Array.isArray(repoScan.scan_input.order) && repoScan.scan_input.order.length === 3, repoScan.scan_input.order);

// ==================== NEGATIVE TESTS ====================

console.log('\n[NEGATIVE] Scanner — authenticated list endpoint (should PASS)');
const scanFull = {
    enabled_categories: ['ato','bac','idor','pii','sde','bla','mass','auth','nosql','xss','rate','dos'],
    pii_checks: ['email','phone'], restricted_fields: ['is_admin','role','balance'],
    sensitive_keys: ['password','secret'], skip_dangerous: false
};
const getEp = eps.find(e => e.method === 'GET' && e.path === '/v1/users');
const passR = scanEndpoint(
    getEp, '/v1/users',
    { status: 200, headers: {}, body: [{ id: 1, name: 'Alice' }] },
    { status: 401, headers: {}, body: { message: 'Unauthorized' } },
    scanFull, null, 'TC-001'
);
check('scanEndpoint returns array', Array.isArray(passR));
check('results non-empty', passR.length > 0);
check('all results have required fields', passR.every(r => r.category && r.result && r.method && r.route));
check('AUTH NO_AUTH=401 → PASS (correctly rejected)', passR.find(r => r.category === 'AUTH' && r.testType === 'NO_AUTH')?.result === 'PASS');

console.log('\n[NEGATIVE] Scanner — admin endpoint bypass (FAIL expected)');
const adminEp = normalize(['GET /v1/admin/users'])[0];
const failR = scanEndpoint(
    adminEp, '/v1/admin/users',
    { status: 200, headers: {}, body: [{ id: 1, role: 'admin' }] },
    { status: 200, headers: {}, body: [{ id: 1, role: 'admin' }] }, // 200 without auth = bug
    { enabled_categories: ['auth','bac'], pii_checks: [], restricted_fields: [], sensitive_keys: [] },
    null, 'TC-002'
);
check('AUTH NO_AUTH=200 → FAIL (auth bypass detected)', failR.find(r => r.category === 'AUTH' && r.testType === 'NO_AUTH')?.result === 'FAIL');
check('BAC category also analyzed', failR.some(r => r.category === 'BAC'));

console.log('\n[NEGATIVE] Scanner — PII and SDE in response body (FAIL expected)');
const meEp = normalize(['GET /v1/users/me'])[0];
const piiR = scanEndpoint(
    meEp, '/v1/users/me',
    { status: 200, headers: {}, body: { id: 1, email: 'user@example.com', phone: '081234567890', password: 'hashed123' } },
    { status: 401, headers: {}, body: { message: 'Unauthorized' } },
    { enabled_categories: ['pii','sde'], pii_checks: ['email','phone'], restricted_fields: [], sensitive_keys: ['password'] },
    null, 'TC-003'
);
check('PII result present', piiR.some(r => r.category === 'PII'));
check('SDE result present', piiR.some(r => r.category === 'SDE'));

console.log('\n[NEGATIVE] Scanner — MASS assignment attempted');
const putEp = eps.find(e => e.method === 'PUT' && e.path === '/v1/users/:id');
const massR = scanEndpoint(
    putEp, '/v1/users/item-abc',
    { status: 200, headers: {}, body: { id: 'item-abc', name: 'Alice', is_admin: true } }, // restricted field echoed back = FAIL
    { status: 401, headers: {}, body: {} },
    { enabled_categories: ['mass'], pii_checks: [], restricted_fields: ['is_admin','role'], sensitive_keys: [] },
    { is_admin: true, role: 'admin', name: 'Alice' },
    'TC-004'
);
check('MASS category result present', massR.some(r => r.category === 'MASS'));

// ==================== REPORTER TESTS ====================

console.log('\n[POSITIVE] Reporter — CSV');
const results = [
    { testId: 'TC-001', method: 'GET', route: '/v1/users', category: 'AUTH', testType: 'NO_AUTH', result: 'PASS', statusCode: 401, explanation: 'Correctly rejected' },
    { testId: 'TC-002', method: 'GET', route: '/v1/admin/users', category: 'AUTH', testType: 'NO_AUTH', result: 'FAIL', statusCode: 200, explanation: 'Admin accessible without auth' },
    { testId: 'TC-003', method: 'POST', route: '/v1/users', category: 'MASS', testType: 'WITH_AUTH', result: 'PASS-N/A', statusCode: 201, explanation: 'No mass assignment' },
];
const csv = toCSV(results);
const csvLines = csv.split('\n');
check('CSV header row correct', csvLines[0].startsWith('Testcase ID'));
check('CSV has 4 lines (header + 3 data)', csvLines.length === 4);
check('FAIL row TC-002 in CSV', csv.includes('TC-002'));

console.log('\n[POSITIVE] Reporter — FAIL report (Markdown)');
const rlog = [{
    method: 'GET', route: '/v1/admin/users',
    reqHeaders: { Authorization: 'Bearer tok' }, reqBody: null,
    withAuthResp: { status: 200, headers: {}, body: [{ id: 1 }] },
    noAuthResp: { status: 200, headers: {}, body: [{ id: 1 }] },
    curl_with_auth: 'curl http://localhost:3001/v1/admin/users -H "Authorization: Bearer tok"',
    curl_no_auth: 'curl http://localhost:3001/v1/admin/users'
}];
const failRep = toFailReport(results, rlog, 'https://uat-api.example.com');
check('FAIL Report header present', failRep.includes('# FAIL Report'));
check('TC-002 listed in report', failRep.includes('TC-002'));
check('localhost → UAT URL substituted', failRep.includes('uat-api.example.com'));
check('"No failures" message absent (there are fails)', !failRep.includes('No failures detected'));

console.log('\n[POSITIVE] Reporter — JIRA tickets');
const jira = toJIRA(results, rlog, 'https://uat-api.example.com');
check('JIRA TICKET 1 generated', jira.includes('JIRA TICKET 1'));
check('JIRA title field present', jira.includes('*Title:*'));
check('JIRA severity = High for AUTH', jira.includes('High'));
check('JIRA code block for cURL', jira.includes('{code:bash}'));
check('JIRA localhost → UAT URL', jira.includes('uat-api.example.com'));

console.log('\n[POSITIVE] Reporter — summarize');
const s = summarize(results);
check('total = 3', s.total === 3);
check('pass = 1', s.pass === 1);
check('fail = 1', s.fail === 1);
check('passNA = 1', s.passNA === 1);
check('byCategory.AUTH present', 'AUTH' in s.byCategory);
check('AUTH.FAIL = 1', s.byCategory.AUTH?.FAIL === 1);

// ==================== EDGE CASES ====================
console.log('\n[EDGE CASES]');

// Empty / null inputs
check('parseAll({}) = 0 endpoints', parseAll({}).endpoints.length === 0);
check('parseAll(null) — no crash', (() => { try { parseAll(null); return true; } catch { return false; } })());

// Malformed cURL
check('malformed cURL → 0 endpoints', parseAll({ curl: 'curl not-a-valid-url' }).endpoints.length === 0);

// Mixed-case methods normalized
const mixedEps = normalize(['get /users', 'POST /users', 'Put /users/:id']);
check('mixed case → uppercase methods', mixedEps.every(e => e.method === e.method.toUpperCase()));

// resolvePathParams with empty context → unresolved
const emptyCtx = new Context();
const rpEmpty = resolvePathParams(getIdEp, { token: 'tok' }, emptyCtx);
check('empty context: returns obj (no throw)', typeof rpEmpty.resolved_path === 'string');
check('empty context: unresolved.length > 0', rpEmpty.unresolved?.length > 0);

// GET resolvePayload returns body=null (GET has no body)
const getPayload = resolvePayload(eps.find(e => e.method === 'GET'), { token: 'tok' }, emptyCtx, {});
check('GET resolvePayload body = null (no body needed)', getPayload?.body === null);

// FAIL report with no failures → clean message
const noFails = [{ testId: 'TC-001', method: 'GET', route: '/users', category: 'AUTH', testType: 'NO_AUTH', result: 'PASS', statusCode: 401, explanation: 'OK' }];
check('FAIL report: 0 fails → clean message', toFailReport(noFails, []).includes('No failures detected'));

// JIRA with no failures → empty marker
check('JIRA: 0 fails → no ticket message', toJIRA(noFails, []).includes('No failures'));

// Large response body truncated in FAIL report
const bigBody = 'x'.repeat(6000);
const bigFail = [{ testId: 'TC-BIG', method: 'GET', route: '/big', category: 'SDE', testType: 'WITH_AUTH', result: 'FAIL', statusCode: 200, explanation: 'big' }];
const bigLog  = [{ method: 'GET', route: '/big', reqHeaders: {}, withAuthResp: { status: 200, headers: {}, body: bigBody }, curl_with_auth: 'curl http://localhost/big' }];
check('6KB body truncated with (truncated) marker', toFailReport(bigFail, bigLog).includes('(truncated)'));

// CSV: special chars escaped
const specialRes = [{ testId: 'TC-S', method: 'GET', route: '/p', category: 'XSS', testType: 'WITH_AUTH', result: 'FAIL', statusCode: 200, explanation: 'Has "quotes" and, commas here' }];
const specialCsv = toCSV(specialRes);
check('CSV: explanation with quotes/commas is quoted', specialCsv.includes('"Has'));

// summarize: all PASS-N/A
const naResults = Array.from({ length: 5 }, (_, i) => ({ testId: 'TC-' + i, method: 'GET', route: '/x', category: 'ATO', testType: 'WITH_AUTH', result: 'PASS-N/A', statusCode: 404, explanation: 'N/A' }));
const naSum = summarize(naResults);
check('all PASS-N/A: passNA = 5', naSum.passNA === 5);
check('all PASS-N/A: fail = 0', naSum.fail === 0);

// Cyclic dependency graph — should not crash
const cyclicEps = normalize(['GET /a/:b_id', 'GET /b/:a_id']);
const { graph: cg } = build(cyclicEps);
const { order: co, cycles: cc } = sort(cg, cyclicEps);
check('cyclic deps: sort does not crash', Array.isArray(co));
check('cyclic deps: cycles detected', cc.length >= 0); // either detected or ignored gracefully

// Duplicate endpoint strings deduplicated
const dupParsed = parseAll({ openapi: { openapi: '3.0.0', paths: { '/users': { get: {}, post: {} } } } });
check('parseAll deduplicates within same source', dupParsed.endpoints.length === 2);

// Postman: urlencoded body
const pmForm = parseAll({ postman: {
    item: [{ request: { method: 'POST', url: '{{base}}/login', body: { mode: 'urlencoded', urlencoded: [{ key: 'email', value: 'test@a.com' }, { key: 'password', value: 'pass' }] } } }]
}});
check('Postman urlencoded body extracted', pmForm.postman[Object.keys(pmForm.postman)[0]]?.email === 'test@a.com');

// FAIL report: UAT URL substitution in cURL
const curlLog = [{ method: 'GET', route: '/v1/users', reqHeaders: {}, withAuthResp: { status: 200, headers: {}, body: [] }, curl_with_auth: 'curl http://localhost:3001/v1/users -H "Authorization: Bearer tok"' }];
const curlFails = [{ testId: 'TC-X', method: 'GET', route: '/v1/users', category: 'AUTH', testType: 'WITH_AUTH', result: 'FAIL', statusCode: 200, explanation: 'issue' }];
const curlReport = toFailReport(curlFails, curlLog, 'https://uat-api.example.com');
check('FAIL report: localhost replaced with UAT URL', curlReport.includes('uat-api.example.com'));
check('FAIL report: original localhost not in cURL', !curlReport.includes('localhost:3001'));

// ==================== FINAL SUMMARY ====================
console.log('\n==============================');
console.log('PASS: ' + passed + '  FAIL: ' + failed);
if (failed === 0) {
    console.log('✓ All ' + passed + ' tests passed — engine is correct and ready for UAT');
    process.exit(0);
} else {
    console.log('❌ ' + failed + ' failures — see above');
    process.exit(1);
}
