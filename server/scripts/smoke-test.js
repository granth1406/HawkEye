#!/usr/bin/env node
/**
 * HawkEye end-to-end smoke test.
 *
 * Starts the API against a throwaway database, with the third-party security
 * APIs (VirusTotal, Google Safe Browsing, HaveIBeenPwned, Pwned Passwords)
 * replaced by a local stub, then exercises every route: auth, file/URL/password/
 * the password check, stats, and the whole 2FA lifecycle.
 *
 * Usage:
 *   node scripts/smoke-test.js            # needs a MongoDB reachable via MONGO_URI
 *   MONGO_URI=mongodb://127.0.0.1:27017/hawkeye_smoke node scripts/smoke-test.js
 *
 * Exit code 0 = everything passed.
 */
require('dotenv').config();

const http = require('http');
const crypto = require('crypto');
const { spawn } = require('child_process');
const path = require('path');
const mongoose = require('mongoose');
const speakeasy = require('speakeasy');

const ROOT = path.join(__dirname, '..');
const STUB_PORT = 5098;
const API_PORT = 5099;
const NOKEY_PORT = 5100;

const BASE = `http://127.0.0.1:${API_PORT}`;
const MONGO_URI = process.env.MONGO_URI || 'mongodb://127.0.0.1:27017/hawkeye_smoke';
const JWT_SECRET = 'smoke-test-jwt-secret';
const ENCRYPTION_KEY = 'smoke-test-encryption-key-32chars!';

// The test decrypts the pending 2FA secret, so it has to share the server's key.
process.env.ENCRYPTION_KEY = ENCRYPTION_KEY;
process.env.JWT_SECRET = JWT_SECRET;

const results = [];
function check(name, ok, detail) {
  results.push({ name, ok, detail });
  console.log(`${ok ? 'PASS' : 'FAIL'}  ${name}${ok || !detail ? '' : `  -> ${detail}`}`);
}

// The session is an httpOnly cookie, so this client keeps one like a browser
// would. `token` is now only a flag meaning "send the session": there is no
// token in any response body to send instead.
let sessionCookie = null;

async function req(method, urlPath, { token, body, form, raw, cookie } = {}) {
  const headers = {};
  const jar = cookie === undefined ? sessionCookie : cookie;
  if (jar && (token || cookie)) headers.Cookie = jar;
  let payload;
  if (form) {
    payload = form;
  } else if (body !== undefined) {
    headers['Content-Type'] = 'application/json';
    payload = JSON.stringify(body);
  }
  const res = await fetch(`${BASE}${urlPath}`, { method, headers, body: payload });
  const setCookie = res.headers.getSetCookie ? res.headers.getSetCookie() : [];
  const session = setCookie.find((c) => c.startsWith('hawkeye_session='));
  if (process.env.SMOKE_DEBUG_COOKIE) console.log('DBG', urlPath, JSON.stringify(setCookie));
  if (session) {
    const value = session.split(';')[0];
    sessionCookie = value.endsWith('hawkeye_session=') ? null : value;
  }
  const text = await res.text();
  let json;
  try {
    json = text ? JSON.parse(text) : null;
  } catch (e) {
    json = raw ? text : null;
  }
  return { status: res.status, body: json, text, headers: res.headers };
}

// ---------------------------------------------------------------- stub APIs
const sha1 = (s) => crypto.createHash('sha1').update(s).digest('hex').toUpperCase();

function startStub() {
  const server = http.createServer((req, res) => {
    const url = new URL(req.url, `http://127.0.0.1:${STUB_PORT}`);
    const send = (status, obj) => {
      res.writeHead(status, { 'Content-Type': 'application/json' });
      res.end(obj === undefined ? '' : JSON.stringify(obj));
    };

    // Always drain the request body before answering, like a real server would.
    let raw = '';
    req.on('data', (c) => (raw += c));
    req.on('end', () => {
      // VirusTotal: hash lookup always misses so the upload path is exercised
      if (url.pathname.startsWith('/vt/files/')) return send(404, { error: { code: 'NotFoundError' } });
      if (url.pathname === '/vt/files') return send(200, { data: { type: 'analysis', id: 'analysis-file-1' } });
      if (url.pathname === '/vt/analyses/analysis-file-1')
        return send(200, {
          data: {
            attributes: {
              status: 'completed',
              stats: { malicious: 3, suspicious: 0, undetected: 60, harmless: 0, timeout: 0 },
            },
          },
        });
      if (url.pathname === '/vt/urls') return send(200, { data: { type: 'analysis', id: 'analysis-url-1' } });
      if (url.pathname === '/vt/analyses/analysis-url-1')
        return send(200, {
          data: {
            attributes: {
              status: 'completed',
              stats: { malicious: 0, suspicious: 0, undetected: 70, harmless: 0, timeout: 0 },
            },
          },
        });

      // Google Safe Browsing: threat only for URLs containing "malware"
      if (url.pathname === '/safe/threatMatches:find') {
        let target = '';
        try {
          target = JSON.parse(raw).threatInfo.threatEntries[0].url;
        } catch (e) {}
        if (String(target).includes('malware')) {
          return send(200, { matches: [{ threatType: 'MALWARE', platformType: 'ANY_PLATFORM', threat: { url: target } }] });
        }
        // Safe Browsing answers 204 with no body when nothing matches
        res.writeHead(204);
        return res.end();
      }

      // HaveIBeenPwned breached account
      if (url.pathname === '/hibp/breachedaccount') {
        const account = url.searchParams.get('account') || '';
        if (account.includes('pwned')) {
          return send(200, [
            { Name: 'Adobe', Title: 'Adobe', BreachDate: '2013-10-04', Description: 'Adobe breach' },
            { Name: 'LinkedIn', Title: 'LinkedIn', BreachDate: '2012-05-05', Description: 'LinkedIn breach' },
          ]);
        }
        return send(404, {});
      }

      // Brevo transactional email: record what was sent so the test can read the
      // verification code out of the message body.
      if (url.pathname.startsWith('/brevo/')) {
        lastEmail = { headers: req.headers, body: raw };
        return send(201, { messageId: 'stub-brevo-message-id' });
      }

      // Pwned Passwords range: reports the known test password as breached
      if (url.pathname.startsWith('/pwned/range/')) {
        const full = sha1('password123');
        const prefix = url.pathname.split('/').pop();
        res.writeHead(200, { 'Content-Type': 'text/plain' });
        if (full.slice(0, 5) === prefix) {
          return res.end(`${full.slice(5)}:12345\r\n0000000000000000000000000000000000A:3\r\n`);
        }
        return res.end('0000000000000000000000000000000000A:3\r\n');
      }

      send(404, { error: 'stub: no route' });
    });
  });
  return new Promise((resolve) => server.listen(STUB_PORT, '127.0.0.1', () => resolve(server)));
}

let lastEmail = null;

const waitForOtp = async (email, timeoutMs = 5000) => {
  const started = Date.now();
  while (Date.now() - started < timeoutMs) {
    if (lastEmail && lastEmail.body) {
      try {
        const payload = JSON.parse(lastEmail.body);
        const to = (payload.to && payload.to[0] && payload.to[0].email) || '';
        if (to.toLowerCase() === email.toLowerCase()) {
          const text = `${payload.subject || ''} ${payload.textContent || ''}`;
          const match = /\b(\d{6})\b/.exec(text);
          if (match) return match[1];
        }
      } catch (e) {}
    }
    await new Promise((r) => setTimeout(r, 100));
  }
  return null;
};

function startApi(port, extraEnv = {}) {
  const env = {
    ...process.env,
    PORT: String(port),
    MONGO_URI,
    JWT_SECRET,
    ENCRYPTION_KEY,
    EMAIL_DRIVER: 'brevo',
    BREVO_API_KEY: 'stub-brevo-key',
    MAIL_FROM: 'HawkEye <no-reply@example.com>',
    BREVO_API_BASE: `http://127.0.0.1:${STUB_PORT}/brevo/smtp/email`,
    VT_API_KEY: 'stub-vt-key',
    GOOGLE_API_KEY: 'stub-google-key',
    VT_API_BASE: `http://127.0.0.1:${STUB_PORT}/vt`,
    SAFE_BROWSING_BASE: `http://127.0.0.1:${STUB_PORT}/safe`,
    PWNED_PASSWORDS_BASE: `http://127.0.0.1:${STUB_PORT}/pwned`,
    VT_POLL_DELAY_MS: '5',
    VT_POLL_RETRIES: '3',
    ...extraEnv,
  };
  const child = spawn(process.execPath, ['index.js'], { cwd: ROOT, env, stdio: ['ignore', 'pipe', 'pipe'] });
  child.stdout.on('data', (d) => process.env.SMOKE_VERBOSE && process.stdout.write(`[api] ${d}`));
  child.stderr.on('data', (d) => process.env.SMOKE_VERBOSE && process.stderr.write(`[api] ${d}`));
  return child;
}

async function waitForHealth(port, timeoutMs = 20000) {
  const start = Date.now();
  while (Date.now() - start < timeoutMs) {
    try {
      const res = await fetch(`http://127.0.0.1:${port}/api/health`);
      if (res.ok) return true;
    } catch (e) {}
    await new Promise((r) => setTimeout(r, 250));
  }
  return false;
}

async function main() {
  const stub = await startStub();
  let api = startApi(API_PORT);
  const ok = await waitForHealth(API_PORT);
  check('server starts and /api/health responds', ok);
  if (!ok) throw new Error('server did not become healthy');

  await mongoose.connect(MONGO_URI);
  const User = require('../models/User');
  const ScanReport = require('../models/ScanReport');
  await User.deleteMany({});
  await ScanReport.deleteMany({});

  const email = `smoke_${Date.now()}@example.com`;
  const password = 'Str0ng!Passw0rd';

  // ---- auth
  let r = await req('POST', '/api/auth/register', { body: { name: 'Smoke Test', email, password } });
  check('POST /api/auth/register creates a user', r.status === 200 && !!r.body?.id, `${r.status} ${r.text}`);
  const registered = r;

  r = await req('POST', '/api/auth/register', { body: { name: 'Smoke Test', email, password } });
  check('duplicate register is rejected with 409', r.status === 409 && r.body?.code === 'EMAIL_TAKEN', `${r.status} ${r.text}`);

  r = await req('POST', '/api/auth/register', {
    body: { name: 'Smoke Test', email: email.toUpperCase(), password: 'another-password-1' },
  });
  check('the same email in different case is also rejected', r.status === 409, `${r.status}`);

  r = await req('POST', '/api/auth/register', { body: { name: 'Weak', email: `weak_${Date.now()}@example.com`, password: 'short' } });
  check('a password under 8 characters is rejected', r.status === 400 && r.body?.code === 'WEAK_PASSWORD', `${r.status} ${r.text}`);

  // ---- email verification
  check(
    'register says verification is pending',
    registered.body?.verificationPending === true && registered.body?.emailSent === true,
    JSON.stringify(registered.body)
  );

  const otpCode = await waitForOtp(email);
  check(
    'the Brevo request carries the api-key header and the expected body',
    Boolean(lastEmail) &&
      lastEmail.headers['api-key'] === 'stub-brevo-key' &&
      (() => {
        try {
          const payload = JSON.parse(lastEmail.body);
          return (
            payload.sender &&
            payload.sender.email === 'no-reply@example.com' &&
            payload.to[0].email === email &&
            typeof payload.subject === 'string' &&
            payload.htmlContent.includes('<') &&
            typeof payload.textContent === 'string'
          );
        } catch (e) {
          return false;
        }
      })(),
    lastEmail ? Object.keys(JSON.parse(lastEmail.body)).join(',') : 'no email sent'
  );
  check('a six-digit code was emailed through the Brevo client', Boolean(otpCode) && /^\d{6}$/.test(otpCode), `${otpCode ? 'code received' : 'no code'}`);

  r = await req('POST', '/api/auth/login', { body: { email, password } });
  check('login is refused before the email is verified', r.status === 403 && r.body?.code === 'EMAIL_NOT_VERIFIED', `${r.status} ${r.text}`);

  r = await req('POST', '/api/auth/login', { body: { email, password: 'wrong-password' } });
  check(
    'an unverified account answers the same way for a wrong password',
    r.status === 403 && r.body?.code === 'EMAIL_NOT_VERIFIED',
    `${r.status}`
  );

  r = await req('POST', '/api/auth/resend-otp', { body: { email } });
  check('resend inside the 60 s window is refused', r.status === 429 && r.body?.code === 'OTP_COOLDOWN', `${r.status} ${r.text}`);

  const wrongCode = otpCode === '000000' ? '111111' : '000000';
  r = await req('POST', '/api/auth/verify-email', { body: { email, code: wrongCode } });
  check(
    'a wrong code counts down the attempts',
    r.status === 400 && r.body?.code === 'OTP_INVALID' && r.body?.attemptsRemaining === 4,
    `${r.status} ${r.text}`
  );

  r = await req('POST', '/api/auth/verify-email', { body: { email, code: otpCode } });
  check(
    'the emailed code verifies the account and starts a session',
    r.status === 200 && r.body?.verified === true && !!sessionCookie,
    `${r.status} ${r.text}`
  );

  // Regression guard for the auth bypass: an already-verified address must never
  // be handed a session here. Anyone who knows an address could otherwise sign
  // in as that account with no code and no second factor.
  r = await req('POST', '/api/auth/verify-email', { body: { email, code: otpCode } });
  check(
    'a second verify-email for the same address grants no session',
    r.status === 409 && r.body?.alreadyVerified === true && !r.body?.token,
    `${r.status} ${r.text}`
  );
  check(
    'the already-verified branch sets no session cookie',
    !(r.headers.get('set-cookie') || '').includes('hawkeye_session'),
    r.headers.get('set-cookie') || 'no Set-Cookie header'
  );

  r = await req('POST', '/api/auth/login', { body: { email, password: 'wrong-password' } });
  check('login with wrong password is rejected', r.status === 400, `${r.status}`);

  r = await req('POST', '/api/auth/login', { body: { email, password } });
  const token = sessionCookie;
  check('login starts a session in an httpOnly cookie', r.status === 200 && !!token && !r.body?.token, `${r.status} ${r.text}`);

  r = await req('GET', '/api/auth/stats');
  check('stats requires auth', r.status === 401, `${r.status}`);

  r = await req('GET', '/api/auth/stats', { token });
  check('stats starts empty', r.status === 200 && r.body?.totalScans === 0, `${r.status} ${r.text}`);

  // ---- password scanner
  r = await req('POST', '/api/password/check', { token, body: { password: 'password123' } });
  check(
    'POST /api/password/check flags a breached password',
    r.status === 200 && r.body?.breached === true && r.body?.breachCount === 12345,
    `${r.status} ${r.text}`
  );

  r = await req('POST', '/api/password/check', { token, body: { password: 'zQ7!vT2#pL9$wR4x' } });
  check('unbreached password is reported safe', r.status === 200 && r.body?.breached === false, `${r.status} ${r.text}`);

  r = await req('POST', '/api/password/check-multiple', {
    token,
    body: { passwords: ['password123', 'zQ7!vT2#pL9$wR4x'] },
  });
  check(
    'POST /api/password/check-multiple checks a batch',
    r.status === 200 && r.body?.total === 2 && r.body?.breached === 1,
    `${r.status} ${r.text}`
  );

  // ---- url scanner
  r = await req('POST', '/api/url/scan', { token, body: { url: 'https://example.com' } });
  check(
    'POST /api/url/scan returns a verdict for a clean URL',
    r.status === 200 && r.body?.verdict === 'safe',
    `${r.status} ${r.text}`
  );

  r = await req('POST', '/api/url/scan', { token, body: { url: 'http://malware.example.com/payload' } });
  check(
    'Safe Browsing match produces a malicious verdict',
    r.status === 200 && r.body?.verdict === 'malicious',
    `${r.status} ${r.text}`
  );

  r = await req('POST', '/api/url/scan', { token, body: { url: 'not-a-url' } });
  check('invalid URL is rejected', r.status === 400, `${r.status}`);

  r = await req('POST', '/api/url/scan', { token, body: { url: 'javascript:alert(1)' } });
  check('non-http URL scheme is rejected', r.status === 400, `${r.status}`);

  // ---- file scanner
  const form = new FormData();
  form.append('file', new Blob([Buffer.from('EICAR-ish smoke test payload')]), 'sample.txt');
  r = await req('POST', '/api/scan/file', { token, form });
  check(
    'POST /api/scan/file accepts the upload',
    (r.status === 200 || r.status === 202) && !!r.body?.hash,
    `${r.status} ${r.text}`
  );

  // A file VirusTotal has not seen is answered with a scan id to poll, so the
  // client can show the analysis instead of holding the request open.
  let scan = r;
  for (let i = 0; i < 6 && scan.status === 202; i += 1) {
    scan = await req('GET', `/api/scan/file/${r.body.id}`, { token });
  }
  check(
    'the file scan reaches a verdict',
    scan.status === 200 && scan.body?.verdict === 'malicious' && scan.body?.status === 'complete',
    `${scan.status} ${scan.text}`
  );

  // The same bytes again is answered from the stored report, without a
  // VirusTotal call - that is what makes a repeat scan instant.
  const again = new FormData();
  again.append('file', new Blob([Buffer.from('EICAR-ish smoke test payload')]), 'sample.txt');
  const repeat = await req('POST', '/api/scan/file', { token, form: again });
  check(
    'a repeat scan of the same file is instant',
    repeat.status === 200 && repeat.body?.cached === true,
    `${repeat.status} ${repeat.text}`
  );

  r = await req('POST', '/api/scan/file', { form });
  check('file scan requires auth', r.status === 401, `${r.status}`);

  // ---- stats now reflect every scan type
  r = await req('GET', '/api/auth/stats', { token });
  const stats = r.body || {};
  check(
    'stats counts each scan type',
    stats.filesScanned === 1 && stats.urlsScanned === 2 && stats.passwordsChecked === 3,
    JSON.stringify({ f: stats.filesScanned, u: stats.urlsScanned, p: stats.passwordsChecked })
  );
  check('stats history includes the password check', (stats.history || []).some((h) => h.typeLabel === 'Password'), JSON.stringify(stats.history?.map((h) => h.typeLabel)));

  // ---- a feed lookup is not a scan
  const beforeLookup = (await req('GET', '/api/auth/stats', { token })).body || {};
  r = await req('GET', '/api/feeds/lookup?q=example.com', { token });
  check('a feed lookup answers', r.status === 200 && !!r.body?.kind, `${r.status} ${r.text}`);
  const afterLookup = (await req('GET', '/api/auth/stats', { token })).body || {};
  check(
    'a feed lookup does not land in scan history',
    afterLookup.totalScans === beforeLookup.totalScans && afterLookup.urlsScanned === beforeLookup.urlsScanned,
    `total ${beforeLookup.totalScans} -> ${afterLookup.totalScans}, urls ${beforeLookup.urlsScanned} -> ${afterLookup.urlsScanned}`
  );

  // ---- uploads are scratch space, not a public directory
  r = await req('GET', '/uploads/anything.bin');
  check('an uploaded file is not downloadable from /uploads', r.status === 404, `${r.status}`);

  // ---- 2FA lifecycle
  r = await req('POST', '/api/2fa/initiate', { token });
  const backupCodes = r.body?.backupCodes || [];
  check(
    'POST /api/2fa/initiate returns a QR code and backup codes',
    r.status === 200 && String(r.body?.qrCode || '').startsWith('data:image') && backupCodes.length === 10,
    `${r.status} ${r.text?.slice(0, 120)}`
  );

  const user = await User.findOne({ email });
  check('pending 2FA secret is stored server-side', !!user?.twoFactorPendingSecret);

  const { decryptData } = require('../utils/twoFactorAuth');
  const pendingSecret = decryptData(user.twoFactorPendingSecret);
  const totp = () => speakeasy.totp({ secret: pendingSecret, encoding: 'base32' });

  r = await req('POST', '/api/2fa/verify', { token, body: { token: '000000', backupCodes } });
  check('wrong 2FA code does not enable 2FA', r.status === 400, `${r.status}`);

  r = await req('POST', '/api/2fa/verify', { token, body: { token: totp(), backupCodes } });
  check('correct 2FA code enables 2FA', r.status === 200, `${r.status} ${r.text}`);
  check('verify returns the backup codes that were stored', (r.body?.backupCodes || []).length === 10, JSON.stringify(r.body?.backupCodes));

  r = await req('GET', '/api/2fa/status', { token });
  check(
    'GET /api/2fa/status reports enabled with 10 backup codes',
    r.status === 200 && r.body?.twoFactorEnabled === true && r.body?.backupCodesRemaining === 10,
    `${r.status} ${r.text}`
  );

  r = await req('POST', '/api/auth/login', { body: { email, password } });
  check('login now demands the 2FA code', r.status === 200 && r.body?.requiresTwoFactor === true, `${r.status} ${r.text}`);
  const pendingUserId = r.body?.userId;

  r = await req('POST', '/api/2fa/verify-login', { body: { userId: pendingUserId, token: '111111' } });
  check('wrong 2FA login code is rejected', r.status === 401, `${r.status}`);

  r = await req('POST', '/api/2fa/verify-login', { body: { userId: pendingUserId, token: totp() } });
  const twoFaToken = sessionCookie;
  check('2FA login with a TOTP code starts a session', r.status === 200 && !!twoFaToken && !r.body?.token, `${r.status} ${r.text}`);

  r = await req('POST', '/api/2fa/verify-login', { body: { userId: pendingUserId, token: backupCodes[0], useBackupCode: true } });
  check('backup code can be used to log in', r.status === 200 && !!sessionCookie && !r.body?.token, `${r.status} ${r.text}`);

  r = await req('POST', '/api/2fa/verify-login', { body: { userId: pendingUserId, token: backupCodes[0], useBackupCode: true } });
  check('a used backup code cannot be reused', r.status === 401, `${r.status}`);

  r = await req('POST', '/api/2fa/regenerate-codes', { token: twoFaToken, body: { password: 'wrong' } });
  check('regenerating backup codes needs the account password', r.status === 401, `${r.status}`);

  r = await req('POST', '/api/2fa/regenerate-codes', { token: twoFaToken, body: { password } });
  check(
    'regenerating backup codes needs a current code, not just the password',
    r.status === 400 && r.body?.code === 'TWO_FACTOR_CODE_REQUIRED',
    `${r.status} ${r.text}`
  );

  r = await req('POST', '/api/2fa/regenerate-codes', { token: twoFaToken, body: { password, token: totp() } });
  check('backup codes can be regenerated', r.status === 200 && (r.body?.backupCodes || []).length === 10, `${r.status} ${r.text}`);

  r = await req('POST', '/api/2fa/disable', { token: twoFaToken, body: { password: 'wrong' } });
  check('disabling 2FA needs the account password', r.status === 401, `${r.status}`);

  r = await req('POST', '/api/2fa/disable', { token: twoFaToken, body: { password } });
  check(
    'disabling 2FA without a code is refused',
    r.status === 400 && r.body?.code === 'TWO_FACTOR_CODE_REQUIRED',
    `${r.status} ${r.text}`
  );

  r = await req('POST', '/api/2fa/disable', { token: twoFaToken, body: { password, token: '000000' } });
  check('disabling 2FA with a wrong code is refused', r.status === 400, `${r.status} ${r.text}`);

  r = await req('POST', '/api/2fa/disable', { token: twoFaToken, body: { password, token: totp() } });
  check('2FA can be disabled with password and code', r.status === 200, `${r.status} ${r.text}`);

  r = await req('GET', '/api/2fa/status', { token });
  check('2FA status is disabled afterwards', r.body?.twoFactorEnabled === false, `${r.status} ${r.text}`);

  // ---- unknown API route
  r = await req('GET', '/api/does-not-exist');
  check('unknown API route returns JSON 404', r.status === 404 && !!r.body?.error, `${r.status} ${r.text}`);

  // ---- graceful behaviour with no third-party keys
  api.kill();
  await new Promise((r) => setTimeout(r, 500));
  const api2 = startApi(NOKEY_PORT, { VT_API_KEY: '', GOOGLE_API_KEY: '' });
  const ok2 = await waitForHealth(NOKEY_PORT);
  check('server starts without any third-party API keys', ok2);

  // The second server sets its own cookie, so this client reads it from the
  // response and sends it back like a browser would.
  const post2 = async (p, opts) => {
    const res = await fetch(`http://127.0.0.1:${NOKEY_PORT}${p}`, opts);
    const cookies = res.headers.getSetCookie ? res.headers.getSetCookie() : [];
    const session = cookies.find((c) => c.startsWith('hawkeye_session='));
    return {
      status: res.status,
      body: await res.json().catch(() => null),
      cookie: session ? session.split(';')[0] : null,
    };
  };
  const login2 = await post2('/api/auth/login', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ email, password }),
  });
  const token2 = login2.cookie;

  const form2 = new FormData();
  form2.append('file', new Blob([Buffer.from('no key')]), 'nokey.txt');
  const fileNoKey = await post2('/api/scan/file', { method: 'POST', headers: { Cookie: token2 }, body: form2 });
  // With no key the local analysis still answers, and says which engine is missing.
  check(
    'file scan answers from the local analysis when VT is not configured',
    fileNoKey.status === 200 &&
      fileNoKey.body?.virusTotal === 'not-configured' &&
      (fileNoKey.body?.warnings || []).some((w) => /VT_API_KEY/.test(w)) &&
      typeof fileNoKey.body?.heuristics?.score === 'number',
    JSON.stringify(fileNoKey.body)
  );

  const urlNoKey = await post2('/api/url/scan', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', Cookie: token2 },
    body: JSON.stringify({ url: 'https://example.com' }),
  });
  check(
    'URL scan answers from the local analysis and names the missing engines',
    urlNoKey.status === 200 &&
      (urlNoKey.body?.warnings || []).some((w) => /GOOGLE_API_KEY|VT_API_KEY/.test(w)) &&
      typeof urlNoKey.body?.heuristics?.score === 'number',
    JSON.stringify(urlNoKey.body)
  );

  api2.kill();

  // ---- cleanup
  await User.deleteMany({});
  await ScanReport.deleteMany({});
  await mongoose.connection.dropDatabase();
  await mongoose.disconnect();
  stub.close();

  const failed = results.filter((x) => !x.ok);
  console.log(`\n${results.length - failed.length}/${results.length} checks passed`);
  if (failed.length) {
    console.log('Failed checks:');
    failed.forEach((f) => console.log(` - ${f.name}: ${f.detail || ''}`));
    process.exit(1);
  }
  process.exit(0);
}

main().catch(async (err) => {
  console.error('SMOKE TEST ERROR:', err);
  try {
    await mongoose.disconnect();
  } catch (e) {}
  process.exit(1);
});
