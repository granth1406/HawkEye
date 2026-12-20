/**
 * Settings: the per-account API keys and the account facts the page shows.
 *
 * What these guard:
 *   - a saved key is never sent back, in any form: no value, no tail, no
 *     ciphertext, on any endpoint
 *   - a scan uses the account's key when it has one and the server's when it
 *     does not, which is what makes the feature safe to ship
 *   - one account can never see or clear another account's key
 *   - the server-owned settings (Mongo, the JWT secret, the encryption key,
 *     ClamAV) are not reachable from the settings API at all
 *   - changing a password needs the current one
 */
import { describe, it, expect, beforeAll, afterAll } from 'vitest';
import mongoose from 'mongoose';
import { startApi, client, signedInUser, stopMongo } from './helpers/server.js';

let api;

const SERVER_VT = 'server-env-virustotal-key';
const SERVER_GOOGLE = 'server-env-google-key';
const USER_VT = 'account-own-virustotal-key-9f2c';
const USER_GOOGLE = 'account-own-google-key-4a71';

const emailFor = (tag) => `${tag}_${Date.now()}_${Math.random().toString(36).slice(2, 7)}@example.com`;

beforeAll(async () => {
  api = await startApi({
    SCAN_DAILY_LIMIT: '200',
    SCAN_HOURLY_LIMIT: '100',
    VT_API_KEY: SERVER_VT,
    GOOGLE_API_KEY: SERVER_GOOGLE,
  });
});

afterAll(async () => {
  await api.close();
  await stopMongo();
});

const keyRow = (body, id) => (body.keys || []).find((k) => k.id === id);

// Every request here carries the session cookie, which is what a browser does.
const get = (c, path) => c.get(path, { auth: true });
const post = (c, path, body) => c.post(path, { body, auth: true });
const put = (c, path, key) => c.put(path, { body: { key }, auth: true });
const del = (c, path) => c.delete(path, { auth: true });

/** A URL that needs no network: the scanner refuses loopback before fetching it,
 *  and still asks both engines, which is what this file is watching. */
const OFFLINE_URL = 'http://127.0.0.1:9/settings-test';

async function scanOnce(c) {
  const before = (await api.seen()).length;
  await post(c, '/api/url/scan', { url: OFFLINE_URL });
  const all = await api.seen();
  return all.slice(before);
}

describe('settings keys', () => {
  it('requires a session', async () => {
    const anon = client(api.base);
    expect((await get(anon, '/api/settings')).status).toBe(401);
    expect((await get(anon, '/api/settings/keys')).status).toBe(401);
    expect((await put(anon, '/api/settings/keys/virusTotal', USER_VT)).status).toBe(401);
    expect((await del(anon, '/api/settings/keys/virusTotal')).status).toBe(401);
  });

  it('reports the server keys as the default, and never their values', async () => {
    const c = await signedInUser(api, mongoose, { email: emailFor('defaults') });
    const res = await get(c, '/api/settings');
    expect(res.status).toBe(200);

    const vt = keyRow(res.body, 'virusTotal');
    expect(vt.source).toBe('server');
    expect(vt.custom).toBe(false);
    // Every editable key is listed, and nothing else.
    expect(res.body.keys.map((k) => k.id).sort()).toEqual(
      ['abuseIpdb', 'hibp', 'safeBrowsing', 'threatFeeds', 'virusTotal']
    );

    // The whole body, as text: no env value anywhere in it.
    expect(res.text).not.toContain(SERVER_VT);
    expect(res.text).not.toContain(SERVER_GOOGLE);
    expect(res.text).not.toMatch(/v2:[0-9a-f]{6,}/); // the encrypted form
  });

  it('saves a key and never returns it, not even a tail', async () => {
    const c = await signedInUser(api, mongoose, { email: emailFor('save') });
    const saved = await put(c, '/api/settings/keys/virusTotal', USER_VT);
    expect(saved.status).toBe(200);
    expect(saved.body.key.source).toBe('user');
    expect(saved.body.key.custom).toBe(true);
    expect(saved.text).not.toContain(USER_VT);

    const after = await get(c, '/api/settings');
    const vt = keyRow(after.body, 'virusTotal');
    expect(vt.source).toBe('user');
    expect(vt.updatedAt).toBeTruthy();
    expect(after.text).not.toContain(USER_VT);
    // Not even the last four characters of it.
    expect(after.text).not.toContain(USER_VT.slice(-4));

    // Nothing in the collection is plaintext either.
    await mongoose.connect(api.uri);
    const row = await mongoose.connection.collection('userapikeys').findOne({ provider: 'virusTotal' });
    await mongoose.disconnect();
    expect(row.encryptedKey).toMatch(/^v2:/);
    expect(row.encryptedKey).not.toContain(USER_VT);
  });

  it('uses the account key for its own scan, and the server key for an account without one', async () => {
    const mine = await signedInUser(api, mongoose, { email: emailFor('mine') });
    await put(mine, '/api/settings/keys/virusTotal', USER_VT);
    await put(mine, '/api/settings/keys/safeBrowsing', USER_GOOGLE);

    const calls = await scanOnce(mine);
    const vtCalls = calls.filter((x) => x.path.startsWith('/vt/'));
    expect(vtCalls.length).toBeGreaterThan(0);
    expect(vtCalls.every((x) => x.vtKey === USER_VT)).toBe(true);
    const safeCalls = calls.filter((x) => x.path === '/safe/threatMatches:find');
    expect(safeCalls.length).toBe(1);
    expect(safeCalls[0].googleKey).toBe(USER_GOOGLE);

    // An account with no key of its own is exactly as it was before this
    // feature existed: the env value is what goes out.
    const theirs = await signedInUser(api, mongoose, { email: emailFor('theirs') });
    const other = await scanOnce(theirs);
    const otherVt = other.filter((x) => x.path.startsWith('/vt/'));
    expect(otherVt.length).toBeGreaterThan(0);
    expect(otherVt.every((x) => x.vtKey === SERVER_VT)).toBe(true);
    const otherSafe = other.filter((x) => x.path === '/safe/threatMatches:find');
    expect(otherSafe[0].googleKey).toBe(SERVER_GOOGLE);

    // And the second account cannot see or clear the first one's key.
    const theirsView = await get(theirs, '/api/settings');
    expect(keyRow(theirsView.body, 'virusTotal').source).toBe('server');
    expect(keyRow(theirsView.body, 'virusTotal').custom).toBe(false);
    await del(theirs, '/api/settings/keys/virusTotal');
    const mineAgain = await get(mine, '/api/settings');
    expect(keyRow(mineAgain.body, 'virusTotal').source).toBe('user');
  });

  it('clears a key and falls back to the server value', async () => {
    const c = await signedInUser(api, mongoose, { email: emailFor('clear') });
    await put(c, '/api/settings/keys/virusTotal', USER_VT);
    const removed = await del(c, '/api/settings/keys/virusTotal');
    expect(removed.status).toBe(200);
    expect(removed.body.key.source).toBe('server');
    expect(removed.body.key.custom).toBe(false);

    const calls = await scanOnce(c);
    const vtCalls = calls.filter((x) => x.path.startsWith('/vt/'));
    expect(vtCalls.length).toBeGreaterThan(0);
    expect(vtCalls.every((x) => x.vtKey === SERVER_VT)).toBe(true);

    // Clearing twice is not an error: the state it asks for is the state it gets.
    const again = await del(c, '/api/settings/keys/virusTotal');
    expect(again.status).toBe(200);
    expect(again.body.key.source).toBe('server');
  });

  it('refuses the server-owned settings by name', async () => {
    const c = await signedInUser(api, mongoose, { email: emailFor('owned') });
    for (const name of ['mongo', 'MONGO_URI', 'jwtSecret', 'JWT_SECRET', 'encryptionKey', 'ENCRYPTION_KEY', 'clamav', 'CLAMAV_HOST', 'nonsense']) {
      const res = await put(c, `/api/settings/keys/${name}`, 'something-someone-typed');
      expect(res.status).toBe(404);
      expect(res.body.code).toBe('PROVIDER_NOT_EDITABLE');
    }
  });

  it('rejects a key that is empty, too short, or has whitespace in it', async () => {
    const c = await signedInUser(api, mongoose, { email: emailFor('bad') });
    const cases = [
      ['', 'KEY_REQUIRED'],
      ['   ', 'KEY_REQUIRED'],
      ['short', 'KEY_TOO_SHORT'],
      ['has a space in it', 'KEY_HAS_SPACE'],
      ['line\nbreak-in-key', 'KEY_HAS_SPACE'],
      ['x'.repeat(201), 'KEY_TOO_LONG'],
    ];
    for (const [key, code] of cases) {
      const res = await put(c, '/api/settings/keys/virusTotal', key);
      expect(res.status).toBe(400);
      expect(res.body.code).toBe(code);
    }
    // A rejected value must not have been stored.
    const after = await get(c, '/api/settings');
    expect(keyRow(after.body, 'virusTotal').source).toBe('server');
  });

  it('keeps the account facts the page shows, and nothing secret', async () => {
    const email = emailFor('account');
    const c = await signedInUser(api, mongoose, { email, name: 'Settings Tester' });
    const res = await get(c, '/api/settings');
    expect(res.body.account).toMatchObject({
      name: 'Settings Tester',
      email,
      signIn: 'password',
      hasPassword: true,
      twoFactorEnabled: false,
    });
    expect(res.body.account.memberSince).toBeTruthy();
    expect(res.text).not.toContain('passwordHash');
    expect(res.text).not.toContain('twoFactorSecret');
    // The allowance the scanner actually enforces, not a second opinion.
    expect(res.body.quota.scansLimit).toBe(200);
    expect(res.body.quota.scansUsed).toBeGreaterThanOrEqual(0);
    expect(res.body.quota.resetsAt).toBeTruthy();
  });
});

describe('change password', () => {
  it('needs the current password and the new-password rules', async () => {
    const c = await signedInUser(api, mongoose, { email: emailFor('pw'), password: 'Str0ng!Passw0rd' });

    expect((await post(c, '/api/auth/change-password', { newPassword: 'An0ther!Passw0rd' })).status).toBe(400);
    expect(
      (await post(c, '/api/auth/change-password', { currentPassword: 'wrong-password', newPassword: 'An0ther!Passw0rd' })).status
    ).toBe(401);
    const weak = await post(c, '/api/auth/change-password', {
      currentPassword: 'Str0ng!Passw0rd',
      newPassword: 'short',
    });
    expect(weak.status).toBe(400);
    expect(weak.body.code).toBe('WEAK_PASSWORD');
    const same = await post(c, '/api/auth/change-password', {
      currentPassword: 'Str0ng!Passw0rd',
      newPassword: 'Str0ng!Passw0rd',
    });
    expect(same.status).toBe(400);
    expect(same.body.code).toBe('PASSWORD_UNCHANGED');
  });

  it('changes the password, and the new one is what signs in', async () => {
    const email = emailFor('pwok');
    const c = await signedInUser(api, mongoose, { email, password: 'Str0ng!Passw0rd' });
    const ok = await post(c, '/api/auth/change-password', {
      currentPassword: 'Str0ng!Passw0rd',
      newPassword: 'An0ther!Passw0rd',
    });
    expect(ok.status).toBe(200);

    const fresh = client(api.base);
    // The old password no longer signs in; the new one does.
    expect((await post(fresh, '/api/auth/login', { email, password: 'Str0ng!Passw0rd' })).status).toBe(400);
    expect((await post(fresh, '/api/auth/login', { email, password: 'An0ther!Passw0rd' })).status).toBe(200);
  });
});
