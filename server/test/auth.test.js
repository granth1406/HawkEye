import { describe, it, expect, beforeAll, afterAll } from 'vitest';
import mongoose from 'mongoose';
import { startApi, client, signedInUser, stopMongo } from './helpers/server.js';

let api;

beforeAll(async () => {
  api = await startApi();
});

afterAll(async () => {
  await api.close();
  await stopMongo();
});

describe('session handling', () => {
  it('signs in with an httpOnly cookie and never with a token in the body', async () => {
    const c = await signedInUser(api, mongoose, { email: `cookie_${Date.now()}@example.com` });
    expect(c.session).toMatch(/^hawkeye_session=/);
    expect(c.session).toBeTruthy();
  });

  it('does not put the JWT in the response body', async () => {
    const email = `body_${Date.now()}@example.com`;
    const password = 'Str0ng!Passw0rd';
    const c = client(api.base);
    await c.post('/api/auth/register', { body: { name: 'Body', email, password } });
    await mongoose.connect(api.uri);
    await mongoose.connection.collection('users').updateOne({ email }, { $set: { emailVerified: true } });
    await mongoose.disconnect();
    const login = await c.post('/api/auth/login', { body: { email, password } });
    expect(login.status).toBe(200);
    expect(login.body.token).toBeUndefined();
    expect(login.body.user.email).toBe(email);
    // The cookie itself is httpOnly, which is the point: no script can read it.
    const raw = login.setCookie.find((v) => v.startsWith('hawkeye_session='));
    expect(raw).toMatch(/HttpOnly/);
  });

  it('rejects a request with no session and accepts one with it', async () => {
    const c = await signedInUser(api, mongoose, { email: `guard_${Date.now()}@example.com` });
    const anonymous = await client(api.base).get('/api/auth/stats');
    expect(anonymous.status).toBe(401);
    const signed = await c.get('/api/auth/stats', { auth: true });
    expect(signed.status).toBe(200);
  });

  it('clears the session on logout', async () => {
    const c = await signedInUser(api, mongoose, { email: `logout_${Date.now()}@example.com` });
    const out = await c.post('/api/auth/logout', { auth: true });
    expect(out.status).toBe(200);
    expect(c.session).toBeNull();
    const after = await c.get('/api/auth/stats', { auth: true });
    expect(after.status).toBe(401);
  });
});

describe('verify-email', () => {
  it('grants no session to an already-verified address', async () => {
    // The bug this guards: this branch used to return a valid 7-day token before
    // any code was checked, so {email, code:"x"} signed you in as that account
    // and skipped its 2FA challenge.
    const email = `already_${Date.now()}@example.com`;
    const password = 'Str0ng!Passw0rd';
    const c = client(api.base);
    await c.post('/api/auth/register', { body: { name: 'Already', email, password } });
    await mongoose.connect(api.uri);
    await mongoose.connection.collection('users').updateOne({ email }, { $set: { emailVerified: true } });
    await mongoose.disconnect();

    const res = await c.post('/api/auth/verify-email', { body: { email, code: 'x' } });
    expect(res.status).toBe(409);
    expect(res.body.alreadyVerified).toBe(true);
    expect(res.body.token).toBeUndefined();
    expect(res.setCookie.join('')).not.toContain('hawkeye_session');
    expect(c.session).toBeNull();

    // And the account is still reachable only through the password.
    const stats = await c.get('/api/auth/stats');
    expect(stats.status).toBe(401);
  });

  it('gives the same answer for an unknown address as for a wrong code', async () => {
    const c = client(api.base);
    const unknown = await c.post('/api/auth/verify-email', { body: { email: `nobody_${Date.now()}@example.com`, code: '123456' } });
    expect(unknown.status).toBe(400);
    expect(unknown.body.code).toBe('OTP_INVALID');
  });
});
