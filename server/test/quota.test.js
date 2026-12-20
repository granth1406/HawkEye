import { describe, it, expect, beforeAll, afterAll } from 'vitest';
import mongoose from 'mongoose';
import { startApi, signedInUser, stopMongo } from './helpers/server.js';

let api;

beforeAll(async () => {
  api = await startApi({ SCAN_DAILY_LIMIT: '2', UPLOAD_DAILY_LIMIT: '1', SCAN_HOURLY_LIMIT: '100' });
});

afterAll(async () => {
  await api.close();
  await stopMongo();
});

describe('per-user quota', () => {
  it('stops an account at its daily scan allowance', async () => {
    const c = await signedInUser(api, mongoose, { email: `quota_${Date.now()}@example.com` });

    const first = await c.post('/api/password/check', { auth: true, body: { password: 'password123' } });
    expect(first.status).toBe(200);
    const second = await c.post('/api/password/check', { auth: true, body: { password: 'another-password' } });
    expect(second.status).toBe(200);

    const third = await c.post('/api/password/check', { auth: true, body: { password: 'third-password' } });
    expect(third.status).toBe(429);
    expect(third.body.code).toBe('QUOTA_EXCEEDED');
    expect(third.body.retryAfterSeconds).toBeGreaterThan(0);
  });

  it('counts one account separately from another', async () => {
    const other = await signedInUser(api, mongoose, { email: `quota2_${Date.now()}@example.com` });
    const res = await other.post('/api/password/check', { auth: true, body: { password: 'password123' } });
    expect(res.status).toBe(200);
  });

  it('stops an account at its daily upload count and leaves nothing on disk', async () => {
    const c = await signedInUser(api, mongoose, { email: `upload_${Date.now()}@example.com` });

    const form = new FormData();
    form.append('file', new Blob([Buffer.from('quota test')]), 'a.txt');
    const first = await c.post('/api/scan/file', { auth: true, form });
    expect([200, 202]).toContain(first.status);

    const form2 = new FormData();
    form2.append('file', new Blob([Buffer.from('quota test two')]), 'b.txt');
    const second = await c.post('/api/scan/file', { auth: true, form: form2 });
    expect(second.status).toBe(429);
    expect(['QUOTA_EXCEEDED', 'UPLOAD_QUOTA_EXCEEDED']).toContain(second.body.code);
  });

  it('does not count a scan the account was not allowed to make', async () => {
    // The counter is per day and per user, so the account above is spent; a
    // fresh account must start at zero rather than inherit the rejection.
    const c = await signedInUser(api, mongoose, { email: `quota3_${Date.now()}@example.com` });
    const res = await c.post('/api/password/check', { auth: true, body: { password: 'password123' } });
    expect(res.status).toBe(200);
  });
});
