import { describe, it, expect, beforeAll, afterAll } from 'vitest';
import mongoose from 'mongoose';
import { startApi, signedInUser, stopMongo } from './helpers/server.js';

let api;

beforeAll(async () => {
  api = await startApi();
});

afterAll(async () => {
  await api.close();
  await stopMongo();
});

describe('feed lookups', () => {
  it('are not written into scan history', async () => {
    const c = await signedInUser(api, mongoose, { email: `feed_${Date.now()}@example.com` });
    const before = await c.get('/api/auth/stats', { auth: true });
    const lookup = await c.get('/api/feeds/lookup?q=example.com', { auth: true });
    expect(lookup.status).toBe(200);
    const after = await c.get('/api/auth/stats', { auth: true });

    expect(after.body.totalScans).toBe(before.body.totalScans);
    expect(after.body.urlsScanned).toBe(before.body.urlsScanned);
    expect(after.body.unknownScans).toBe(before.body.unknownScans);
  });

  it('records the lookup for the account that made it', async () => {
    const c = await signedInUser(api, mongoose, { email: `feed_status_${Date.now()}@example.com` });
    await c.get('/api/feeds/lookup?q=example.com', { auth: true });
    const status = await c.get('/api/feeds/status', { auth: true });
    expect(status.status).toBe(200);
    expect(status.body.lastLookupAt).toBeTruthy();
  });

  it('does not tell one account when another last used the feeds tab', async () => {
    const a = await signedInUser(api, mongoose, { email: `feed_a_${Date.now()}@example.com` });
    const b = await signedInUser(api, mongoose, { email: `feed_b_${Date.now()}@example.com` });

    await a.get('/api/feeds/lookup?q=example.com', { auth: true });
    const aStatus = await a.get('/api/feeds/status', { auth: true });
    const bStatus = await b.get('/api/feeds/status', { auth: true });

    expect(aStatus.body.lastLookupAt).toBeTruthy();
    expect(bStatus.body.lastLookupAt).toBeNull();
  });
});

describe('stats', () => {
  it('counts scans by type and verdict without loading the whole history', async () => {
    const c = await signedInUser(api, mongoose, { email: `stats_${Date.now()}@example.com` });
    await c.post('/api/password/check', { auth: true, body: { password: 'password123' } });
    const res = await c.get('/api/auth/stats', { auth: true });
    expect(res.status).toBe(200);
    expect(res.body.totalScans).toBe(1);
    expect(res.body.passwordsChecked).toBe(1);
    expect(res.body.chartData).toHaveLength(7);
    expect(res.body.history[0].typeLabel).toBe('Password');
    expect(res.body.history[0].type).toBe('password');
  });
});
