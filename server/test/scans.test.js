/**
 * The history table and the per-scan report page.
 *
 * What these guard:
 *   - an account can only ever see its own reports, including by id
 *   - the six columns the table shows have real values behind them, and a
 *     missing number stays missing instead of becoming a zero
 *   - the overview's "today" and "quota" numbers agree with the allowance the
 *     scanner actually enforces
 */
import { describe, it, expect, beforeAll, afterAll } from 'vitest';
import mongoose from 'mongoose';
import { startApi, client, signedInUser, stopMongo } from './helpers/server.js';

let api;

const emailFor = (tag) => `${tag}_${Date.now()}_${Math.random().toString(36).slice(2, 7)}@example.com`;

beforeAll(async () => {
  api = await startApi({ SCAN_DAILY_LIMIT: '50' });
});

afterAll(async () => {
  await api.close();
  await stopMongo();
});

/** Insert reports straight into Mongo, the way a finished scan leaves them. */
async function seed(email, docs) {
  await mongoose.connect(api.uri);
  const user = await mongoose.connection.collection('users').findOne({ email });
  const db = mongoose.connection.collection('scanreports');
  // The driver does not apply the model's createdAt default, so stand in for it:
  // a report always has the moment it was written.
  const withUser = docs.map((d) => ({ userId: user._id, createdAt: new Date(), ...d }));
  const result = await db.insertMany(withUser);
  await mongoose.disconnect();
  return Object.values(result.insertedIds).map(String);
}

const vtFile = (malicious, suspicious, harmless, undetected) => ({
  data: {
    attributes: {
      last_analysis_stats: { malicious, suspicious, harmless, undetected, timeout: 0 },
    },
  },
});

describe('scan history', () => {
  it('requires a session', async () => {
    const anon = client(api.base);
    expect((await anon.get('/api/scans')).status).toBe(401);
    expect((await anon.get('/api/scans/latest')).status).toBe(401);
    expect((await anon.get('/api/scans/65b0f0f0f0f0f0f0f0f0f0f0')).status).toBe(401);
  });

  it('lists only this account, newest first, with the table columns filled in', async () => {
    const email = emailFor('history');
    const c = await signedInUser(api, mongoose, { email });
    const ids = await seed(email, [
      {
        type: 'file',
        target: 'invoice.pdf.exe',
        verdict: 'malicious',
        result: vtFile(7, 2, 40, 22),
        durationMs: 8412,
        createdAt: new Date(Date.now() - 60 * 60 * 1000),
      },
      {
        type: 'url',
        target: 'https://paypa1-secure.example/login',
        verdict: 'suspicious',
        result: { virusTotal: { data: { attributes: { stats: { malicious: 0, suspicious: 3, harmless: 60, undetected: 9 } } } } },
        details: { maliciousCount: 0, suspiciousCount: 3 },
        durationMs: 4310,
        createdAt: new Date(Date.now() - 10 * 60 * 1000),
      },
      {
        // A report written before durations were recorded: no number, not zero.
        type: 'password',
        target: 'password-check',
        verdict: 'safe',
        result: { breachCount: 0 },
        createdAt: new Date(Date.now() - 5 * 60 * 1000),
      },
    ]);

    // Another account's report, which must never appear in this list.
    const other = emailFor('other');
    await signedInUser(api, mongoose, { email: other });
    await seed(other, [{ type: 'url', target: 'https://other.example', verdict: 'safe' }]);

    const res = await c.get('/api/scans', { auth: true });
    expect(res.status).toBe(200);
    expect(res.body.total).toBe(3);
    expect(res.body.scans.map((s) => s.target)).not.toContain('https://other.example');

    // Newest first.
    expect(res.body.scans.map((s) => s.type)).toEqual(['password', 'url', 'file']);

    const file = res.body.scans.find((s) => s.type === 'file');
    expect(file.typeLabel).toBe('File');
    expect(file.verdict).toBe('malicious');
    expect(file.enginesHit).toBe(9); // 7 malicious + 2 suspicious
    expect(file.enginesTotal).toBe(71); // 7 + 2 + 40 + 22
    expect(file.threats).toBe(9);
    expect(file.durationMs).toBe(8412);
    expect(new Date(file.createdAt).getTime()).toBeGreaterThan(0);

    const url = res.body.scans.find((s) => s.type === 'url');
    expect(url.enginesHit).toBe(3);
    expect(url.enginesTotal).toBe(72);

    const pw = res.body.scans.find((s) => s.type === 'password');
    expect(pw.enginesTotal).toBe(1);
    expect(pw.enginesHit).toBe(0);
    expect(pw.durationMs).toBeNull();

    expect(res.body.scans.map((s) => s.id).sort()).toEqual([...ids].sort());
  });

  it('filters by type and target, and sorts on stored fields', async () => {
    const email = emailFor('filter');
    const c = await signedInUser(api, mongoose, { email });
    await seed(email, [
      { type: 'file', target: 'setup.exe', verdict: 'malicious', durationMs: 9000 },
      { type: 'url', target: 'https://bank.example/login', verdict: 'safe', durationMs: 1200 },
      { type: 'url', target: 'https://bank.example/reset', verdict: 'safe', durationMs: 800 },
    ]);

    const urls = await c.get('/api/scans?type=url', { auth: true });
    expect(urls.body.total).toBe(2);
    expect(urls.body.scans.every((s) => s.type === 'url')).toBe(true);

    const q = await c.get('/api/scans?q=bank.example', { auth: true });
    expect(q.body.total).toBe(2);

    // A regex character in the search must be matched literally, not compiled.
    const literal = await c.get('/api/scans?q=setup.exe', { auth: true });
    expect(literal.body.total).toBe(1);

    const fastest = await c.get('/api/scans?sort=durationMs&dir=asc', { auth: true });
    expect(fastest.body.scans[0].durationMs).toBe(800);
    const slowest = await c.get('/api/scans?sort=durationMs&dir=desc', { auth: true });
    expect(slowest.body.scans[0].durationMs).toBe(9000);

    const paged = await c.get('/api/scans?limit=2&offset=0', { auth: true });
    expect(paged.body.scans).toHaveLength(2);
    expect(paged.body.hasMore).toBe(true);
    const last = await c.get('/api/scans?limit=2&offset=2', { auth: true });
    expect(last.body.scans).toHaveLength(1);
    expect(last.body.hasMore).toBe(false);
  });

  it('hands the console the newest report whole, and null when the account has none', async () => {
    const email = emailFor('latest');
    const c = await signedInUser(api, mongoose, { email });

    // Nothing scanned yet: an answer, not an error - the panel just stays idle.
    const empty = await c.get('/api/scans/latest', { auth: true });
    expect(empty.status).toBe(200);
    expect(empty.body.scan).toBeNull();

    const [, newest] = await seed(email, [
      { type: 'url', target: 'https://older.example', verdict: 'safe', createdAt: new Date(Date.now() - 60 * 60 * 1000) },
      {
        type: 'file',
        target: 'invoice.pdf.exe',
        verdict: 'malicious',
        result: vtFile(3, 0, 50, 10),
        details: { heuristics: { score: 72 }, virusTotal: 'clean', engines: { yara: { matches: [] } } },
        durationMs: 5120,
        createdAt: new Date(Date.now() - 60 * 1000),
      },
    ]);

    const res = await c.get('/api/scans/latest', { auth: true });
    expect(res.status).toBe(200);
    expect(res.body.scan.id).toBe(newest);
    expect(res.body.scan.type).toBe('file');
    // Whole, not the table row: the console panel renders from result/details.
    expect(res.body.scan.result.data.attributes.last_analysis_stats.malicious).toBe(3);
    expect(res.body.scan.details.heuristics.score).toBe(72);
    expect(res.body.scan.enginesHit).toBe(3);
    expect(res.body.scan.durationMs).toBe(5120);

    // "latest" is a route, never an id: it does not fall through to /:id.
    expect(res.body.scan.target).not.toBe('latest');

    // Another account's newest report is not this account's.
    const other = await signedInUser(api, mongoose, { email: emailFor('latest-other') });
    const otherRes = await other.get('/api/scans/latest', { auth: true });
    expect(otherRes.status).toBe(200);
    expect(otherRes.body.scan).toBeNull();
  });

  it('serves one report in full, and only to its owner', async () => {
    const email = emailFor('detail');
    const c = await signedInUser(api, mongoose, { email });
    const [id] = await seed(email, [
      {
        type: 'url',
        target: 'https://paypa1-secure.example/login',
        verdict: 'malicious',
        result: { safeBrowsing: { matches: [{ threatType: 'SOCIAL_ENGINEERING' }] } },
        details: { maliciousCount: 4, suspiciousCount: 0, heuristics: { score: 88 } },
        durationMs: 3200,
      },
    ]);

    const res = await c.get(`/api/scans/${id}`, { auth: true });
    expect(res.status).toBe(200);
    expect(res.body.id).toBe(id);
    expect(res.body.verdict).toBe('malicious');
    expect(res.body.result.safeBrowsing.matches).toHaveLength(1);
    expect(res.body.details.heuristics.score).toBe(88);
    expect(res.body.durationMs).toBe(3200);

    // Another account asking for the same id gets the same answer as for a
    // report that does not exist.
    const other = await signedInUser(api, mongoose, { email: emailFor('intruder') });
    const denied = await other.get(`/api/scans/${id}`, { auth: true });
    expect(denied.status).toBe(404);
    expect(denied.body.result).toBeUndefined();

    const missing = await c.get('/api/scans/65b0f0f0f0f0f0f0f0f0f0f0', { auth: true });
    expect(missing.status).toBe(404);

    const bad = await c.get('/api/scans/not-an-id', { auth: true });
    expect(bad.status).toBe(400);
  });
});

describe('overview numbers', () => {
  it('reports today and the remaining allowance from the same day boundary', async () => {
    const email = emailFor('overview');
    const c = await signedInUser(api, mongoose, { email });
    await seed(email, [
      { type: 'url', target: 'https://a.example', verdict: 'safe', durationMs: 900 },
      { type: 'url', target: 'https://b.example', verdict: 'malicious', durationMs: 1100 },
      { type: 'file', target: 'old.exe', verdict: 'safe', durationMs: 700, createdAt: new Date(Date.now() - 30 * 24 * 60 * 60 * 1000) },
    ]);

    const res = await c.get('/api/auth/stats', { auth: true });
    expect(res.status).toBe(200);
    expect(res.body.totalScans).toBe(3);
    // Two of the three are today; the month-old one is not.
    expect(res.body.scansToday).toBe(2);
    expect(res.body.quota.scansLimit).toBe(50);
    expect(res.body.quota.scansRemaining).toBe(50);
    expect(res.body.quota.resetsAt).toBeTruthy();
    expect(res.body.history[0].enginesTotal).not.toBeUndefined();
  });

  it('buckets the seven-day chart by the reader\'s calendar day', async () => {
    // The bug this guards: the chart used the server's day-of-week, so a scan at
    // 02:00 in Kolkata was counted under the previous day. The last bucket must
    // be today where the reader is, for any zone.
    const email = emailFor('chart');
    const c = await signedInUser(api, mongoose, { email });
    await seed(email, [{ type: 'url', target: 'https://chart.example', verdict: 'safe' }]);

    const todayIn = (tz) =>
      new Intl.DateTimeFormat('en-CA', { timeZone: tz, year: 'numeric', month: '2-digit', day: '2-digit' }).format(new Date());

    for (const tz of ['Asia/Kolkata', 'Pacific/Kiritimati', 'Etc/GMT+12']) {
      const res = await c.get(`/api/auth/stats?tz=${encodeURIComponent(tz)}`, { auth: true });
      expect(res.status).toBe(200);
      expect(res.body.chartData).toHaveLength(7);
      expect(res.body.chartData[6].date).toBe(todayIn(tz));
      // A scan made just now is in the last bucket, whatever the zone.
      expect(res.body.chartData[6].urls).toBe(1);
      // Seven consecutive days, oldest first.
      const days = res.body.chartData.map((d) => new Date(`${d.date}T00:00:00Z`).getTime());
      for (let i = 1; i < days.length; i += 1) {
        expect(days[i] - days[i - 1]).toBe(24 * 60 * 60 * 1000);
      }
    }

    // An unknown or malformed zone falls back to UTC instead of failing.
    const bad = await c.get('/api/auth/stats?tz=Not%2FAZone', { auth: true });
    expect(bad.status).toBe(200);
    expect(bad.body.chartData[6].date).toBe(todayIn('UTC'));
  });

  it('charges a scan against the allowance the overview reports', async () => {
    const email = emailFor('spend');
    const c = await signedInUser(api, mongoose, { email });
    await c.post('/api/password/check', { auth: true, body: { password: 'password123' } });

    const res = await c.get('/api/auth/stats', { auth: true });
    expect(res.body.scansToday).toBe(1);
    expect(res.body.quota.scansUsed).toBe(1);
    expect(res.body.quota.scansRemaining).toBe(49);
    // The password check now hands back the report id, so the console can open it.
    const scan = await c.get('/api/scans', { auth: true });
    expect(scan.body.scans[0].type).toBe('password');
    expect(scan.body.scans[0].durationMs).toBeGreaterThanOrEqual(0);
  });
});
