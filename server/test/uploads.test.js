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

describe('uploads are scratch space, not a public directory', () => {
  it('does not serve /uploads', async () => {
    const res = await fetch(`${api.base}/uploads/some-random-name.bin`);
    expect(res.status).toBe(404);
  });

  it('does not serve an upload even when the file exists on disk', async () => {
    const fs = await import('node:fs');
    const path = await import('node:path');
    const { fileURLToPath } = await import('node:url');
    const here = path.dirname(fileURLToPath(import.meta.url));
    const target = path.join(here, '..', 'uploads', 'leftover-after-a-crash.bin');
    fs.writeFileSync(target, 'this would have been downloadable before');

    const res = await fetch(`${api.base}/uploads/leftover-after-a-crash.bin`);
    expect(res.status).toBe(404);
    expect(await res.text()).not.toContain('downloadable');

    fs.unlinkSync(target);
  });

  it('still accepts an upload through the API', async () => {
    const c = await signedInUser(api, mongoose, { email: `upload_ok_${Date.now()}@example.com` });
    const form = new FormData();
    form.append('file', new Blob([Buffer.from('EICAR-ish test payload')]), 'sample.txt');
    const res = await c.post('/api/scan/file', { auth: true, form });
    expect([200, 202]).toContain(res.status);
  });
});
