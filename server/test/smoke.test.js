import { describe, it, expect, afterAll } from 'vitest';
import { spawn } from 'node:child_process';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { MongoMemoryServer } from 'mongodb-memory-server';

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');

let mongo = null;

afterAll(async () => {
  if (mongo) await mongo.stop();
});

describe('the end-to-end smoke suite', () => {
  it('passes every check against a throwaway database', async () => {
    mongo = await MongoMemoryServer.create();
    const result = await new Promise((resolve) => {
      const child = spawn(process.execPath, ['scripts/smoke-test.js'], {
        cwd: ROOT,
        env: { ...process.env, MONGO_URI: `${mongo.getUri()}hawkeye_smoke` },
      });
      let out = '';
      child.stdout.on('data', (d) => (out += d));
      child.stderr.on('data', (d) => (out += d));
      child.on('exit', (code) => resolve({ code, out }));
    });

    if (result.code !== 0) console.error(result.out);
    expect(result.out).toMatch(/(\d+)\/\1 checks passed/);
    expect(result.code).toBe(0);
  }, 180000);
});
