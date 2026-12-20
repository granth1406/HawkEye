import { describe, it, expect } from 'vitest';
import { spawn } from 'node:child_process';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');

const run = (script, args = []) =>
  new Promise((resolve) => {
    const child = spawn(process.execPath, [script, ...args], { cwd: ROOT });
    let out = '';
    child.stdout.on('data', (d) => (out += d));
    child.stderr.on('data', (d) => (out += d));
    child.on('exit', (code) => resolve({ code, out }));
  });

describe('the local heuristics', () => {
  it('pass every fixture assertion', async () => {
    const { code, out } = await run('scripts/heuristic-tests.js');
    if (code !== 0) console.error(out);
    expect(code).toBe(0);
    expect(out).toMatch(/checks passed/);
    expect(out).not.toMatch(/FAIL/);
  }, 120000);
});
