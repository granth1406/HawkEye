/**
 * Boots the real API against a throwaway in-memory MongoDB, the way the smoke
 * test does it, and hands back a client that keeps cookies like a browser.
 *
 * Nothing here is mocked except the third-party services the server calls: the
 * mail provider and the VirusTotal / Safe Browsing bases point at a dead port,
 * which is a case the server already has to survive.
 */
import { MongoMemoryServer } from 'mongodb-memory-server';
import http from 'node:http';
import { spawn } from 'node:child_process';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const HERE = path.dirname(fileURLToPath(import.meta.url));
const ROOT = path.resolve(HERE, '..', '..');

let mongo = null;
let stub = null;

/**
 * The third-party services, answered locally. Without it a password check would
 * fail against a dead port and every quota assertion would be measuring the
 * wrong thing.
 */
async function startStub() {
  if (stub) return stub;
  // Every call the server makes to a third party is recorded here, with the
  // credential it carried. That is how a test can tell which key a scan used
  // without the server ever telling anyone what a stored key is.
  const seen = [];
  const server = http.createServer((req, res) => {
    const url = new URL(req.url, 'http://127.0.0.1');
    const send = (status, body) => {
      res.writeHead(status, { 'Content-Type': 'application/json' });
      res.end(body === undefined ? '' : JSON.stringify(body));
    };
    let raw = '';
    req.on('data', (c) => (raw += c));
    req.on('end', () => {
      if (url.pathname === '/__seen') return send(200, seen.slice(-40));
      seen.push({
        path: url.pathname,
        method: req.method,
        vtKey: req.headers['x-apikey'] || null,
        googleKey: url.searchParams.get('key'),
        authKey: req.headers['auth-key'] || null,
        key: req.headers.key || null,
      });
      if (url.pathname.startsWith('/pwned/range/')) {
        res.writeHead(200, { 'Content-Type': 'text/plain' });
        return res.end('0000000000000000000000000000000000A:3\r\n');
      }
      if (url.pathname.startsWith('/vt/')) return send(404, { error: { code: 'NotFoundError' } });
      if (url.pathname === '/safe/threatMatches:find') {
        res.writeHead(204);
        return res.end();
      }
      if (url.pathname.startsWith('/brevo/')) return send(201, { messageId: 'stub' });
      send(404, {});
    });
  });
  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  stub = { server, base: `http://127.0.0.1:${server.address().port}` };
  return stub;
}

export async function startApi(extraEnv = {}) {
  if (!mongo) mongo = await MongoMemoryServer.create();
  const local = await startStub();
  const uri = `${mongo.getUri()}hawkeye_test_${Date.now()}`;
  const port = 5200 + Math.floor(Math.random() * 400);

  const env = {
    ...process.env,
    PORT: String(port),
    MONGO_URI: uri,
    JWT_SECRET: 'test-jwt-secret-value',
    ENCRYPTION_KEY: 'test-encryption-key-32-characters!',
    EMAIL_DRIVER: 'brevo',
    BREVO_API_KEY: 'test-key',
    MAIL_FROM: 'HawkEye <no-reply@example.com>',
    // Nothing listens here: sending fails softly, which is the path we want.
    BREVO_API_BASE: `${local.base}/brevo`,
    VT_API_KEY: '',
    GOOGLE_API_KEY: '',
    VT_API_BASE: `${local.base}/vt`,
    SAFE_BROWSING_BASE: `${local.base}/safe`,
    PWNED_PASSWORDS_BASE: `${local.base}/pwned`,
    NODE_ENV: 'test',
    ...extraEnv,
  };

  const child = spawn(process.execPath, ['index.js'], { cwd: ROOT, env, stdio: ['ignore', 'pipe', 'pipe'] });
  const log = [];
  child.stdout.on('data', (d) => log.push(String(d)));
  child.stderr.on('data', (d) => log.push(String(d)));

  const base = `http://127.0.0.1:${port}`;
  const deadline = Date.now() + 25000;
  let up = false;
  while (Date.now() < deadline) {
    try {
      const res = await fetch(`${base}/api/health`);
      if (res.ok) {
        up = true;
        break;
      }
    } catch (e) {
      /* not listening yet */
    }
    await new Promise((r) => setTimeout(r, 150));
  }
  if (!up) {
    child.kill();
    throw new Error(`API did not start:\n${log.join('')}`);
  }

  return {
    base,
    uri,
    // The third-party stub, so a test can read what credential a scan carried.
    stubBase: local.base,
    seen: async () => {
      const res = await fetch(`${local.base}/__seen`);
      return res.json();
    },
    log: () => log.join(''),
    close: async () => {
      child.kill();
      await new Promise((r) => setTimeout(r, 150));
    },
  };
}

export async function stopMongo() {
  if (mongo) {
    await mongo.stop();
    mongo = null;
  }
  if (stub) {
    await new Promise((r) => stub.server.close(r));
    stub = null;
  }
}

/**
 * A client with a cookie jar. `session` is what a browser would hold; `clear()`
 * is what signing out does.
 */
export function client(base) {
  let session = null;

  async function request(method, path, { body, form, auth = false, cookie } = {}) {
    const headers = {};
    const jar = cookie === undefined ? session : cookie;
    if (auth && jar) headers.Cookie = jar;
    let payload;
    if (form) payload = form;
    else if (body !== undefined) {
      headers['Content-Type'] = 'application/json';
      payload = JSON.stringify(body);
    }

    const res = await fetch(`${base}${path}`, { method, headers, body: payload });
    const setCookie = res.headers.getSetCookie ? res.headers.getSetCookie() : [];
    const found = setCookie.find((c) => c.startsWith('hawkeye_session='));
    if (found) {
      const value = found.split(';')[0];
      session = value === 'hawkeye_session=' ? null : value;
    }
    const text = await res.text();
    let json = null;
    try {
      json = text ? JSON.parse(text) : null;
    } catch (e) {
      json = null;
    }
    return { status: res.status, body: json, text, headers: res.headers, setCookie };
  }

  return {
    get: (p, o) => request('GET', p, o),
    post: (p, o) => request('POST', p, o),
    put: (p, o) => request('PUT', p, o),
    delete: (p, o) => request('DELETE', p, o),
    get session() {
      return session;
    },
    setSession: (value) => {
      session = value;
    },
  };
}

/** Create an account and get it signed in, without needing a working mailer. */
export async function signedInUser(api, mongoose, { email, password = 'Str0ng!Passw0rd', name = 'Test' }) {
  const c = client(api.base);
  await c.post('/api/auth/register', { body: { name, email, password } });
  await mongoose.connect(api.uri);
  await mongoose.connection.collection('users').updateOne({ email }, { $set: { emailVerified: true } });
  await mongoose.disconnect();
  const login = await c.post('/api/auth/login', { body: { email, password } });
  if (login.status !== 200) throw new Error(`login failed: ${login.status} ${login.text}`);
  return c;
}
