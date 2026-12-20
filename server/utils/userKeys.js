// utils/userKeys.js
//
// Which API key a scan should use: the signed-in account's own key when it has
// set one, the server's env value otherwise.
//
// Two halves:
//   - resolve/hold keys for a request (runWithUserKeys + currentKey), which the
//     engines call instead of reading process.env directly;
//   - the read/write surface the settings page uses (statuses, setKey, clearKey),
//     which never returns a value.
//
// Only the third-party keys are here. MONGO_URI, JWT_SECRET, ENCRYPTION_KEY and
// the ClamAV socket stay server-owned: there is no entry for them in PROVIDERS,
// so no settings route can reach them and no account can point the server at
// another database or another encryption key.
const { AsyncLocalStorage } = require('node:async_hooks');
const UserApiKey = require('../models/UserApiKey');
const { encryptData, safeDecrypt } = require('./twoFactorAuth');

const PROVIDERS = {
  virusTotal: {
    id: 'virusTotal',
    label: 'VirusTotal',
    envVars: ['VT_API_KEY'],
    usedBy: 'Engine detections on file scans and URL scans.',
    help: 'https://www.virustotal.com/gui/my-apikey',
    placeholder: 'VirusTotal API key',
  },
  safeBrowsing: {
    id: 'safeBrowsing',
    label: 'Google Safe Browsing',
    envVars: ['GOOGLE_API_KEY'],
    usedBy: 'The threat check on URL scans.',
    help: 'https://console.cloud.google.com/apis/credentials',
    placeholder: 'Google API key',
  },
  hibp: {
    id: 'hibp',
    label: 'Have I Been Pwned',
    envVars: ['HIBP_API_KEY'],
    usedBy: 'The breach directory. The password check itself uses the keyless Pwned Passwords range API, so nothing in this build calls out with this key yet.',
    help: 'https://haveibeenpwned.com/API/Key',
    placeholder: 'HaveIBeenPwned API key',
  },
  threatFeeds: {
    id: 'threatFeeds',
    label: 'Abuse.ch (URLhaus + MalwareBazaar)',
    envVars: ['URLHAUS_API_KEY', 'MALWAREBAZAAR_API_KEY'],
    usedBy: 'Live threat-feed lookups you run from the console. The shared blocklist refresh keeps using the server key.',
    help: 'https://auth.abuse.ch/',
    placeholder: 'abuse.ch Auth-Key',
  },
  abuseIpdb: {
    id: 'abuseIpdb',
    label: 'AbuseIPDB',
    envVars: ['ABUSEIPDB_API_KEY'],
    usedBy: 'IP reputation in the threat-feed lookup.',
    help: 'https://www.abuseipdb.com/account/api',
    placeholder: 'AbuseIPDB API key',
  },
};

const PROVIDER_IDS = Object.keys(PROVIDERS);

// Keys for the request in flight. An AsyncLocalStorage rather than a parameter
// on every engine call: a file scan reaches VirusTotal from four places and an
// archive reaches it from the entries inside it, and threading a key through all
// of them is how one call site ends up still reading process.env.
const storage = new AsyncLocalStorage();

const isProvider = (id) => Object.prototype.hasOwnProperty.call(PROVIDERS, id);

/** The server's own value for a provider, or null. Trimmed: a stray space in a
 *  .env line is a real thing and would break the Authorization header. */
function envKey(provider) {
  const entry = PROVIDERS[provider];
  if (!entry) return null;
  for (const name of entry.envVars) {
    const value = process.env[name];
    if (typeof value === 'string' && value.trim()) return value.trim();
  }
  return null;
}

/**
 * The key to use right now: this account's own if it set one, else the env
 * value. Every engine calls this instead of reading process.env, so the rule
 * lives in one place.
 */
function currentKey(provider) {
  const store = storage.getStore();
  const held = store && store.keys ? store.keys[provider] : null;
  if (held) return held;
  return envKey(provider);
}

/** Where the key in use came from: the account, the server, or nowhere. */
function currentSource(provider) {
  const store = storage.getStore();
  const held = store && store.keys ? store.keys[provider] : null;
  if (held) return 'user';
  return envKey(provider) ? 'server' : 'none';
}

const hasKey = (provider) => Boolean(currentKey(provider));

/** Decrypted keys for one account, by provider. A row that will not decrypt
 *  (the encryption key changed) is skipped, so the env value takes over instead
 *  of the scan failing. */
async function loadUserKeys(userId) {
  if (!userId) return {};
  const rows = await UserApiKey.find({ userId }).lean();
  const keys = {};
  for (const row of rows) {
    if (!isProvider(row.provider)) continue;
    const value = safeDecrypt(row.encryptedKey);
    if (value) keys[row.provider] = value;
  }
  return keys;
}

/**
 * Run the rest of a request with this account's keys in scope. Never throws: if
 * the lookup fails the request carries on with the server keys, which is exactly
 * how the app behaved before per-user keys existed.
 */
async function runWithUserKeys(userId, fn) {
  let keys = {};
  try {
    keys = await loadUserKeys(userId);
  } catch (err) {
    console.error('[KEYS] Could not load this account\'s API keys, using the server keys:', err.message);
  }
  return storage.run({ userId, keys }, fn);
}

/** Express middleware: everything downstream of this sees the account's keys. */
const withUserKeys = (req, res, next) => {
  const userId = req.user?.id || req.userId;
  if (!userId) return next();
  return runWithUserKeys(userId, () => next());
};

/** One provider's state for the settings page. Never includes the value. */
function describe(provider, row) {
  const entry = PROVIDERS[provider];
  const source = row ? 'user' : envKey(provider) ? 'server' : 'none';
  return {
    id: entry.id,
    label: entry.label,
    envVars: entry.envVars,
    usedBy: entry.usedBy,
    help: entry.help,
    placeholder: entry.placeholder,
    source, // 'user' | 'server' | 'none'
    set: source !== 'none',
    // True only when the account has its own key, which is the one thing the
    // page may act on (clear it). The server value is not the account's to edit.
    custom: Boolean(row),
    updatedAt: row ? row.updatedAt || row.createdAt || null : null,
  };
}

/** Every editable key and its state for this account. */
async function statuses(userId) {
  const rows = userId ? await UserApiKey.find({ userId }).lean() : [];
  const byProvider = new Map(rows.map((row) => [row.provider, row]));
  return PROVIDER_IDS.map((id) => describe(id, byProvider.get(id)));
}

/** Save (or replace) this account's key for one provider. Encrypted at rest. */
async function setKey(userId, provider, rawValue) {
  if (!isProvider(provider)) throw new Error(`Unknown provider: ${provider}`);
  const value = String(rawValue == null ? '' : rawValue).trim();
  if (!value) throw new Error('Empty key');

  const encryptedKey = encryptData(value);
  const row = await UserApiKey.findOneAndUpdate(
    { userId, provider },
    { $set: { encryptedKey, updatedAt: new Date() }, $setOnInsert: { createdAt: new Date() } },
    { new: true, upsert: true }
  ).lean();
  return describe(provider, row);
}

/** Drop this account's key, so the server value applies again. */
async function clearKey(userId, provider) {
  if (!isProvider(provider)) throw new Error(`Unknown provider: ${provider}`);
  await UserApiKey.deleteOne({ userId, provider });
  return describe(provider, null);
}

module.exports = {
  PROVIDERS,
  PROVIDER_IDS,
  isProvider,
  envKey,
  currentKey,
  currentSource,
  hasKey,
  loadUserKeys,
  runWithUserKeys,
  withUserKeys,
  statuses,
  setKey,
  clearKey,
};
