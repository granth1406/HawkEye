require('dotenv').config();
const express = require('express');
const mongoose = require('mongoose');
const helmet = require('helmet');
const rateLimit = require('express-rate-limit');
const cors = require('cors');
const fs = require('fs');
const path = require('path');
const { allowedOrigins, isAllowedOrigin, isProduction: isProd, LOCAL_ORIGIN } = require('./utils/origins');

const PORT = process.env.PORT || 5000;
const MONGO_URI = process.env.MONGO_URI;
const JWT_SECRET = process.env.JWT_SECRET;
const ENCRYPTION_KEY = process.env.ENCRYPTION_KEY;

// Fail fast with a readable message instead of crashing on the first request.
const missingEnv = [];
if (!MONGO_URI) missingEnv.push('MONGO_URI');
if (!JWT_SECRET) missingEnv.push('JWT_SECRET');
if (!ENCRYPTION_KEY) missingEnv.push('ENCRYPTION_KEY');
if (missingEnv.length) {
  console.error(`[HawkEye] Missing required environment variables: ${missingEnv.join(', ')}`);
  console.error('[HawkEye] Copy server/.env.example to server/.env and fill in the values.');
  process.exit(1);
}

// 2FA secrets and backup codes are encrypted at rest with this key, and a short
// key cannot fill AES-256. Refuse to start rather than pad it into something
// that looks valid but is weak.
if (ENCRYPTION_KEY.length < 32) {
  console.error('[HawkEye] ENCRYPTION_KEY must be at least 32 characters.');
  console.error(
    '[HawkEye] Generate one with: node -e "console.log(require(\'crypto\').randomBytes(32).toString(\'hex\'))"'
  );
  process.exit(1);
}

// Mail configuration is resolved once, at load. Signup codes are emailed, so a
// server that cannot send them is not a usable server: it refuses to start
// rather than leaving people stuck on the verification screen.
const mailer = require('./utils/mailer');
if (mailer.CONFIG_ERROR) {
  console.error(`[HawkEye] ${mailer.CONFIG_ERROR}`);
  console.error('[HawkEye] Brevo: set EMAIL_DRIVER=brevo, BREVO_API_KEY and MAIL_FROM.');
  console.error('[HawkEye] Resend: set EMAIL_DRIVER=resend, RESEND_API_KEY and MAIL_FROM.');
  process.exit(1);
}
console.log(`[HawkEye] Verification email driver: ${mailer.DRIVER}, from ${mailer.FROM}`);

const app = express();
app.disable('x-powered-by');
app.use(express.json({ limit: '1mb' }));
app.use(express.urlencoded({ extended: true }));

// CORS. Only the origins in CORS_ORIGIN are allowed. In development, with
// CORS_ORIGIN unset, any localhost origin is allowed so `vite` can pick another
// port. In production there is no default: the server refuses to start, because
// the alternative is quietly accepting requests from every site on the internet.
const corsList = allowedOrigins();
const isProduction = isProd();

if (isProduction && corsList.length === 0) {
  console.error('[HawkEye] CORS_ORIGIN must list the allowed frontend origins in production.');
  console.error('[HawkEye] Example: CORS_ORIGIN=https://app.example.com,https://www.example.com');
  process.exit(1);
}

app.use(
  cors({
    // The session is a cookie now, so the browser has to be told it may send
    // one. Without this the cookie is set but never attached to an API call.
    credentials: true,
    origin(origin, callback) {
      if (isAllowedOrigin(origin)) return callback(null, true);
      return callback(new Error(`Origin not allowed by CORS: ${origin}`));
    },
  })
);

// A real Content-Security-Policy, in place of the `contentSecurityPolicy: false`
// that switched it off. What each allowance is for:
//   script-src accounts.google.com  the Google Sign-In client
//   frame-src  accounts.google.com  the button it renders in an iframe
//   img-src data:                   the 2FA QR code is a data: URL
//   style-src 'unsafe-inline'       Tailwind classes are static, but React sets
//                                   inline styles and recharts draws with them
//   connect-src                     the API itself, plus any configured frontend
const cspConnect = ["'self'", ...corsList];
if (!isProduction) cspConnect.push('http://localhost:*', 'http://127.0.0.1:*');

app.use(
  helmet({
    contentSecurityPolicy: {
      useDefaults: false,
      directives: {
        'default-src': ["'self'"],
        'script-src': ["'self'", 'https://accounts.google.com'],
        'style-src': ["'self'", "'unsafe-inline'"],
        'img-src': ["'self'", 'data:', 'blob:'],
        'font-src': ["'self'", 'data:'],
        'connect-src': cspConnect,
        'frame-src': ['https://accounts.google.com'],
        'object-src': ["'none'"],
        'base-uri': ["'self'"],
        'form-action': ["'self'"],
        'frame-ancestors': ["'none'"],
        ...(isProduction ? { 'upgrade-insecure-requests': [] } : {}),
      },
    },
    crossOriginResourcePolicy: { policy: 'cross-origin' },
    // The API is not meant to be embedded; the SPA is served from the same
    // origin in the single-port deploy.
    referrerPolicy: { policy: 'no-referrer' },
  })
);

// Uploads directory is resolved from this file, not from the shell's cwd.
// It is a scratch directory for a scan in progress: the scan deletes the file
// when it is done, and nothing is ever served from it. It used to be mounted
// with express.static, which meant a crashed scan left an uploaded file
// downloadable by anyone who could guess its random name.
const uploadsDir = path.join(__dirname, 'uploads');
fs.mkdirSync(uploadsDir, { recursive: true });
try {
  fs.chmodSync(uploadsDir, 0o700);
} catch (e) {
  /* a filesystem without POSIX permissions: the sweep below still applies */
}

const UPLOAD_TTL_MS = Number(process.env.UPLOAD_TTL_MINUTES || 60) * 60 * 1000;

/** Delete anything left behind by a scan that died before its own cleanup. */
function sweepUploads() {
  let removed = 0;
  let entries = [];
  try {
    entries = fs.readdirSync(uploadsDir);
  } catch (e) {
    return;
  }
  const cutoff = Date.now() - UPLOAD_TTL_MS;
  for (const name of entries) {
    const file = path.join(uploadsDir, name);
    try {
      const stat = fs.statSync(file);
      if (stat.isFile() && stat.mtimeMs < cutoff) {
        fs.unlinkSync(file);
        removed += 1;
      }
    } catch (e) {
      /* another request cleaned it up first */
    }
  }
  if (removed) console.log(`[HawkEye] Swept ${removed} leftover upload(s).`);
}

const limiter = rateLimit({
  windowMs: 60 * 1000, // 1 minute
  max: 120, // limit each IP to 120 requests per windowMs
  standardHeaders: true,
  legacyHeaders: false,
});
app.use('/api', limiter);

app.get('/api/health', (req, res) => {
  res.json({
    status: 'ok',
    uptime: Math.round(process.uptime()),
    db: mongoose.connection.readyState === 1 ? 'connected' : 'disconnected',
  });
});

// routes
const authRoutes = require('./routes/auth');
const scanRoutes = require('./routes/scan.js');
const urlRoutes = require('./routes/url');
const passwordRoutes = require('./routes/password');
const twoFactorRoutes = require('./routes/twoFactor');
const feedRoutes = require('./routes/feeds');
const newsRoutes = require('./routes/news');
const scanHistoryRoutes = require('./routes/scans');
const settingsRoutes = require('./routes/settings');

app.use('/api/auth', authRoutes);
app.use('/api/scan', scanRoutes);
app.use('/api/url', urlRoutes);
app.use('/api/password', passwordRoutes);
app.use('/api/2fa', twoFactorRoutes);
app.use('/api/feeds', feedRoutes);
app.use('/api/news', newsRoutes);
// Read-only: the history table and the per-scan report page.
app.use('/api/scans', scanHistoryRoutes);
// Account settings: the per-account API keys that override the env defaults.
app.use('/api/settings', settingsRoutes);

// Unknown API route -> JSON 404 instead of the SPA fallback / HTML error page
app.use('/api', (req, res) => {
  res.status(404).json({ error: `Not found: ${req.method} ${req.originalUrl}` });
});

// Optional: serve the built frontend from the same server (single-port deploy)
const distDir = path.join(__dirname, '..', 'frontend', 'dist');
if (process.env.SERVE_FRONTEND === 'true' && fs.existsSync(distDir)) {
  app.use(express.static(distDir));
  app.use((req, res, next) => {
    if (req.method !== 'GET' && req.method !== 'HEAD') return next();
    res.sendFile(path.join(distDir, 'index.html'));
  });
  console.log('[HawkEye] Serving frontend build from', distDir);
}

// global error handler
app.use((err, req, res, next) => {
  if (err && err.name === 'MulterError') {
    const message =
      err.code === 'LIMIT_FILE_SIZE'
        ? 'File is too large. The limit is 32 MB (VirusTotal max upload size).'
        : err.message;
    return res.status(400).json({ error: message });
  }
  // A rejected Origin is a client mistake, not a server fault: say so plainly.
  if (err && typeof err.message === 'string' && err.message.startsWith('Origin not allowed by CORS')) {
    console.warn(`[HawkEye] ${err.message}`);
    return res.status(403).json({ error: 'This origin is not allowed to call the API.' });
  }
  console.error('[HawkEye] Unhandled error:', err);
  res.status(500).json({ error: 'Server error' });
});

async function start() {
  try {
    sweepUploads();
    setInterval(sweepUploads, 60 * 60 * 1000).unref();
    await mongoose.connect(MONGO_URI, { serverSelectionTimeoutMS: 10000 });
    console.log('MongoDB connected');
    await normalizeStoredEmails();
    await grandfatherExistingAccounts();
    app.listen(PORT, () => console.log(`HawkEye server running on port ${PORT}`));
  } catch (err) {
    console.error('DB connection error:', err.message);
    console.error('[HawkEye] Is MongoDB running and is MONGO_URI correct?');
    process.exit(1);
  }
}

/**
 * Accounts created before emails were normalised may hold mixed case, which
 * would make the case-insensitive duplicate check miss them. Lowercase them
 * once, on startup. A collision means two accounts already share an address
 * modulo case; that needs a human, so it is logged and skipped rather than
 * crashing the server.
 */
async function normalizeStoredEmails() {
  const User = require('./models/User');
  const normalizeEmail = require('./utils/normalizeEmail');

  try {
    const users = await User.find({});
    let changed = 0;
    for (const user of users) {
      const normalized = normalizeEmail(user.email);
      if (normalized === user.email) continue;
      try {
        user.email = normalized;
        await user.save();
        changed += 1;
      } catch (err) {
        console.error(
          `[HawkEye] Could not normalise the email on account ${user._id} (${user.email}): ${err.message}`
        );
      }
    }
    if (changed) console.log(`[HawkEye] Normalised ${changed} stored email address(es) to lowercase.`);
  } catch (err) {
    console.error('[HawkEye] Email normalisation pass failed:', err.message);
  }
}

/**
 * Accounts that existed before email verification was introduced have no
 * emailVerified field at all, while every account created since always has one
 * (false until verified, true afterwards). Marking only the field-less ones
 * grandfathers existing users exactly once and never touches a new signup, so
 * this is safe to run on every boot.
 */
async function grandfatherExistingAccounts() {
  const User = require('./models/User');
  try {
    const result = await User.updateMany(
      { emailVerified: { $exists: false } },
      { $set: { emailVerified: true } }
    );
    const count = (result && (result.modifiedCount ?? result.n)) || 0;
    if (count) {
      console.log(`[HawkEye] Marked ${count} existing account(s) as email-verified (created before verification existed).`);
    }
  } catch (err) {
    console.error('[HawkEye] Could not grandfather existing accounts:', err.message);
  }
}

start();

module.exports = app;
