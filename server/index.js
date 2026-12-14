require('dotenv').config();
const express = require('express');
const mongoose = require('mongoose');
const helmet = require('helmet');
const rateLimit = require('express-rate-limit');
const cors = require('cors');
const fs = require('fs');
const path = require('path');

const PORT = process.env.PORT || 5000;
const MONGO_URI = process.env.MONGO_URI;
const JWT_SECRET = process.env.JWT_SECRET;

// Fail fast with a readable message instead of crashing on the first request.
const missingEnv = [];
if (!MONGO_URI) missingEnv.push('MONGO_URI');
if (!JWT_SECRET) missingEnv.push('JWT_SECRET');
if (missingEnv.length) {
  console.error(`[HawkEye] Missing required environment variables: ${missingEnv.join(', ')}`);
  console.error('[HawkEye] Copy server/.env.example to server/.env and fill in the values.');
  process.exit(1);
}
if (!process.env.ENCRYPTION_KEY) {
  console.warn('[HawkEye] ENCRYPTION_KEY is not set - 2FA secrets will be encrypted with an insecure default key.');
}

const app = express();
app.disable('x-powered-by');
app.use(express.json({ limit: '1mb' }));
app.use(express.urlencoded({ extended: true }));

const corsOrigin = process.env.CORS_ORIGIN
  ? process.env.CORS_ORIGIN.split(',').map((o) => o.trim()).filter(Boolean)
  : true;
app.use(cors({ origin: corsOrigin }));

// The frontend talks to this API cross-origin in dev, and the Google Sign-In
// script is loaded from accounts.google.com, so relax CSP/COEP rather than
// silently breaking the app.
app.use(
  helmet({
    contentSecurityPolicy: false,
    crossOriginResourcePolicy: { policy: 'cross-origin' },
  })
);

// Uploads directory is resolved from this file, not from the shell's cwd.
const uploadsDir = path.join(__dirname, 'uploads');
fs.mkdirSync(uploadsDir, { recursive: true });

const limiter = rateLimit({
  windowMs: 60 * 1000, // 1 minute
  max: 120, // limit each IP to 120 requests per windowMs
  standardHeaders: true,
  legacyHeaders: false,
});
app.use('/api', limiter);

app.use('/uploads', express.static(uploadsDir));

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

app.use('/api/auth', authRoutes);
app.use('/api/scan', scanRoutes);
app.use('/api/url', urlRoutes);
app.use('/api/password', passwordRoutes);
app.use('/api/2fa', twoFactorRoutes);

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
  console.error('[HawkEye] Unhandled error:', err);
  res.status(500).json({ error: 'Server error' });
});

async function start() {
  try {
    await mongoose.connect(MONGO_URI, { serverSelectionTimeoutMS: 10000 });
    console.log('MongoDB connected');
    app.listen(PORT, () => console.log(`HawkEye server running on port ${PORT}`));
  } catch (err) {
    console.error('DB connection error:', err.message);
    console.error('[HawkEye] Is MongoDB running and is MONGO_URI correct?');
    process.exit(1);
  }
}

start();

module.exports = app;
