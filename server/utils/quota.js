// server/utils/quota.js
//
// Per-user limits, so one account cannot spend the shared VirusTotal key or fill
// the disk with uploads. Two layers:
//
//   rateLimit  - a burst limit (requests per window), so a loop is stopped in
//                seconds rather than after a day's allowance is gone
//   consume*   - a daily allowance (fixed window, UTC), which is what actually
//                bounds how much of the shared quota one account can spend
//
// Both key on the authenticated user, never on the IP: two people behind one
// campus NAT must not share a budget.

const rateLimit = require('express-rate-limit');
const UsageCounter = require('../models/UsageCounter');

const num = (value, fallback) => {
  const n = Number(value);
  return Number.isFinite(n) && n > 0 ? n : fallback;
};

const LIMITS = {
  scansPerDay: num(process.env.SCAN_DAILY_LIMIT, 100),
  uploadsPerDay: num(process.env.UPLOAD_DAILY_LIMIT, 25),
  uploadBytesPerDay: num(process.env.UPLOAD_DAILY_BYTES, 100 * 1024 * 1024),
  scansPerHour: num(process.env.SCAN_HOURLY_LIMIT, 40),
};

const today = () => new Date().toISOString().slice(0, 10);

const secondsUntilTomorrow = () => {
  const now = new Date();
  const midnight = new Date(Date.UTC(now.getUTCFullYear(), now.getUTCMonth(), now.getUTCDate() + 1));
  return Math.max(1, Math.round((midnight - now) / 1000));
};

const overQuota = (res, what, limit) =>
  res.status(429).json({
    error: `You have used all ${limit} ${what} allowed today. The allowance resets at midnight UTC.`,
    code: 'QUOTA_EXCEEDED',
    limit,
    retryAfterSeconds: secondsUntilTomorrow(),
  });

/**
 * Spend one scan from today's allowance. Called from the route, after the user
 * is known and before the work is done.
 */
async function consumeScan(userId) {
  const row = await UsageCounter.findOneAndUpdate(
    { userId, day: today() },
    { $inc: { scans: 1 } },
    { new: true, upsert: true }
  ).lean();
  return { ok: row.scans <= LIMITS.scansPerDay, used: row.scans, limit: LIMITS.scansPerDay };
}

/** Spend one upload of `bytes` from today's allowance. */
async function consumeUpload(userId, bytes) {
  const row = await UsageCounter.findOneAndUpdate(
    { userId, day: today() },
    { $inc: { uploads: 1, uploadBytes: Number(bytes) || 0 } },
    { new: true, upsert: true }
  ).lean();
  if (row.uploads > LIMITS.uploadsPerDay) {
    return { ok: false, kind: 'count', used: row.uploads, limit: LIMITS.uploadsPerDay };
  }
  if (row.uploadBytes > LIMITS.uploadBytesPerDay) {
    return { ok: false, kind: 'bytes', used: row.uploadBytes, limit: LIMITS.uploadBytesPerDay };
  }
  return { ok: true, used: row.uploads, limit: LIMITS.uploadsPerDay };
}

/** Route middleware for the scan endpoints. */
const scanQuota = async (req, res, next) => {
  try {
    const result = await consumeScan(req.userId);
    if (!result.ok) return overQuota(res, 'scans', result.limit);
    next();
  } catch (err) {
    // A quota that cannot be read must not take the scanner down with it.
    console.error('[QUOTA] Could not read the scan allowance:', err.message);
    next();
  }
};

/** Route middleware for the upload endpoint. Runs after multer, so the size is known. */
const uploadQuota = async (req, res, next) => {
  try {
    const result = await consumeUpload(req.userId, req.file ? req.file.size : 0);
    if (!result.ok) {
      if (req.file && req.file.path) {
        try {
          require('fs').unlinkSync(req.file.path);
        } catch (e) {
          /* the sweep in index.js will get it */
        }
      }
      if (result.kind === 'bytes') {
        return res.status(429).json({
          error: `You have uploaded ${Math.round(result.limit / (1024 * 1024))} MB today, which is the daily limit. It resets at midnight UTC.`,
          code: 'UPLOAD_QUOTA_EXCEEDED',
          limit: result.limit,
          retryAfterSeconds: secondsUntilTomorrow(),
        });
      }
      return overQuota(res, 'uploads', result.limit);
    }
    next();
  } catch (err) {
    console.error('[QUOTA] Could not read the upload allowance:', err.message);
    next();
  }
};

/** Burst limit, per user, for anything that spends a third-party API call. */
const scanRateLimit = rateLimit({
  windowMs: 60 * 60 * 1000,
  max: LIMITS.scansPerHour,
  standardHeaders: true,
  legacyHeaders: false,
  keyGenerator: (req) => `user:${req.userId}`,
  handler: (req, res) => {
    const header = Number(res.getHeader('Retry-After'));
    res.status(429).json({
      error: `That is a lot of scans in an hour. Try again in ${Math.max(1, Math.ceil((header || 60) / 60))} minute(s).`,
      code: 'SCAN_RATE_LIMITED',
      retryAfterSeconds: Number.isFinite(header) && header > 0 ? header : 60,
    });
  },
});

/** Midnight UTC today: the same boundary the daily allowance resets on. */
function startOfUtcDay() {
  const now = new Date();
  return new Date(Date.UTC(now.getUTCFullYear(), now.getUTCMonth(), now.getUTCDate()));
}

/**
 * How much of today's allowance this account has spent. Used by the overview and
 * by the settings page, so both read the same numbers from the same place.
 */
async function todayQuota(userId) {
  const day = today();
  const usage = await UsageCounter.findOne({ userId, day }).lean();
  const scansUsed = usage?.scans || 0;
  const uploadsUsed = usage?.uploads || 0;
  const bytesUsed = usage?.uploadBytes || 0;
  return {
    scansUsed,
    scansLimit: LIMITS.scansPerDay,
    scansRemaining: Math.max(0, LIMITS.scansPerDay - scansUsed),
    uploadsUsed,
    uploadsLimit: LIMITS.uploadsPerDay,
    uploadBytesUsed: bytesUsed,
    uploadBytesLimit: LIMITS.uploadBytesPerDay,
    scansPerHour: LIMITS.scansPerHour,
    // Said plainly, because it is UTC and the user's clock may not be.
    resetsAt: new Date(startOfUtcDay().getTime() + 24 * 60 * 60 * 1000).toISOString(),
  };
}

module.exports = { LIMITS, scanQuota, uploadQuota, scanRateLimit, consumeScan, consumeUpload, todayQuota, startOfUtcDay };
