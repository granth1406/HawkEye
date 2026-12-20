// server/routes/auth.js
const express = require('express');
const router = express.Router();
const authController = require('../controllers/authController');
const mongoose = require('mongoose');
const ScanReport = require('../models/ScanReport');
const { verifyToken } = require('../middleware/auth');
const { summarise } = require('../utils/scanSummary');
const { todayQuota, startOfUtcDay } = require('../utils/quota');
const {
  loginLimiter,
  registerLimiter,
  verifyEmailLimiter,
  resendOtpLimiter,
  settingsLimiter,
} = require('../middleware/rateLimits');

// The two endpoints that accept a password are rate limited per IP on top of
// the global limiter in index.js.
router.post('/register', registerLimiter, authController.register);
router.post('/login', loginLimiter, authController.login);

// Email verification: both accept a guessable secret, so both sit behind the
// same strict limiter as login.
router.post('/verify-email', verifyEmailLimiter, authController.verifyEmail);
router.post('/resend-otp', resendOtpLimiter, authController.resendOtp);
router.post('/google', authController.googleAuth);

// Clearing the httpOnly cookie is the only real sign-out now.
router.post('/logout', authController.logout);

// Changing the password checks the current one, so it is a guessing surface and
// sits behind the same strict limiter as sign-in.
router.post('/change-password', verifyToken, settingsLimiter, authController.changePassword);

/** The row shape both the overview and the history table read. */
function historyRow(scan) {
  const row = summarise(scan);
  const scanDate = new Date(scan.createdAt);
  const diffMs = Date.now() - scanDate.getTime();
  const diffMins = Math.floor(diffMs / 60000);
  const diffHours = Math.floor(diffMs / 3600000);
  const diffDays = Math.floor(diffMs / 86400000);

  let timeDisplay;
  if (diffMins < 1) timeDisplay = 'Just now';
  else if (diffMins < 60) timeDisplay = `${diffMins}m ago`;
  else if (diffHours < 24) timeDisplay = `${diffHours}h ago`;
  else if (diffDays < 7) timeDisplay = `${diffDays}d ago`;
  else timeDisplay = scanDate.toLocaleDateString();

  return {
    ...row,
    name: scan.target.length > 50 ? scan.target.substring(0, 50) + '...' : scan.target,
    status:
      scan.verdict === 'safe'
        ? 'Clean'
        : scan.verdict === 'unknown'
        ? 'Not checked'
        : scan.verdict === 'malicious'
        ? 'Malicious'
        : 'Suspicious',
    time: timeDisplay,
  };
}

// Get user statistics
router.get('/stats', verifyToken, async (req, res) => {
  try {
    if (!mongoose.Types.ObjectId.isValid(req.userId)) {
      return res.status(400).json({ error: 'Invalid user id in token' });
    }
    const userId = new mongoose.Types.ObjectId(req.userId);

    // Every number on the dashboard is counted by the database. This used to
    // load every report the account had ever made and filter the array in
    // memory, which grows without bound and reads the whole history to show
    // nine numbers.
    const [totals] = await ScanReport.aggregate([
      { $match: { userId } },
      {
        $group: {
          _id: null,
          total: { $sum: 1 },
          files: { $sum: { $cond: [{ $eq: ['$type', 'file'] }, 1, 0] } },
          urls: { $sum: { $cond: [{ $eq: ['$type', 'url'] }, 1, 0] } },
          passwords: { $sum: { $cond: [{ $eq: ['$type', 'password'] }, 1, 0] } },
          threats: { $sum: { $cond: [{ $in: ['$verdict', ['malicious', 'suspicious']] }, 1, 0] } },
          clean: { $sum: { $cond: [{ $eq: ['$verdict', 'safe'] }, 1, 0] } },
          unknown: { $sum: { $cond: [{ $eq: ['$verdict', 'unknown'] }, 1, 0] } },
          lastScan: { $max: '$createdAt' },
        },
      },
    ]);

    // The recent list is the only part that needs whole documents, and it is
    // bounded: ten of them, newest first.
    const recent = await ScanReport.find({ userId })
      .sort({ createdAt: -1 })
      .limit(10)
      .select('type target verdict result details hash durationMs createdAt')
      .lean();

    const history = recent.map(historyRow);

    res.json({
      filesScanned: totals?.files || 0,
      urlsScanned: totals?.urls || 0,
      passwordsChecked: totals?.passwords || 0,
      threatsDetected: totals?.threats || 0,
      cleanScans: totals?.clean || 0,
      unknownScans: totals?.unknown || 0,
      totalScans: totals?.total || 0,
      lastScan: totals?.lastScan || null,
      // Today, on the same UTC boundary the allowance resets on, so the two
      // tiles beside each other cannot disagree about which day it is.
      scansToday: await ScanReport.countDocuments({ userId, createdAt: { $gte: startOfUtcDay() } }),
      quota: await todayQuota(userId),
      history,
      chartData: await weeklyChart(userId, req.query.tz),
    });
  } catch (err) {
    console.error('Stats error:', err);
    res.status(500).json({ error: 'Failed to fetch stats' });
  }
});

/**
 * Seven calendar days of activity, oldest first, counted in the database.
 *
 * The buckets are calendar days in the *reader's* timezone, not the server's:
 * a scan at 02:00 in Kolkata is a Monday scan, and bucketing it by UTC would
 * put it under Sunday. The client sends its own zone; anything unrecognised
 * falls back to UTC rather than failing the request.
 */
function chartTimezone(candidate) {
  if (typeof candidate !== 'string' || !candidate) return 'UTC';
  if (!/^[A-Za-z0-9_+\-/]{1,64}$/.test(candidate)) return 'UTC';
  try {
    new Intl.DateTimeFormat('en-CA', { timeZone: candidate });
    return candidate;
  } catch (e) {
    return 'UTC';
  }
}

const dayIn = (date, timeZone) =>
  new Intl.DateTimeFormat('en-CA', { timeZone, year: 'numeric', month: '2-digit', day: '2-digit' }).format(date);

async function weeklyChart(userId, timeZone = 'UTC') {
  const tz = chartTimezone(timeZone);
  const bucket = { file: 'files', url: 'urls', password: 'passwords', email: 'emails' };

  // Today in the reader's zone, then the six days before it.
  const today = dayIn(new Date(), tz);
  const days = [];
  for (let i = 6; i >= 0; i -= 1) {
    const d = new Date(`${today}T12:00:00.000Z`);
    d.setUTCDate(d.getUTCDate() - i);
    days.push(d.toISOString().slice(0, 10));
  }

  const chartData = days.map((date) => ({ date, files: 0, urls: 0, passwords: 0, emails: 0 }));
  const index = new Map(days.map((date, i) => [date, i]));

  const rows = await ScanReport.aggregate([
    { $match: { userId, createdAt: { $gte: new Date(Date.now() - 8 * 24 * 60 * 60 * 1000) } } },
    {
      $group: {
        _id: { day: { $dateToString: { format: '%Y-%m-%d', date: '$createdAt', timezone: tz } }, type: '$type' },
        count: { $sum: 1 },
      },
    },
  ]);

  for (const row of rows) {
    const at = index.get(row._id.day);
    const key = bucket[row._id.type];
    if (at === undefined || !key) continue;
    chartData[at][key] += row.count;
  }
  return chartData;
}

module.exports = router;
