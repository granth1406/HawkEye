// server/routes/auth.js
const express = require('express');
const router = express.Router();
const authController = require('../controllers/authController');
const mongoose = require('mongoose');
const ScanReport = require('../models/ScanReport');
const { verifyToken } = require('../middleware/auth');
const {
  loginLimiter,
  registerLimiter,
  verifyEmailLimiter,
  resendOtpLimiter,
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

const TYPE_LABELS = {
  file: 'File',
  url: 'URL',
  password: 'Password',
  email: 'Email'
};

/**
 * How many detections a stored scan actually reported.
 *
 * File scans keep the raw VirusTotal report (engine stats), URL scans keep the
 * malicious/suspicious counts in `details`, email checks keep the number of
 * breaches, and a breached password counts as one hit. Anything without real
 * numbers is zero rather than an invented figure.
 */
function countThreats(scan) {
  try {
    if (scan.type === 'file') {
      const attrs = scan.result?.data?.attributes;
      const stats = attrs?.last_analysis_stats || attrs?.stats;
      if (stats) {
        return Number(stats.malicious || 0) + Number(stats.suspicious || 0);
      }
      return 0;
    }
    if (scan.type === 'url') {
      const details = scan.details || {};
      return Number(details.maliciousCount || 0) + Number(details.suspiciousCount || 0);
    }
    if (scan.type === 'email') {
      return Number(scan.details?.breachCount || 0);
    }
    if (scan.type === 'password') {
      return Number(scan.result?.breachCount || 0) > 0 ? 1 : 0;
    }
  } catch (err) {
    console.error('Could not read threat count for scan', scan._id, err.message);
  }
  return 0;
}

// Get user statistics
router.get('/stats', verifyToken, async (req, res) => {
  try {
    if (!mongoose.Types.ObjectId.isValid(req.userId)) {
      return res.status(400).json({ error: 'Invalid user id in token' });
    }
    const userId = new mongoose.Types.ObjectId(req.userId);

    // Oldest first so the history slice and "last scan" are deterministic
    const scans = await ScanReport.find({ userId }).sort({ createdAt: 1 });

    const fileScan = scans.filter(s => s.type === 'file').length;
    const urlScan = scans.filter(s => s.type === 'url').length;
    const passwordCheck = scans.filter(s => s.type === 'password').length;

    const threatsDetected = scans.filter(s => s.verdict === 'malicious' || s.verdict === 'suspicious').length;
    // `unknown` means the scanners could not be reached, so nothing was checked.
    // It is not clean and it is not a threat: it gets its own count.
    const cleanScans = scans.filter(s => s.verdict === 'safe').length;
    const unknownScans = scans.filter(s => s.verdict === 'unknown').length;

    const lastScan = scans.length > 0 ? scans[scans.length - 1].createdAt : null;

    const history = scans.map(s => {
      const scanDate = new Date(s.createdAt);
      const now = new Date();
      const diffMs = now - scanDate;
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
        id: s._id,
        type: TYPE_LABELS[s.type] || 'Scan',
        name: s.target.length > 50 ? s.target.substring(0, 50) + '...' : s.target,
        status: s.verdict === 'safe' ? 'Clean' : s.verdict === 'unknown' ? 'Not checked' : s.verdict === 'malicious' ? 'Malicious' : 'Suspicious',
        threats: countThreats(s),
        time: timeDisplay
      };
    }).slice(-10).reverse();

    res.json({
      filesScanned: fileScan,
      urlsScanned: urlScan,
      passwordsChecked: passwordCheck,
      threatsDetected,
      cleanScans,
      unknownScans,
      totalScans: scans.length,
      lastScan,
      history,
      chartData: generateChartData(scans)
    });
  } catch (err) {
    console.error('Stats error:', err);
    res.status(500).json({ error: 'Failed to fetch stats' });
  }
});

// Generate weekly chart data (last 7 days, oldest first)
function generateChartData(scans) {
  const days = ['Mon', 'Tue', 'Wed', 'Thu', 'Fri', 'Sat', 'Sun'];

  const chartData = days.map(day => ({
    day,
    files: 0,
    urls: 0,
    passwords: 0,
    emails: 0
  }));

  const weekAgo = Date.now() - 7 * 24 * 60 * 60 * 1000;

  scans.forEach(scan => {
    const scanDate = new Date(scan.createdAt);
    if (scanDate.getTime() < weekAgo) return;

    const dayOfWeek = scanDate.getDay();
    // Convert JS getDay (0=Sunday) to our array index (0=Monday)
    const dayIndex = dayOfWeek === 0 ? 6 : dayOfWeek - 1;

    if (dayIndex >= 0 && dayIndex < 7) {
      if (scan.type === 'file') chartData[dayIndex].files += 1;
      else if (scan.type === 'url') chartData[dayIndex].urls += 1;
      else if (scan.type === 'password') chartData[dayIndex].passwords += 1;
      else if (scan.type === 'email') chartData[dayIndex].emails += 1;
    }
  });

  return chartData;
}

module.exports = router;
