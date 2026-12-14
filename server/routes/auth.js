// server/routes/auth.js
const express = require('express');
const router = express.Router();
const authController = require('../controllers/authController');
const emailController = require('../controllers/emailController');
const mongoose = require('mongoose');
const ScanReport = require('../models/ScanReport');
const { verifyToken } = require('../middleware/auth');

router.post('/register', authController.register);
router.post('/login', authController.login);
router.post('/google', authController.googleAuth);
router.post('/check-email-breach', verifyToken, emailController.checkEmailBreach);
router.get('/email-history', verifyToken, emailController.getEmailCheckHistory);

const TYPE_LABELS = {
  file: 'File',
  url: 'URL',
  password: 'Password',
  email: 'Email'
};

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
    const emailCheck = scans.filter(s => s.type === 'email').length;

    const threatsDetected = scans.filter(s => s.verdict === 'malicious' || s.verdict === 'suspicious').length;
    const cleanScans = scans.filter(s => s.verdict === 'safe' || s.verdict === 'unknown').length;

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
        status: s.verdict === 'safe' ? 'Clean' : s.verdict === 'unknown' ? 'Safe' : s.verdict === 'malicious' ? 'Malicious' : 'Suspicious',
        threats: s.verdict === 'malicious' ? 3 : s.verdict === 'suspicious' ? 1 : 0,
        time: timeDisplay
      };
    }).slice(-10).reverse();

    res.json({
      filesScanned: fileScan,
      urlsScanned: urlScan,
      passwordsChecked: passwordCheck,
      emailsChecked: emailCheck,
      threatsDetected,
      cleanScans,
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
