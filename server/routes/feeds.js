const express = require('express');
const router = express.Router();
const feeds = require('../controllers/feedsController');
const { verifyToken } = require('../middleware/auth');
const { withUserKeys } = require('../utils/userKeys');

// Both read the feed keys, so both run inside this account's keys: a saved
// Auth-Key or AbuseIPDB key is what the lookup uses, and the status line says
// which feeds are configured for this account.
router.get('/status', verifyToken, withUserKeys, feeds.getStatus);
router.get('/lookup', verifyToken, withUserKeys, feeds.lookup);

module.exports = router;
