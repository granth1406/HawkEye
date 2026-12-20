// server/routes/settings.js
//
// Account settings: the per-account API keys that override the server's env
// values, and the account facts the page shows. Every route needs a session.
// No route here returns a key value.
const express = require('express');
const router = express.Router();
const settings = require('../controllers/settingsController');
const { verifyToken } = require('../middleware/auth');
const { settingsLimiter } = require('../middleware/rateLimits');

router.get('/', verifyToken, settings.getSettings);

router.get('/keys', verifyToken, settings.listKeys);
// Writes are limited like the other secret-handling endpoints: a session is
// required, but a saved key is a credential and should not be settable in a loop.
router.put('/keys/:provider', verifyToken, settingsLimiter, settings.putKey);
router.delete('/keys/:provider', verifyToken, settingsLimiter, settings.deleteKey);

module.exports = router;
