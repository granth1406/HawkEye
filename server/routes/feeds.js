const express = require('express');
const router = express.Router();
const feeds = require('../controllers/feedsController');
const { verifyToken } = require('../middleware/auth');

router.get('/status', verifyToken, feeds.getStatus);
router.get('/lookup', verifyToken, feeds.lookup);

module.exports = router;
