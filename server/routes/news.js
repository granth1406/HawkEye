const express = require('express');
const router = express.Router();
const news = require('../controllers/newsController');
const { verifyToken } = require('../middleware/auth');

router.get('/', verifyToken, news.getNews);

module.exports = router;
