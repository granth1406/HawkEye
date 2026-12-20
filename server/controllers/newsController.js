const { getNews } = require('../utils/news');

/** GET /api/news - the Threat News list. Never fails the page. */
exports.getNews = async (req, res) => {
    try {
        const data = await getNews({ force: req.query.force === 'true' });
        res.json(data);
    } catch (err) {
        console.error('[NEWS] build failed:', err.message);
        res.status(500).json({ error: 'Could not build the news list', code: 'NEWS_FAILED' });
    }
};
