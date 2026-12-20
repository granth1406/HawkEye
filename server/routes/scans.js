// server/routes/scans.js
//
// Read-only access to the signed-in user's own scan reports: the history table
// and the per-scan report page. Nothing here writes, so the scanner's own
// behaviour is unchanged.
//
// Both endpoints are scoped by userId in the query, not filtered after the
// fact: another account's report is not "found and then rejected", it is never
// loaded.

const express = require('express');
const mongoose = require('mongoose');
const ScanReport = require('../models/ScanReport');
const { verifyToken } = require('../middleware/auth');
const { summarise } = require('../utils/scanSummary');

const router = express.Router();

const MAX_LIMIT = 100;
const DEFAULT_LIMIT = 25;

const TYPES = ['file', 'url', 'password', 'email'];
const VERDICTS = ['safe', 'suspicious', 'malicious', 'unknown'];

// Sorting is limited to stored fields, so the database does the ordering and a
// page is never sorted differently from the page before it. Derived numbers
// (engines hit, threats) are not sortable here for exactly that reason.
const SORTS = {
  createdAt: 'createdAt',
  type: 'type',
  target: 'target',
  verdict: 'verdict',
  durationMs: 'durationMs',
};

const escapeRegex = (value) => value.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');

function parseQuery(query) {
  const limit = Math.min(MAX_LIMIT, Math.max(1, Number(query.limit) || DEFAULT_LIMIT));
  const offset = Math.max(0, Number(query.offset) || 0);
  const sort = SORTS[query.sort] || 'createdAt';
  const dir = String(query.dir || '').toLowerCase() === 'asc' ? 1 : -1;

  const filter = {};
  if (TYPES.includes(query.type)) filter.type = query.type;
  if (VERDICTS.includes(query.verdict)) filter.verdict = query.verdict;
  const q = typeof query.q === 'string' ? query.q.trim() : '';
  if (q) filter.target = { $regex: escapeRegex(q.slice(0, 120)), $options: 'i' };

  return { limit, offset, sort, dir, filter, q };
}

/** GET /api/scans - the history table, one page at a time. */
router.get('/', verifyToken, async (req, res) => {
  try {
    if (!mongoose.Types.ObjectId.isValid(req.userId)) {
      return res.status(400).json({ error: 'Invalid user id in token' });
    }
    const userId = new mongoose.Types.ObjectId(req.userId);
    const { limit, offset, sort, dir, filter, q } = parseQuery(req.query);
    const scoped = { ...filter, userId };

    const [rows, total] = await Promise.all([
      ScanReport.find(scoped)
        .sort({ [sort]: dir, _id: dir })
        .skip(offset)
        .limit(limit)
        .select('type target verdict result details hash durationMs createdAt')
        .lean(),
      ScanReport.countDocuments(scoped),
    ]);

    res.json({
      scans: rows.map(summarise),
      total,
      limit,
      offset,
      hasMore: offset + rows.length < total,
      query: { q, type: filter.type || null, verdict: filter.verdict || null, sort, dir: dir === 1 ? 'asc' : 'desc' },
    });
  } catch (err) {
    console.error('[SCANS] List error:', err.message);
    res.status(500).json({ error: 'Could not read the scan history' });
  }
});

/** One report, whole: the row the table shows plus everything the report page
 *  and the console panel need. Same shape from both read endpoints. */
function fullReport(doc) {
  return {
    ...summarise(doc),
    hash: doc.hash || null,
    result: doc.result || null,
    details: doc.details || null,
  };
}

/** GET /api/scans/latest - the newest report on this account, whole.
 *
 *  The console opens on the last scan instead of an empty panel, so it asks for
 *  the newest one directly. Declared before /:id on purpose: "latest" is not an
 *  id, and Express matches in order. No report is `{ scan: null }` and not a
 *  404 - an account that has never scanned has not made a mistake. */
router.get('/latest', verifyToken, async (req, res) => {
  try {
    if (!mongoose.Types.ObjectId.isValid(req.userId)) {
      return res.status(400).json({ error: 'Invalid user id in token' });
    }
    const doc = await ScanReport.findOne({ userId: new mongoose.Types.ObjectId(req.userId) })
      .sort({ createdAt: -1, _id: -1 })
      .lean();

    res.json({ scan: doc ? fullReport(doc) : null });
  } catch (err) {
    console.error('[SCANS] Latest error:', err.message);
    res.status(500).json({ error: 'Could not read the latest scan' });
  }
});

/** GET /api/scans/:id - one report, whole. */
router.get('/:id', verifyToken, async (req, res) => {
  try {
    if (!mongoose.Types.ObjectId.isValid(req.params.id)) {
      return res.status(400).json({ error: 'That is not a scan id', code: 'BAD_SCAN_ID' });
    }
    if (!mongoose.Types.ObjectId.isValid(req.userId)) {
      return res.status(400).json({ error: 'Invalid user id in token' });
    }

    const doc = await ScanReport.findOne({
      _id: req.params.id,
      userId: new mongoose.Types.ObjectId(req.userId),
    }).lean();

    // One answer for "not yours" and "not there": an id probe should not tell
    // anyone whether a report exists on another account.
    if (!doc) return res.status(404).json({ error: 'Scan not found', code: 'SCAN_NOT_FOUND' });

    res.json(fullReport(doc));
  } catch (err) {
    console.error('[SCANS] Detail error:', err.message);
    res.status(500).json({ error: 'Could not read that scan' });
  }
});

module.exports = router;
