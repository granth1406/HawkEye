const mongoose = require('mongoose');

/**
 * A feed lookup is not a scan: it checks a hash, host or IP against the threat
 * feeds and returns per-feed rows. Keeping it in its own collection means it no
 * longer appears in scan history as a fake "Not checked" scan, and one user's
 * lookup can never be read as another user's activity.
 */
const FeedLookupSchema = new mongoose.Schema({
  userId: { type: mongoose.Schema.Types.ObjectId, ref: 'User', required: true },
  at: { type: Date, default: Date.now },
  kind: { type: String }, // hash | url | domain | ip
  value: { type: String },
  hits: { type: Number, default: 0 },
  checked: { type: Number, default: 0 },
});

FeedLookupSchema.index({ userId: 1, at: -1 });

module.exports = mongoose.model('FeedLookup', FeedLookupSchema);
