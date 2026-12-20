const mongoose = require('mongoose');

/**
 * One row per user per UTC day, holding how much of today's allowance is spent.
 *
 * It exists so the per-user quota is a single indexed upsert instead of a count
 * over the whole scan history: one account scanning in a loop must not be able
 * to read every report it ever made just to be told "no".
 */
const UsageCounterSchema = new mongoose.Schema({
  userId: { type: mongoose.Schema.Types.ObjectId, ref: 'User', required: true },
  day: { type: String, required: true }, // YYYY-MM-DD, UTC
  scans: { type: Number, default: 0 },
  uploads: { type: Number, default: 0 },
  uploadBytes: { type: Number, default: 0 },
});

UsageCounterSchema.index({ userId: 1, day: 1 }, { unique: true });

module.exports = mongoose.model('UsageCounter', UsageCounterSchema);
