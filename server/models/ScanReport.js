const mongoose = require('mongoose');

const ScanReportSchema = new mongoose.Schema({
    userId: { type: mongoose.Schema.Types.ObjectId, ref: 'User' },
    type: { type: String, enum: ['file', 'url', 'password', 'email'], required: true },
    target: { type: String, required: true },
    hash: { type: String },
    result: { type: Object },
    // Extra per-type data (e.g. breach counts for email checks)
    details: { type: Object },
    verdict: { type: String, enum: ['safe','suspicious','malicious','unknown'], required: true },
    // How long the scan took, wall clock, from the request to the stored report.
    // Optional on purpose: reports written before this was recorded have no
    // value, and the UI shows a dash rather than a number nobody measured.
    durationMs: { type: Number },
    createdAt: { type: Date, default: Date.now }
});

// Every read this collection serves, indexed. Without these, each one was a
// collection scan: the dashboard counted every report ever written, and the
// cache lookup for a repeat file scan walked the whole history too.
//
//   { userId, createdAt }        dashboard totals, the recent-ten list, the chart
//   { userId, type, hash }       the "same bytes, recently" cache lookup
//   { hash, createdAt }          the same lookup when it is not scoped to a user
ScanReportSchema.index({ userId: 1, createdAt: -1 });
ScanReportSchema.index({ userId: 1, type: 1, hash: 1 });
ScanReportSchema.index({ hash: 1, createdAt: -1 });

module.exports = mongoose.model('ScanReport', ScanReportSchema);
