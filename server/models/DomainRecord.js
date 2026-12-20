const mongoose = require('mongoose');

// RDAP answers, cached per registrable domain. Registrations do not change
// hourly, so a month is both cheap and accurate enough.
const DomainRecordSchema = new mongoose.Schema({
    domain: { type: String, required: true, unique: true, index: true },
    ok: { type: Boolean, default: false },
    registeredAt: { type: Date, default: null },
    registrar: { type: String, default: null },
    reason: { type: String, default: null },
    fetchedAt: { type: Date, default: Date.now },
});

module.exports = mongoose.model('DomainRecord', DomainRecordSchema);
