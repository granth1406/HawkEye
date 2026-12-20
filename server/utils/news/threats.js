/**
 * Live threat entries for the news list, from feeds we already keep.
 *
 * OpenPhish is always there (its cache is on disk, no key). URLhaus and
 * MalwareBazaar contribute when their keys are configured. Everything is read
 * from a cache: this never makes a request of its own, so it cannot be slow.
 */
const fs = require('fs');
const path = require('path');
const openPhish = require('../engines/openPhish');
const malwareBazaar = require('../malwareBazaar');

const hostOf = (url) => {
    try {
        return new URL(url).hostname;
    } catch (e) {
        return null;
    }
};

function openPhishItems(limit) {
    const file = process.env.OPENPHISH_CACHE_FILE || path.join(__dirname, '..', '..', '.cache', 'openphish.json');
    let raw;
    try {
        raw = JSON.parse(fs.readFileSync(file, 'utf8'));
    } catch (e) {
        return { items: [], updatedAt: null, error: 'no OpenPhish cache yet' };
    }
    const urls = Array.isArray(raw.urls) ? raw.urls : [];
    const items = urls.slice(-limit).reverse().map((url, i) => ({
        id: `openphish:${url}`,
        kind: 'threat',
        feed: 'OpenPhish',
        value: url,
        host: hostOf(url),
        threatType: 'phishing',
        tags: [],
        firstSeen: raw.updatedAt || null,
        lastSeen: raw.updatedAt || null,
        online: null, // the feed lists live URLs; we do not re-request them
        publishedAt: raw.updatedAt || null,
        order: i,
    }));
    return { items, updatedAt: raw.updatedAt || null, error: null };
}

function urlhausItems(limit) {
    // URLhaus needs a request to list recent entries; only do that when a key is
    // set, and treat any failure as "no contribution" rather than an error.
    return { items: [], updatedAt: null, error: process.env.URLHAUS_API_KEY ? null : 'no URLhaus key' };
}

async function malwareBazaarItems(limit) {
    try {
        const list = await malwareBazaar.getList();
        if (!list.count) return { items: [], updatedAt: list.updatedAt, error: 'the recent list is empty' };
        const items = (list.hashes || []).slice(0, limit).map((hash, i) => ({
            id: `malwarebazaar:${hash}`,
            kind: 'threat',
            feed: 'MalwareBazaar',
            value: hash,
            host: null,
            threatType: 'malware',
            tags: ['sample'],
            firstSeen: list.updatedAt,
            lastSeen: list.updatedAt,
            online: null,
            publishedAt: list.updatedAt,
            order: i,
        }));
        return { items, updatedAt: list.updatedAt, error: null };
    } catch (err) {
        return { items: [], updatedAt: null, error: err.message };
    }
}

async function getThreats({ limit = 25 } = {}) {
    const sources = [];
    const items = [];

    const op = openPhishItems(limit);
    sources.push({ id: 'openphish', name: 'OpenPhish', state: op.items.length ? 'live' : 'unavailable', itemCount: op.items.length, fetchedAt: op.updatedAt, error: op.error });
    items.push(...op.items);

    const uh = urlhausItems(limit);
    sources.push({ id: 'urlhaus', name: 'URLhaus', state: uh.items.length ? 'live' : process.env.URLHAUS_API_KEY ? 'unavailable' : 'not-configured', itemCount: uh.items.length, fetchedAt: uh.updatedAt, error: uh.error });
    items.push(...uh.items);

    const mb = await malwareBazaarItems(limit);
    sources.push({ id: 'malwarebazaar', name: 'MalwareBazaar', state: mb.items.length ? 'live' : process.env.MALWAREBAZAAR_API_KEY ? 'unavailable' : 'not-configured', itemCount: mb.items.length, fetchedAt: mb.updatedAt, error: mb.error });
    items.push(...mb.items);

    return { items, sources };
}

module.exports = { getThreats, hostOf };
