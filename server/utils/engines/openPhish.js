/**
 * OpenPhish community feed: live phishing URLs, one per line, plain text.
 *
 * No key and no signup, which is exactly why it replaced PhishTank here. The
 * list is cached on disk and refreshed every 12 hours; a failed refresh keeps
 * the previous list, and an empty list is reported as empty rather than as
 * "nothing is phishing today".
 */
const fs = require('fs');
const path = require('path');
const axios = require('axios');

const FEED_URL = process.env.OPENPHISH_FEED_URL || 'https://openphish.com/feed.txt';
const CACHE_FILE = process.env.OPENPHISH_CACHE_FILE || path.join(__dirname, '..', '..', '.cache', 'openphish.json');
const REFRESH_MS = Number(process.env.OPENPHISH_REFRESH_MS || 12 * 60 * 60 * 1000);
const TIMEOUT_MS = Number(process.env.OPENPHISH_TIMEOUT_MS || 10000);

let cache = { updatedAt: 0, urls: [], hosts: [], source: 'memory', lastError: null };
let loaded = false;
let refreshing = null;

const hostOf = (url) => {
    try {
        return new URL(url).hostname.toLowerCase();
    } catch (e) {
        return null;
    }
};

function loadFromDisk() {
    if (loaded) return;
    loaded = true;
    try {
        const raw = JSON.parse(fs.readFileSync(CACHE_FILE, 'utf8'));
        if (Array.isArray(raw.urls)) cache = { ...raw, source: 'disk' };
    } catch (e) {
        /* no cache yet: an empty feed is the honest starting state */
    }
}

function saveToDisk() {
    try {
        fs.mkdirSync(path.dirname(CACHE_FILE), { recursive: true });
        fs.writeFileSync(CACHE_FILE, JSON.stringify({ updatedAt: cache.updatedAt, urls: cache.urls, hosts: cache.hosts }));
    } catch (e) {
        /* a cache write failing must not fail a scan */
    }
}

/** Parse the feed: one URL per line, comments and blanks ignored. */
function parseFeed(text) {
    const urls = String(text || '')
        .split(/\r?\n/)
        .map((line) => line.trim())
        .filter((line) => line && !line.startsWith('#') && /^https?:\/\//i.test(line));
    const hosts = [...new Set(urls.map(hostOf).filter(Boolean))];
    return { urls: [...new Set(urls)], hosts };
}

async function refresh() {
    if (refreshing) return refreshing;
    refreshing = (async () => {
        try {
            const res = await axios.get(FEED_URL, {
                timeout: TIMEOUT_MS,
                responseType: 'text',
                headers: { 'User-Agent': 'HawkEye/1.0 (+url scanner)' },
            });
            const parsed = parseFeed(res.data);
            if (parsed.urls.length) {
                cache = { updatedAt: Date.now(), urls: parsed.urls, hosts: parsed.hosts, source: 'feed', lastError: null };
                saveToDisk();
            } else {
                // A 200 with nothing in it is a feed problem, not a clean world.
                cache.lastError = 'the feed answered with no URLs';
            }
            return { ok: parsed.urls.length > 0, count: parsed.urls.length };
        } catch (err) {
            cache.lastError = err.message;
            return { ok: false, reason: 'unreachable', count: cache.urls.length };
        } finally {
            refreshing = null;
        }
    })();
    return refreshing;
}

/** The list, refreshed when stale. Never throws. */
async function getList() {
    loadFromDisk();
    const age = Date.now() - cache.updatedAt;
    if (age > REFRESH_MS) await refresh();
    return {
        ok: cache.urls.length > 0,
        count: cache.urls.length,
        updatedAt: cache.updatedAt ? new Date(cache.updatedAt).toISOString() : null,
        ageMinutes: cache.updatedAt ? Math.round((Date.now() - cache.updatedAt) / 60000) : null,
        stale: !cache.updatedAt || Date.now() - cache.updatedAt > REFRESH_MS,
        source: cache.source,
        lastError: cache.lastError,
    };
}

/**
 * Is this URL on the feed? An exact URL match, or its hostname appearing as a
 * host in the list. Which one matched is reported, because they mean different
 * things: the exact link is known, the host is merely hosting something known.
 */
async function lookup(url) {
    const list = await getList();
    const target = String(url || '');
    const targetHost = hostOf(target);
    let matchType = null;

    if (cache.urls.includes(target)) matchType = 'exact';
    else if (targetHost && cache.hosts.includes(targetHost)) matchType = 'host';

    return {
        ok: list.ok,
        configured: true,
        found: Boolean(matchType),
        matchType,
        count: list.count,
        updatedAt: list.updatedAt,
        stale: list.stale,
        lastError: list.lastError,
        detail: matchType === 'exact'
            ? `the exact URL is on the feed (${list.count} live URLs)`
            : matchType === 'host'
            ? `the host ${targetHost} is on the feed`
            : list.ok
            ? 'not on the feed'
            : 'the feed is empty or unreachable',
    };
}

module.exports = { lookup, getList, refresh, parseFeed, FEED_URL, CACHE_FILE, REFRESH_MS };
