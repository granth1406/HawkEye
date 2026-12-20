/**
 * Security news over RSS.
 *
 * The feed URLs are a fixed allowlist in this file. Nothing here takes a URL
 * from a request, so the news page cannot be pointed at anything else - this is
 * the one place in the app that fetches a URL the user did not supply, and it
 * only ever fetches these four.
 *
 * The parsed result is cached on disk for 10 minutes. A failed refresh keeps the
 * previous copy and says how old it is; a slow feed never blocks the page,
 * because every fetch has its own timeout and the page is answered with whatever
 * is on hand.
 */
const fs = require('fs');
const path = require('path');
const axios = require('axios');

const CACHE_FILE = process.env.NEWS_CACHE_FILE || path.join(__dirname, '..', '..', '.cache', 'news-rss.json');
const CACHE_MS = Number(process.env.NEWS_CACHE_MS || 10 * 60 * 1000);
const TIMEOUT_MS = Number(process.env.NEWS_TIMEOUT_MS || 8000);
const MAX_ITEMS = Number(process.env.NEWS_ITEMS_PER_FEED || 20);

const SOURCES = [
    { id: 'thn', name: 'The Hacker News', url: 'https://feeds.feedburner.com/TheHackersNews' },
    { id: 'bleeping', name: 'BleepingComputer', url: 'https://www.bleepingcomputer.com/feed/' },
    { id: 'krebs', name: 'Krebs on Security', url: 'https://krebsonsecurity.com/feed/' },
    { id: 'sans', name: 'SANS ISC', url: 'https://isc.sans.edu/rssfeed.xml' },
];

const ENTITIES = { amp: '&', lt: '<', gt: '>', quot: '"', apos: "'", nbsp: ' ', '#39': "'", '#8217': '’', '#8216': '‘', '#8220': '“', '#8221': '”', '#8212': '—' };

const decode = (s) => String(s || '').replace(/&(#?\w+);/g, (m, name) => ENTITIES[name] || ENTITIES[name.toLowerCase()] || ' ');

/** HTML to safe text: tags gone, entities decoded, whitespace collapsed. */
function toText(html, limit = 1200) {
    const text = decode(
        String(html || '')
            .replace(/<!\[CDATA\[([\s\S]*?)\]\]>/g, '$1')
            .replace(/<script[\s\S]*?<\/script>/gi, ' ')
            .replace(/<style[\s\S]*?<\/style>/gi, ' ')
            .replace(/<br\s*\/?>/gi, ' ')
            .replace(/<\/p>/gi, ' ')
            .replace(/<[^>]+>/g, ' ')
    )
        .replace(/\s+/g, ' ')
        .trim();
    return text.length > limit ? `${text.slice(0, limit).trim()}…` : text;
}

const tag = (block, name) => {
    const re = new RegExp(`<${name}[^>]*>([\\s\\S]*?)</${name}>`, 'i');
    const m = re.exec(block);
    return m ? m[1] : null;
};

function parseFeed(xml, source) {
    const items = [];
    const blocks = xml.match(/<item[\s>][\s\S]*?<\/item>/gi) || xml.match(/<entry[\s>][\s\S]*?<\/entry>/gi) || [];
    for (const block of blocks.slice(0, MAX_ITEMS)) {
        const title = toText(tag(block, 'title'), 200);
        if (!title) continue;
        const linkRaw = tag(block, 'link');
        const link = toText(linkRaw, 500) || (/<link[^>]*href="([^"]+)"/i.exec(block) || [])[1] || null;
        const published = toText(tag(block, 'pubDate') || tag(block, 'published') || tag(block, 'updated') || tag(block, 'dc:date'), 60);
        // Prefer the publisher's own full content, then the summary.
        const content = tag(block, 'content:encoded');
        const summary = tag(block, 'description') || tag(block, 'summary');
        const body = toText(content || summary || '', 1600);
        items.push({
            id: `${source.id}:${(link || title).slice(0, 120)}`,
            kind: 'headline',
            title,
            url: link,
            source: source.name,
            sourceId: source.id,
            publishedAt: published ? new Date(published).toISOString() : null,
            body,
            hasFullContent: Boolean(content),
        });
    }
    return items;
}

function readCache() {
    try {
        return JSON.parse(fs.readFileSync(CACHE_FILE, 'utf8'));
    } catch (e) {
        return null;
    }
}

function writeCache(data) {
    try {
        fs.mkdirSync(path.dirname(CACHE_FILE), { recursive: true });
        fs.writeFileSync(CACHE_FILE, JSON.stringify(data));
    } catch (e) {
        /* a cache write failing must not break the page */
    }
}

async function fetchSource(source) {
    const res = await axios.get(source.url, {
        timeout: TIMEOUT_MS,
        responseType: 'text',
        headers: { 'User-Agent': 'HawkEye/1.0 (+threat news)', Accept: 'application/rss+xml, application/xml, text/xml, */*' },
        maxRedirects: 2,
    });
    const items = parseFeed(String(res.data || ''), source);
    if (!items.length) throw new Error('no items in the feed');
    return items;
}

/**
 * Every source, with its state. Never throws: a source that fails is reported
 * as unavailable, or as cached with the age of what we last had.
 */
async function getHeadlines({ force = false } = {}) {
    const cached = readCache();
    const fresh = cached && Date.now() - new Date(cached.fetchedAt).getTime() < CACHE_MS;
    if (cached && fresh && !force) {
        return { ...cached, fromCache: true };
    }

    const settled = await Promise.all(
        SOURCES.map(async (source) => {
            try {
                const items = await fetchSource(source);
                return { source, items, ok: true };
            } catch (err) {
                return { source, items: [], ok: false, error: err.message };
            }
        })
    );

    const previous = cached?.sources || [];
    const sources = settled.map(({ source, items, ok, error }) => {
        const before = previous.find((s) => s.id === source.id);
        if (ok) {
            return { id: source.id, name: source.name, url: source.url, state: 'live', itemCount: items.length, fetchedAt: new Date().toISOString(), error: null };
        }
        if (before && before.itemCount) {
            return { ...before, state: 'cached', error };
        }
        return { id: source.id, name: source.name, url: source.url, state: 'unavailable', itemCount: 0, fetchedAt: null, error };
    });

    const items = settled.flatMap(({ source, items: got, ok }) => {
        if (ok) return got;
        // Keep what we had for a source that failed.
        const before = cached?.items || [];
        return before.filter((i) => i.sourceId === source.id);
    });

    const data = { fetchedAt: new Date().toISOString(), sources, items };
    if (items.length) writeCache(data);
    return { ...data, fromCache: false };
}

module.exports = { getHeadlines, parseFeed, toText, SOURCES, CACHE_FILE, CACHE_MS };
