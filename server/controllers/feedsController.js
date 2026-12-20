const feeds = require('../utils/engines/threatFeeds');
const ScanReport = require('../models/ScanReport');

/** Which feeds exist and which have a key. Never calls out. */
exports.getStatus = async (req, res) => {
    const list = await feeds.status();
    const last = await ScanReport.findOne({ 'details.feedLookup': { $exists: true } }).sort({ createdAt: -1 }).lean().catch(() => null);
    res.json({
        feeds: list,
        configured: list.filter((f) => f.configured).length,
        total: list.length,
        lastLookupAt: last?.details?.feedLookup?.at || null,
    });
};

// A host: at least two labels, each one valid, no scheme and no path.
const HOST_RE = /^(?=.{1,253}$)([a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$/i;
const IPV4_RE = /^(\d{1,3}\.){3}\d{1,3}$/;

/**
 * Work out what was typed. A host with a path ("facebook.com/login") is a URL
 * that is missing its scheme, so the scheme is added after the host is checked -
 * the host itself is never guessed at, and no TLD is ever appended.
 */
function classify(raw) {
    const v = String(raw || '').trim();
    if (!v) {
        return { error: 'Type a hash, URL, IP address or domain.', code: 'FEED_VALUE_REQUIRED' };
    }

    if (/^[0-9a-f]{32,64}$/i.test(v)) return { kind: 'hash', value: v.toLowerCase() };
    if (IPV4_RE.test(v) && v.split('.').every((part) => Number(part) <= 255)) return { kind: 'ip', value: v };
    if (/^https?:\/\//i.test(v)) return { kind: 'url', value: v };

    // No scheme: the host is everything up to the first path, query or fragment.
    const match = /^([^/?#\s]+)([/?#].*)?$/.exec(v);
    const host = match ? match[1] : v;
    const rest = (match && match[2]) || '';

    // Whitespace or other junk is not a name missing its TLD.
    if (/\s/.test(host)) {
        return {
            error: 'That does not look like a host. Use a domain like example.com, a full URL, an IP address or a file hash.',
            code: 'FEED_VALUE_INVALID',
        };
    }

    if (!host.includes('.')) {
        return {
            error: 'Add the .com - this box checks full hosts, not names.',
            code: 'FEED_HOST_INCOMPLETE',
        };
    }
    if (!HOST_RE.test(host)) {
        return {
            error: 'That does not look like a host. Use a domain like example.com, a full URL, an IP address or a file hash.',
            code: 'FEED_VALUE_INVALID',
        };
    }

    // A bare host is a domain lookup; a host with a path is a URL.
    return rest ? { kind: 'url', value: `https://${host}${rest}` } : { kind: 'domain', value: host.toLowerCase() };
}

/** Look one value up across every configured feed. */
exports.lookup = async (req, res) => {
    const typed = String(req.query.q || '').trim();
    const classified = req.query.kind
        ? { kind: req.query.kind, value: typed }
        : classify(typed);

    if (classified.error) {
        return res.status(400).json({ error: classified.error, code: classified.code });
    }

    const { kind, value } = classified;
    const result = await feeds.checkAll(kind, value);
    await ScanReport.create({
        userId: req.userId,
        type: 'url',
        target: value,
        verdict: 'unknown',
        details: { feedLookup: { at: new Date(), kind, value, hits: result.hits.length, checked: result.checked } },
    }).catch(() => {});

    res.json({ value, kind, ...result });
};
