/**
 * Fetching a user-supplied URL, safely.
 *
 * A URL scanner that follows redirects is a server-side request forgery engine
 * unless it is careful: "http://169.254.169.254/latest/meta-data/" or a redirect
 * into 127.0.0.1 turns the scanner into a proxy for the host's own network. So
 * every hop is checked before it is requested:
 *
 *   - http and https only, on ports 80 and 443 only
 *   - no credentials in the URL
 *   - the hostname is resolved first and every resolved address must be public
 *     (no private, loopback, link-local, CGNAT or cloud-metadata ranges)
 *   - the request is pinned to that resolved address, so a DNS answer cannot
 *     change between the check and the connection
 *   - redirects are followed by hand, so a 302 into a blocked address is a
 *     recorded refusal, never a request
 *   - 10 hops, 8 seconds per hop, and only the response summary is returned
 */
const dns = require('dns').promises;
const http = require('http');
const https = require('https');
const net = require('net');

const MAX_HOPS = 10;
const TIMEOUT_MS = Number(process.env.SAFE_FETCH_TIMEOUT_MS || 8000);
const MAX_HEADER_BYTES = 16 * 1024;
const ALLOWED_PORTS = new Set([80, 443]);

/** Ranges that must never be fetched. IPv4 and IPv6. */
const BLOCKED_V4 = [
    ['0.0.0.0', 8], ['10.0.0.0', 8], ['100.64.0.0', 10], ['127.0.0.0', 8],
    ['169.254.0.0', 16], ['172.16.0.0', 12], ['192.0.0.0', 24], ['192.0.2.0', 24],
    ['192.168.0.0', 16], ['198.18.0.0', 15], ['198.51.100.0', 24], ['203.0.113.0', 24],
    ['224.0.0.0', 4], ['240.0.0.0', 4],
];

const ipToInt = (ip) => ip.split('.').reduce((acc, part) => (acc << 8) + Number(part), 0) >>> 0;

const inV4Range = (ip, base, bits) => {
    const mask = bits === 0 ? 0 : (0xffffffff << (32 - bits)) >>> 0;
    return (ipToInt(ip) & mask) === (ipToInt(base) & mask);
};

function blockedReason(ip) {
    const family = net.isIP(ip);
    if (family === 4) {
        if (ip === '169.254.169.254') return 'cloud metadata address';
        for (const [base, bits] of BLOCKED_V4) {
            if (inV4Range(ip, base, bits)) return `private or reserved range ${base}/${bits}`;
        }
        return null;
    }
    if (family === 6) {
        const lower = ip.toLowerCase();
        if (lower === '::' || lower === '::1') return 'loopback address';
        if (lower.startsWith('fe80')) return 'link-local address';
        if (/^f[cd]/.test(lower)) return 'private address';
        if (lower.startsWith('::ffff:')) return blockedReason(lower.slice(7)) || 'IPv4-mapped address';
        if (lower.startsWith('ff')) return 'multicast address';
        return null;
    }
    return 'not an IP address';
}

/**
 * Validate a URL before it is requested. Returns the parsed URL, its hostname
 * and the addresses it resolves to, or throws with a readable reason.
 */
async function inspect(urlString) {
    let parsed;
    try {
        parsed = new URL(String(urlString));
    } catch (e) {
        const err = new Error('That is not a URL');
        err.code = 'BAD_URL';
        throw err;
    }

    if (!/^https?:$/.test(parsed.protocol)) {
        const err = new Error(`Scheme ${parsed.protocol} is not allowed`);
        err.code = 'BAD_SCHEME';
        throw err;
    }
    if (parsed.username || parsed.password) {
        const err = new Error('URLs with credentials are not allowed');
        err.code = 'CREDENTIALS';
        throw err;
    }
    const port = Number(parsed.port || (parsed.protocol === 'https:' ? 443 : 80));
    if (!ALLOWED_PORTS.has(port)) {
        const err = new Error(`Port ${port} is not allowed`);
        err.code = 'BAD_PORT';
        throw err;
    }

    const hostname = parsed.hostname.replace(/^\[|\]$/g, '');
    let addresses;
    if (net.isIP(hostname)) {
        addresses = [{ address: hostname, family: net.isIP(hostname) }];
    } else {
        try {
            addresses = await dns.lookup(hostname, { all: true, verbatim: true });
        } catch (e) {
            const err = new Error(`Could not resolve ${hostname}`);
            err.code = 'DNS';
            throw err;
        }
    }

    for (const entry of addresses) {
        const reason = blockedReason(entry.address);
        if (reason) {
            const err = new Error(`${hostname} resolves to ${entry.address} (${reason})`);
            err.code = 'BLOCKED_ADDRESS';
            err.address = entry.address;
            err.reason = reason;
            throw err;
        }
    }

    return { url: parsed, hostname, addresses };
}

/** One request, headers only. The body is never read or stored. */
function requestOnce(parsed, addresses) {
    return new Promise((resolve, reject) => {
        const isHttps = parsed.protocol === 'https:';
        const lib = isHttps ? https : http;
        const pinned = addresses[0];

        const req = lib.request(
            {
                protocol: parsed.protocol,
                hostname: parsed.hostname,
                port: parsed.port || (isHttps ? 443 : 80),
                path: `${parsed.pathname}${parsed.search}`,
                method: 'GET',
                headers: { 'User-Agent': 'HawkEye/1.0 (+url scanner)', Accept: 'text/html,*/*' },
                timeout: TIMEOUT_MS,
                // Pin the connection to the address that was checked. Node asks
                // with { all: true } when it is racing families, and then wants
                // an array back rather than (address, family).
                lookup: (host, opts, cb) => {
                    if (opts && opts.all) return cb(null, [{ address: pinned.address, family: pinned.family }]);
                    return cb(null, pinned.address, pinned.family);
                },
                servername: net.isIP(parsed.hostname) ? undefined : parsed.hostname,
            },
            (res) => {
                // Only the status line and headers are wanted.
                res.destroy();
                resolve({
                    status: res.statusCode,
                    location: res.headers.location || null,
                    contentType: res.headers['content-type'] || null,
                });
            }
        );
        req.setTimeout(TIMEOUT_MS, () => {
            req.destroy(new Error('timed out'));
        });
        req.on('error', reject);
        req.end();
    });
}

/**
 * Follow a URL's redirect chain. Returns the hops, whether it was truncated,
 * and a block record when a hop was refused.
 */
async function resolveChain(startUrl, { maxHops = MAX_HOPS, requestFn = requestOnce } = {}) {
    const hops = [];
    let current = String(startUrl);
    let blocked = null;

    for (let i = 0; i < maxHops; i += 1) {
        let inspected;
        try {
            inspected = await inspect(current);
        } catch (err) {
            blocked = { url: current, code: err.code, reason: err.message, hop: i };
            hops.push({ url: current, status: null, blocked: err.code, reason: err.message });
            break;
        }

        let res;
        try {
            res = await requestFn(inspected.url, inspected.addresses);
        } catch (err) {
            hops.push({ url: current, status: null, error: err.message });
            break;
        }

        hops.push({ url: current, status: res.status, contentType: res.contentType });

        if (!res.location || ![301, 302, 303, 307, 308].includes(res.status)) break;

        let next;
        try {
            next = new URL(res.location, current).toString();
        } catch (e) {
            hops[hops.length - 1].error = 'unreadable redirect target';
            break;
        }
        // The next hop is inspected at the top of the loop; a redirect into a
        // blocked address stops here and is recorded as blocked.
        current = next;
        if (i === maxHops - 1) {
            hops[hops.length - 1].truncated = true;
        }
    }

    return {
        start: startUrl,
        final: hops.length ? hops[hops.length - 1].url : startUrl,
        hops,
        blocked,
        hopCount: hops.length,
        truncated: hops.some((h) => h.truncated),
    };
}

module.exports = { resolveChain, inspect, blockedReason, MAX_HOPS, TIMEOUT_MS };
