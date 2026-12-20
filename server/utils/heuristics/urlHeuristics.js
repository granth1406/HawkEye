/**
 * Local URL heuristics. Same contract as the file side: a score, a band, and the
 * reasons. No network calls - this has to work when every API is down.
 */
const config = require('./config');
const { finalise } = require('./fileHeuristics');

const U = config.url;
const W = U.weights;

const signal = (id, weight, label, detail) => ({ id, weight, label, detail });

const IPV4 = /^(\d{1,3}\.){3}\d{1,3}$/;
const CYRILLIC = /[\u0400-\u04ff]/;
const GREEK = /[\u0370-\u03ff]/;
const LATIN = /[a-z]/i;

function entropy(text) {
    if (!text) return 0;
    const counts = new Map();
    for (const ch of text) counts.set(ch, (counts.get(ch) || 0) + 1);
    let h = 0;
    for (const n of counts.values()) {
        const p = n / text.length;
        h -= p * Math.log2(p);
    }
    return h;
}

function levenshtein(a, b) {
    const m = a.length;
    const n = b.length;
    if (!m || !n) return Math.max(m, n);
    let prev = Array.from({ length: n + 1 }, (_, i) => i);
    for (let i = 1; i <= m; i += 1) {
        const row = [i];
        for (let j = 1; j <= n; j += 1) {
            row[j] = Math.min(prev[j] + 1, row[j - 1] + 1, prev[j - 1] + (a[i - 1] === b[j - 1] ? 0 : 1));
        }
        prev = row;
    }
    return prev[n];
}

function analyzeUrl(rawUrl) {
    const signals = [];
    const meta = {};
    let parsed;
    try {
        parsed = new URL(rawUrl);
    } catch (e) {
        return finalise([], { url: rawUrl, error: 'unparseable' }, 'url');
    }

    const host = parsed.hostname.toLowerCase();
    const labels = host.split('.');
    const registrable = labels.slice(-2).join('.');
    const path = parsed.pathname || '';
    meta.url = rawUrl;
    meta.host = host;
    meta.registrable = registrable;
    meta.pathLength = path.length;

    // --- host shape
    if (IPV4.test(host) || host.includes(':')) {
        signals.push(signal('raw_ip_host', W.raw_ip_host, 'Raw IP address as the host',
            `The link points at ${host} rather than a domain name - legitimate services almost never do this.`));
    }
    if (parsed.username || parsed.password) {
        signals.push(signal('credentials_in_url', W.credentials_in_url, 'Username or password in the URL',
            'The URL carries credentials before the host, a trick to make the real destination look like the text before the @.'));
    } else if (/^[^/]*@[^/]+\.[^/]+/.test(rawUrl.replace(/^[a-z]+:\/\//i, ''))) {
        signals.push(signal('at_before_host', W.at_before_host, '@ before the real host',
            'Everything before the @ is decoration; the browser only reads what comes after it.'));
    }
    if (parsed.port && !['80', '443', ''].includes(parsed.port)) {
        signals.push(signal('nonstandard_port', W.nonstandard_port, `Non-standard port ${parsed.port}`,
            'Traffic to an unusual port usually means a self-hosted kit rather than a normal web service.'));
    }

    // --- lookalikes
    if (host.includes('xn--')) {
        signals.push(signal('punycode', W.punycode, 'Punycode domain',
            `The host contains punycode (${host}) - how a domain that looks like a familiar brand is really spelled.`));
    }
    const mixed = (CYRILLIC.test(host) || GREEK.test(host)) && LATIN.test(host);
    if (mixed) {
        signals.push(signal('mixed_script', W.mixed_script, 'Mixed alphabets in the domain',
            'The host mixes Latin with Cyrillic or Greek characters, the classic homograph trick.'));
    }
    for (const brand of U.brands) {
        if (!host.includes(brand)) continue;
        const own = host === `${brand}.com` || host.endsWith(`.${brand}.com`) || host === `${brand}.in` || host.endsWith(`.${brand}.in`);
        const label = labels[labels.length - 2] || '';
        const typo = levenshtein(label, brand) === 1 && label !== brand;
        if (!own) {
            signals.push(signal('brand_lookalike', W.brand_lookalike, `Imitates ${brand}`,
                `The host mentions ${brand} but is ${registrable}, not ${brand}'s own domain${typo ? ' (one letter away from it)' : ''}.`));
            break;
        }
    }

    // A label one keystroke away from a brand ("paypa1", "amaz0n") is the same
    // trick spelled differently, so it gets the same treatment.
    if (!signals.some((s) => s.id === 'brand_lookalike')) {
        const candidates = labels
            .slice(0, -1)
            .flatMap((l) => l.split('-'))
            .filter((l) => l.length >= 4);
        outer: for (const label of candidates) {
            for (const brand of U.brands) {
                if (Math.abs(label.length - brand.length) > 1) continue;
                if (label !== brand && levenshtein(label, brand) === 1) {
                    signals.push(signal('brand_lookalike', W.brand_lookalike, `Looks like ${brand}`,
                        `"${label}" is one character away from ${brand}, and the domain is ${registrable} rather than ${brand}'s own.`));
                    break outer;
                }
            }
        }
    }

    // --- structure
    if (labels.length > U.maxSubdomains + 1) {
        signals.push(signal('many_subdomains', W.many_subdomains, `${labels.length - 2} subdomains`,
            'Long chains of subdomains are used to push the real domain out of sight on a phone.'));
    }
    if (path.length > U.maxPathLength) {
        signals.push(signal('long_path', W.long_path, 'Very long path',
            `${path.length} characters of path - long paths hide the file name and the real target.`));
    }
    const pathEntropy = entropy(path.replace(/[/._-]/g, ''));
    meta.pathEntropy = Number(pathEntropy.toFixed(2));
    if (path.length > 24 && pathEntropy > U.pathEntropy) {
        signals.push(signal('high_entropy_path', W.high_entropy_path, 'Random-looking path',
            `Path entropy ${meta.pathEntropy} suggests a generated identifier rather than a real page.`));
    }
    if (U.shorteners.includes(registrable)) {
        signals.push(signal('shortener', W.shortener, 'Link shortener',
            `${registrable} hides the destination; the real target is only visible after the redirect.`));
    }
    const search = parsed.search || '';
    if (/[?&][^=&#]+=[0-9a-f]{16,}(?:&|$)/i.test(search)) {
        signals.push(signal('hex_param', W.hex_param, 'Hex-encoded parameter',
            'A query parameter is a long hex string, typical of a tracking or payload parameter.'));
    }
    if (/[?&][^=&#]+=[A-Za-z0-9+/]{40,}={0,2}(?:&|$)/.test(search)) {
        signals.push(signal('base64_param', W.base64_param, 'Base64 parameter',
            'A query parameter looks base64-encoded, which is how redirect targets and payloads are hidden.'));
    }
    if (/\.(pdf|docx?|xlsx?|jpg|jpeg|png|txt|zip)\.(exe|scr|bat|cmd|js|vbs|hta|lnk|ps1)$/i.test(path)) {
        signals.push(signal('double_extension_path', W.double_extension_path, 'Double extension in the path',
            'The file name ends in a document extension followed by an executable one.'));
    }
    if (parsed.protocol === 'http:') {
        signals.push(signal('plain_http', W.plain_http, 'No TLS',
            'The link is plain http, so the page can be modified in transit.'));
    }

    return finalise(signals, meta, 'url');
}

module.exports = { analyzeUrl };
