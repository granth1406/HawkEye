/**
 * Domain age from RDAP - the modern WHOIS, free, no key.
 *
 * A domain registered last week that asks for a login is the strongest single
 * phishing signal there is, and it is one HTTP call. Results are cached per
 * registrable domain for 30 days; a slow or missing registry never blocks a
 * scan, it just means the verdict is missing that piece.
 */
const axios = require('axios');
const DomainRecord = require('../../models/DomainRecord');

const BASE = process.env.RDAP_BASE || 'https://rdap.org/domain';

// The bootstrap redirector (rdap.org) occasionally answers with an HTML
// interstitial instead of RDAP JSON, and some networks block it. These are the
// registries' own endpoints, tried in order when the primary does not answer.
const FALLBACK_BASES = {
    com: 'https://rdap.verisign.com/com/v1/domain',
    net: 'https://rdap.verisign.com/net/v1/domain',
    org: 'https://rdap.publicinterestregistry.org/rdap/domain',
    io: 'https://rdap.identitydigital.services/rdap/domain',
    dev: 'https://www.registry.google/rdap/domain',
    app: 'https://www.registry.google/rdap/domain',
    co: 'https://rdap.nic.co/domain',
    in: 'https://rdap.registry.in/rdap/domain',
};

function looksLikeRdap(data) {
    return Boolean(data && typeof data === 'object' && (Array.isArray(data.events) || data.objectClassName === 'domain' || data.ldhName));
}

async function fetchRdap(base, domain) {
    const res = await axios.get(`${base}/${encodeURIComponent(domain)}`, {
        timeout: TIMEOUT_MS,
        headers: { Accept: 'application/rdap+json' },
        maxRedirects: 3,
    });
    if (!looksLikeRdap(res.data)) throw Object.assign(new Error('not an RDAP answer'), { code: 'NOT_RDAP' });
    return res.data;
}
const CACHE_DAYS = Number(process.env.RDAP_CACHE_DAYS || 30);
const TIMEOUT_MS = Number(process.env.RDAP_TIMEOUT_MS || 5000);

/** The registrable part: the last two labels, or three for known two-part TLDs. */
function registrableDomain(host) {
    if (!host) return null;
    const labels = String(host).toLowerCase().replace(/\.$/, '').split('.');
    if (labels.length < 2) return null;
    const twoPartTlds = ['co.uk', 'org.uk', 'ac.uk', 'co.in', 'net.in', 'org.in', 'com.au', 'co.jp', 'com.br'];
    const lastTwo = labels.slice(-2).join('.');
    return twoPartTlds.includes(lastTwo) ? labels.slice(-3).join('.') : lastTwo;
}

function ageDays(registeredAt) {
    if (!registeredAt) return null;
    return Math.floor((Date.now() - new Date(registeredAt).getTime()) / 86400000);
}

function pickEvent(events, action) {
    const hit = (events || []).find((e) => (e.eventAction || '').toLowerCase() === action);
    return hit ? hit.eventDate : null;
}

async function lookupDomain(domain) {
    if (!domain) return { ok: false, reason: 'no_domain' };

    const fresh = await DomainRecord.findOne({
        domain,
        fetchedAt: { $gte: new Date(Date.now() - CACHE_DAYS * 86400000) },
    });
    if (fresh) {
        return {
            ok: fresh.ok,
            cached: true,
            domain,
            registeredAt: fresh.registeredAt,
            registrar: fresh.registrar,
            ageDays: ageDays(fresh.registeredAt),
            reason: fresh.reason || null,
        };
    }

    let result;
    const tld = domain.split('.').pop();
    const bases = [BASE, FALLBACK_BASES[tld]].filter(Boolean);
    let lastErr = null;
    for (const base of bases) {
        try {
            const data = await fetchRdap(base, domain);
            const registeredAt = pickEvent(data.events, 'registration');
            const registrarEntity = (data.entities || []).find((e) => (e.roles || []).includes('registrar'));
            const registrar = registrarEntity?.vcardArray?.[1]?.find((v) => v[0] === 'fn')?.[3] || null;
            result = { ok: true, domain, registeredAt, registrar };
            break;
        } catch (err) {
            lastErr = err;
        }
    }

    if (!result) {
        const status = lastErr?.response?.status;
        result = {
            ok: false,
            domain,
            reason: status === 404 ? 'not_found' : lastErr?.code === 'ECONNABORTED' ? 'timeout' : 'unreachable',
            message: lastErr?.message,
        };
    }

    try {
        await DomainRecord.updateOne({ domain }, { $set: { ...result, fetchedAt: new Date() } }, { upsert: true });
    } catch (e) {
        // A cache write failing must not fail the scan.
    }

    return { ...result, cached: false, ageDays: ageDays(result.registeredAt) };
}

module.exports = { lookupDomain, registrableDomain, ageDays };
