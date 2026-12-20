/**
 * Free threat-intel feeds.
 *
 * Every source is optional. Unconfigured, unreachable or rate limited, it
 * reports that and the scan carries on - the same contract VirusTotal has had
 * all along. Nothing here throws into a caller.
 */
const axios = require('axios');
const openPhish = require('./openPhish');
const userKeys = require('../userKeys');

// The Auth-Key and the AbuseIPDB key are read per request, not at load: a signed
// in account may have set its own, and utils/userKeys hands back the env value
// when it has not. A background refresh (the news cache) has no account in
// scope, so it keeps using the server key.
const feedKey = (provider) => userKeys.currentKey(provider);

const TIMEOUT_MS = Number(process.env.FEED_TIMEOUT_MS || 8000);

// Base URLs are overridable so a mirror or a proxy can be used, and so the
// test harness can answer instead of the real service.
const BASE = {
    urlhaus: process.env.URLHAUS_API_BASE || 'https://urlhaus-api.abuse.ch/v1',
    malwarebazaar: process.env.MALWAREBAZAAR_API_BASE || 'https://mb-api.abuse.ch/v1',
    abuseipdb: process.env.ABUSEIPDB_API_BASE || 'https://api.abuseipdb.com/api/v2',
};

const FEEDS = {
    urlhaus: {
        name: 'URLhaus',
        keyEnv: 'URLHAUS_API_KEY',
        kinds: ['url', 'domain', 'hash'],
        configured: () => true, // usable without a key, a key raises the limits
        async lookup(kind, value) {
            const endpoint = kind === 'hash' ? 'payload' : kind === 'domain' ? 'host' : 'url';
            const field = kind === 'hash' ? 'sha256_hash' : kind === 'domain' ? 'host' : 'url';
            const res = await axios.post(`${BASE.urlhaus}/${endpoint}/`, new URLSearchParams({ [field]: value }).toString(), {
                timeout: TIMEOUT_MS,
                headers: { 'Content-Type': 'application/x-www-form-urlencoded', ...(feedKey('threatFeeds') ? { 'Auth-Key': feedKey('threatFeeds') } : {}) },
            });
            const data = res.data || {};
            const found = data.query_status === 'ok' || Boolean(data.urlhaus_reference);
            return {
                ok: true,
                found,
                detail: found ? `${data.urls?.length || 1} record(s)${data.threat ? `, ${data.threat}` : ''}` : 'no record',
                raw: found ? { threat: data.threat, tags: data.tags, reference: data.urlhaus_reference } : null,
            };
        },
    },
    malwarebazaar: {
        name: 'MalwareBazaar',
        keyEnv: 'MALWAREBAZAAR_API_KEY',
        kinds: ['hash'],
        configured: () => true,
        async lookup(kind, value) {
            const res = await axios.post(`${BASE.malwarebazaar}/`, new URLSearchParams({ query: 'get_info', hash: value }).toString(), {
                timeout: TIMEOUT_MS,
                headers: { 'Content-Type': 'application/x-www-form-urlencoded', ...(feedKey('threatFeeds') ? { 'Auth-Key': feedKey('threatFeeds') } : {}) },
            });
            const data = res.data || {};
            const found = data.query_status === 'ok' && Array.isArray(data.data) && data.data.length > 0;
            const first = found ? data.data[0] : null;
            return {
                ok: true,
                found,
                detail: found ? `${first.signature || 'known sample'}${first.file_type ? `, ${first.file_type}` : ''}` : 'no record',
                raw: first ? { signature: first.signature, first_seen: first.first_seen, tags: first.tags } : null,
            };
        },
    },
    openphish: {
        name: 'OpenPhish',
        keyEnv: null, // no key, no signup: the community feed is public
        kinds: ['url'],
        configured: () => true,
        async lookup(kind, value) {
            const result = await openPhish.lookup(value);
            return {
                ok: result.ok,
                found: result.found,
                detail: result.detail,
                // Which of the two matched, and how fresh the feed is.
                matchType: result.matchType,
                updatedAt: result.updatedAt,
                count: result.count,
                stale: result.stale,
                raw: result.found ? { matched: result.matchType } : null,
            };
        },
    },
    abuseipdb: {
        name: 'AbuseIPDB',
        keyEnv: 'ABUSEIPDB_API_KEY',
        kinds: ['ip'],
        configured: () => Boolean(feedKey('abuseIpdb')),
        async lookup(kind, value) {
            const res = await axios.get(`${BASE.abuseipdb}/check`, {
                timeout: TIMEOUT_MS,
                params: { ipAddress: value, maxAgeInDays: 90 },
                headers: { Key: feedKey('abuseIpdb'), Accept: 'application/json' },
            });
            const d = res.data?.data || {};
            const score = Number(d.abuseConfidenceScore || 0);
            return {
                ok: true,
                found: score >= 25,
                detail: `abuse confidence ${score}%${d.totalReports ? `, ${d.totalReports} reports` : ''}`,
                raw: { score, country: d.countryCode, reports: d.totalReports },
            };
        },
    },
};

async function status() {
    const list = Object.entries(FEEDS).map(([id, feed]) => ({
        id,
        name: feed.name,
        keyEnv: feed.keyEnv,
        configured: feed.configured(),
        kinds: feed.kinds,
    }));
    // OpenPhish carries its own freshness, so the page can say how old it is.
    const fresh = await openPhish.getList().catch(() => null);
    return list.map((feed) =>
        feed.id === 'openphish'
            ? {
                  ...feed,
                  freshness: fresh
                      ? {
                            count: fresh.count,
                            updatedAt: fresh.updatedAt,
                            ageMinutes: fresh.ageMinutes,
                            stale: fresh.stale,
                            lastError: fresh.lastError,
                        }
                      : { count: 0, updatedAt: null, ageMinutes: null, stale: true, lastError: 'unavailable' },
              }
            : feed
    );
}

/** Every feed that handles this kind of value, in parallel, failing soft. */
async function checkAll(kind, value) {
    const applicable = Object.entries(FEEDS).filter(([, feed]) => feed.kinds.includes(kind) && feed.configured());
    const results = await Promise.all(
        applicable.map(async ([id, feed]) => {
            try {
                const res = await feed.lookup(kind, value);
                return { id, name: feed.name, ...res };
            } catch (err) {
                const statusCode = err.response?.status;
                return {
                    id,
                    name: feed.name,
                    ok: false,
                    found: false,
                    reason: statusCode === 429 ? 'rate_limited' : statusCode ? `http_${statusCode}` : 'unreachable',
                    detail: statusCode === 429 ? 'rate limited' : 'could not be reached',
                };
            }
        })
    );
    return {
        checked: results.length,
        configured: Object.values(FEEDS).filter((f) => f.configured()).length,
        hits: results.filter((r) => r.found),
        results,
    };
}

module.exports = { FEEDS, status, checkAll };
