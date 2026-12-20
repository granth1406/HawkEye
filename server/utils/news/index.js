/**
 * The Threat News list: live threat entries and security headlines, newest
 * first, each carrying a plain-language rewrite next to its technical fields.
 */
const { getThreats } = require('./threats');
const { getHeadlines } = require('./rss');
const { describeThreat, actionFor, labelFor } = require('./plain');

const timeOf = (item) => {
    const t = item.publishedAt ? new Date(item.publishedAt).getTime() : 0;
    return Number.isNaN(t) ? 0 : t;
};

function decorate(item) {
    if (item.kind === 'threat') {
        return {
            ...item,
            plain: {
                label: labelFor({ threatType: item.threatType, kind: item.value && item.value.length >= 32 && !item.host ? 'hash' : 'url' }),
                sentence: describeThreat({ threatType: item.threatType, tags: item.tags, kind: item.value && item.value.length >= 32 && !item.host ? 'hash' : 'url' }),
                action: actionFor({ threatType: item.threatType }),
            },
        };
    }
    return {
        ...item,
        plain: {
            // A headline's own summary is already plain language; it is shown as
            // the publisher wrote it, trimmed, not rewritten.
            label: 'News',
            sentence: item.title,
            action: null,
        },
    };
}

async function getNews({ limit = 60, force = false } = {}) {
    const [threats, headlines] = await Promise.all([getThreats({ limit: 25 }), getHeadlines({ force })]);

    const items = [...threats.items, ...headlines.items].map(decorate);
    items.sort((a, b) => timeOf(b) - timeOf(a) || String(a.title || a.value).localeCompare(String(b.title || b.value)));

    return {
        generatedAt: new Date().toISOString(),
        items: items.slice(0, limit),
        sources: [...threats.sources, ...headlines.sources],
        counts: {
            threats: items.filter((i) => i.kind === 'threat').length,
            headlines: items.filter((i) => i.kind === 'headline').length,
        },
    };
}

module.exports = { getNews };
