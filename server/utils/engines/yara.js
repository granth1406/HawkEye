/**
 * A small YARA engine.
 *
 * This is not libyara. It parses the subset of the language that ordinary rules
 * use - meta, text/hex/regex strings with modifiers, and conditions built from
 * `any/all/N of them`, string ids, `and`/`or`/`not` and `filesize` - and runs it
 * over the uploaded bytes in plain JavaScript. That keeps the server free of a
 * native build step; the trade-off is documented in rules/yara/README.md.
 *
 * Rules are loaded from YARA_RULES_DIR (default server/rules/yara) at startup
 * and on demand, so dropping in a .yar file is all it takes.
 */
const fs = require('fs');
const path = require('path');

const DEFAULT_DIR = path.join(__dirname, '..', '..', 'rules', 'yara');
const SEVERITY_WEIGHT = { high: 60, medium: 35, low: 15 };

let cache = { loadedAt: 0, dir: null, rules: [], errors: [] };

function unquote(v) {
    const m = /^"([\s\S]*)"$/.exec(v.trim());
    return m
        ? m[1].replace(/\\"/g, '"').replace(/\\n/g, '\n').replace(/\\t/g, '\t').replace(/\\\\/g, '\\')
        : v.trim();
}

function parseStrings(body) {
    const strings = [];
    const re = /\$([A-Za-z0-9_]+)\s*=\s*("(?:[^"\\]|\\.)*"|\{[^}]*\}|\/(?:[^/\\]|\\.)+\/[a-z]*)/g;
    let m;
    while ((m = re.exec(body))) {
        const [, id, raw] = m;
        // Modifiers follow the value on the same line.
        const lineEnd = body.indexOf('\n', m.index + m[0].length);
        const tail = body.slice(m.index + m[0].length, lineEnd === -1 ? undefined : lineEnd).toLowerCase();
        const mods = {
            ascii: /(^|\s)ascii(\s|$)/.test(tail) || !/wide/.test(tail),
            wide: /(^|\s)wide(\s|$)/.test(tail),
            nocase: /(^|\s)nocase(\s|$)/.test(tail),
            fullword: /(^|\s)fullword(\s|$)/.test(tail),
        };
        if (raw.startsWith('"')) {
            strings.push({ id, type: 'text', value: unquote(raw), ...mods });
        } else if (raw.startsWith('{')) {
            const hex = raw.slice(1, -1).trim();
            strings.push({ id, type: 'hex', value: hex });
        } else {
            const lastSlash = raw.lastIndexOf('/');
            strings.push({ id, type: 'regex', value: new RegExp(raw.slice(1, lastSlash), raw.slice(lastSlash + 1).includes('i') ? 'i' : '') });
        }
    }
    return strings;
}

function parseRule(name, tagsRaw, body, file) {
    const metaBlock = /meta\s*:\s*([\s\S]*?)(?:strings\s*:|condition\s*:|$)/i.exec(body);
    const stringsBlock = /strings\s*:\s*([\s\S]*?)condition\s*:/i.exec(body);
    const conditionBlock = /condition\s*:\s*([\s\S]*)$/i.exec(body);
    if (!conditionBlock) return null;

    const meta = {};
    if (metaBlock) {
        const mre = /([A-Za-z0-9_]+)\s*=\s*("[^"]*"|\d+|true|false)/g;
        let m;
        while ((m = mre.exec(metaBlock[1]))) meta[m[1]] = unquote(m[2]);
    }

    return {
        name,
        tags: (tagsRaw || '').trim().split(/\s+/).filter(Boolean),
        meta,
        strings: stringsBlock ? parseStrings(stringsBlock[1]) : [],
        condition: conditionBlock[1].replace(/\s+/g, ' ').trim(),
        file,
    };
}

function parseRules(text, file) {
    const out = [];
    // Strip comments, but not the ones inside quoted strings.
    let cleaned = '';
    let inString = false;
    for (let i = 0; i < text.length; i += 1) {
        const c = text[i];
        const next = text[i + 1];
        if (inString) {
            cleaned += c;
            if (c === '\\' && next !== undefined) { cleaned += next; i += 1; }
            else if (c === '"') inString = false;
            continue;
        }
        if (c === '"') { inString = true; cleaned += c; continue; }
        if (c === '/' && next === '*') {
            const end = text.indexOf('*/', i + 2);
            i = end === -1 ? text.length : end + 1;
            continue;
        }
        if (c === '/' && next === '/') {
            const end = text.indexOf('\n', i);
            i = end === -1 ? text.length : end - 1;
            continue;
        }
        cleaned += c;
    }

    // Walk rule by rule, matching braces outside strings so a `}` in a string
    // (the EICAR test file has one) does not end the rule early.
    const head = /rule\s+([A-Za-z0-9_]+)\s*(?::\s*([^{\n]+))?\{/g;
    let m;
    while ((m = head.exec(cleaned))) {
        const name = m[1];
        const tagsRaw = m[2];
        let depth = 1;
        let i = head.lastIndex;
        let inStr = false;
        for (; i < cleaned.length; i += 1) {
            const c = cleaned[i];
            if (inStr) {
                if (c === '\\') i += 1;
                else if (c === '"') inStr = false;
                continue;
            }
            if (c === '"') inStr = true;
            else if (c === '{') depth += 1;
            else if (c === '}') {
                depth -= 1;
                if (depth === 0) break;
            }
        }
        const body = cleaned.slice(head.lastIndex, i);
        head.lastIndex = i + 1;
        const rule = parseRule(name, tagsRaw, body, file);
        if (rule) out.push(rule);
    }
    return out;
}

function loadRules({ dir = process.env.YARA_RULES_DIR || DEFAULT_DIR, force = false } = {}) {
    const now = Date.now();
    if (!force && cache.dir === dir && now - cache.loadedAt < 60000) return cache;
    const rules = [];
    const errors = [];
    try {
        for (const entry of fs.readdirSync(dir)) {
            if (!/\.(yar|yara)$/i.test(entry)) continue;
            try {
                const text = fs.readFileSync(path.join(dir, entry), 'utf8');
                rules.push(...parseRules(text, entry));
            } catch (e) {
                errors.push(`${entry}: ${e.message}`);
            }
        }
    } catch (e) {
        errors.push(`cannot read ${dir}: ${e.message}`);
    }
    cache = { loadedAt: now, dir, rules, errors };
    return cache;
}

/* ---------------- matching ---------------- */

function hexToPattern(hex) {
    const tokens = hex.split(/\s+/).filter(Boolean);
    const parts = [];
    let mask = '';
    for (const t of tokens) {
        if (t === '??') { parts.push('.'); mask += 'x'; }
        else if (/^[0-9A-Fa-f]{2}$/.test(t)) { parts.push(t); mask += 'f'; }
        else if (/^[0-9A-Fa-f?]{2}$/.test(t)) {
            const hi = t[0] === '?' ? '.' : t[0];
            const lo = t[1] === '?' ? '.' : t[1];
            parts.push(hi + lo);
            mask += 'p';
        } else return null;
    }
    if (!parts.length) return null;
    return new RegExp(parts.join(''), 'i');
}

function matchString(str, buf, bufLower) {
    try {
        if (str.type === 'text') {
            const needle = str.nocase ? str.value.toLowerCase() : str.value;
            const hay = str.nocase ? bufLower : buf;
            let from = 0;
            while (from <= hay.length) {
                const at = hay.indexOf(needle, from);
                if (at === -1) break;
                if (!str.fullword) return at;
                const before = at === 0 ? ' ' : String.fromCharCode(hay[at - 1]);
                const after = at + needle.length >= hay.length ? ' ' : String.fromCharCode(hay[at + needle.length]);
                if (!/[A-Za-z0-9_]/.test(before) && !/[A-Za-z0-9_]/.test(after)) return at;
                from = at + 1;
            }
            // wide: every other byte zero
            if (str.wide) {
                const wideNeedle = Buffer.from(str.value, 'utf16le');
                const at = (str.nocase ? bufLower : buf).indexOf(str.nocase ? wideNeedle.toString('latin1').toLowerCase() : wideNeedle);
                if (at !== -1) return at;
            }
            return -1;
        }
        if (str.type === 'hex') {
            const pattern = hexToPattern(str.value);
            if (!pattern) return -1;
            const m = pattern.exec(buf.toString('latin1'));
            return m ? m.index : -1;
        }
        const m = str.value.exec(buf.toString('latin1'));
        return m ? m.index : -1;
    } catch (e) {
        return -1;
    }
}

/**
 * The condition subset, as a small recursive-descent parser: parentheses,
 * `and`/`or`/`not`, `$id`, `any/all/N of them`, and `filesize` comparisons.
 * A real parser rather than string splitting, because a condition like
 * `($a or $b) and not $c` is common and splitting on `and` gets it wrong.
 */
function evaluate(condition, hits, size, stringCount, ids) {
    const tokens = condition
        .replace(/\(/g, ' ( ').replace(/\)/g, ' ) ')
        .replace(/\$([A-Za-z0-9_]+)/g, ' $1 ')
        .split(/\s+/)
        .filter(Boolean);
    let pos = 0;

    const peek = () => tokens[pos];
    const take = () => tokens[pos++];
    const isOfThem = () => peek() && /^(any|all|\d+)$/i.test(peek()) && /^of$/i.test(tokens[pos + 1] || '') && /^them$/i.test(tokens[pos + 2] || '');

    function atom() {
        const t = peek();
        if (t === '(') {
            take();
            const value = expr();
            if (peek() === ')') take();
            return value;
        }
        if (/^filesize$/i.test(t)) {
            take();
            const op = take();
            const numTok = take() || '0';
            const sizeMatch = /^(\d+)\s*(KB|MB)?$/i.exec(numTok) || [null, '0', ''];
            const num = Number(sizeMatch[1]);
            const unit = (sizeMatch[2] || '').toUpperCase();
            const limit = num * (unit === 'MB' ? 1048576 : unit === 'KB' ? 1024 : 1);
            return { '<': size < limit, '<=': size <= limit, '>': size > limit, '>=': size >= limit }[op] || false;
        }
        if (/^true$/i.test(t)) { take(); return true; }
        if (/^false$/i.test(t)) { take(); return false; }
        if (isOfThem()) {
            const which = take().toLowerCase();
            take(); take();
            const found = hits.filter(Boolean).length;
            if (which === 'any') return found > 0;
            if (which === 'all') return stringCount > 0 && found === stringCount;
            return found >= Number(which);
        }
        // A bare string id: `$name` became `name`.
        take();
        const idx = ids[t];
        return idx !== undefined ? Boolean(hits[idx]) : false;
    }

    function unary() {
        if (/^not$/i.test(peek() || '')) { take(); return !unary(); }
        return atom();
    }

    function andExpr() {
        let value = unary();
        while (/^and$/i.test(peek() || '')) { take(); const right = unary(); value = value && right; }
        return value;
    }

    function expr() {
        let value = andExpr();
        while (/^or$/i.test(peek() || '')) { take(); const right = andExpr(); value = value || right; }
        return value;
    }

    try {
        return expr();
    } catch (e) {
        return false;
    }
}

function scanBuffer(buf, { dir, rules } = {}) {
    const set = rules || loadRules({ dir }).rules;
    const bufLower = Buffer.from(buf.toString('latin1').toLowerCase(), 'latin1');
    const matches = [];

    for (const rule of set) {
        const hits = [];
        const offsets = {};
        rule.strings.forEach((str, i) => {
            const at = matchString(str, buf, bufLower);
            hits[i] = at !== -1;
            if (at !== -1) offsets[str.id] = at;
        });
        const ids = {};
        rule.strings.forEach((str, i) => { ids[str.id] = i; });

        let fired = false;
        try {
            fired = evaluate(rule.condition, hits, buf.length, rule.strings.length, ids);
        } catch (e) {
            fired = false;
        }
        if (!fired) continue;

        const firstOffset = Object.values(offsets).sort((a, b) => a - b)[0];
        matches.push({
            rule: rule.name,
            tags: rule.tags,
            author: rule.meta.author || null,
            description: rule.meta.description || null,
            severity: (rule.meta.severity || 'medium').toLowerCase(),
            offset: typeof firstOffset === 'number' ? firstOffset : null,
            file: rule.file,
        });
    }
    return matches;
}

function severityScore(matches) {
    return Math.min(100, (matches || []).reduce((sum, m) => sum + (SEVERITY_WEIGHT[m.severity] || SEVERITY_WEIGHT.medium), 0));
}

module.exports = { loadRules, scanBuffer, severityScore, parseRules, SEVERITY_WEIGHT, DEFAULT_DIR };
