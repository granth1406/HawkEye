/**
 * Opening an archive and running what is inside through the same pipeline.
 *
 * An archive is not one file, it is a bag of files, and the interesting one is
 * usually inside. The hard part is not the scanning, it is the limits: a zip
 * bomb is a small upload that expands to gigabytes. So:
 *
 *   - 100 entries, 50 MB total uncompressed, 25 MB for a single entry
 *   - 3 levels of nesting
 *   - absolute paths and any entry that would land outside the extraction root
 *     are refused, not written
 *   - an entry that is itself an archive is opened, up to the nesting limit
 *   - anything refused is reported as refused; the rest of the archive still
 *     gets scanned and the scan does not fail
 */
const fs = require('fs');
const os = require('os');
const path = require('path');
const zlib = require('zlib');
const heuristics = require('./heuristics');
const yara = require('./engines/yara');

const LIMITS = {
    entries: Number(process.env.ZIP_MAX_ENTRIES || 100),
    totalBytes: Number(process.env.ZIP_MAX_TOTAL_BYTES || 50 * 1024 * 1024),
    entryBytes: Number(process.env.ZIP_MAX_ENTRY_BYTES || 25 * 1024 * 1024),
    depth: Number(process.env.ZIP_MAX_DEPTH || 3),
    analysed: Number(process.env.ZIP_MAX_ANALYSED || 40),
};

/** Absolute, drive-letter, UNC or parent-escaping names are refused outright. */
function unsafeName(name) {
    const n = String(name || '');
    if (!n) return 'empty name';
    if (n.includes('\0')) return 'control character in name';
    if (/^[a-zA-Z]:/.test(n) || n.startsWith('/') || n.startsWith('\\')) return 'absolute path';
    const parts = n.split(/[\\/]+/);
    if (parts.includes('..')) return 'path escapes the archive root';
    return null;
}

function readZipEntries(filePath, size) {
    const fd = fs.openSync(filePath, 'r');
    try {
        const tailLen = Math.min(size, 66 * 1024);
        const tail = Buffer.alloc(tailLen);
        fs.readSync(fd, tail, 0, tailLen, size - tailLen);
        let eocd = -1;
        for (let i = tail.length - 22; i >= 0; i -= 1) {
            if (tail.readUInt32LE(i) === 0x06054b50) { eocd = i; break; }
        }
        if (eocd < 0) return null;
        const count = tail.readUInt16LE(eocd + 10);
        const cdSize = tail.readUInt32LE(eocd + 12);
        const cdOffset = tail.readUInt32LE(eocd + 16);
        if (!cdOffset || !cdSize) return null;

        const cdLen = Math.min(cdSize, 4 * 1024 * 1024);
        const cd = Buffer.alloc(cdLen);
        fs.readSync(fd, cd, 0, cdLen, cdOffset);

        const entries = [];
        let p = 0;
        for (let i = 0; i < count && p + 46 <= cd.length; i += 1) {
            if (cd.readUInt32LE(p) !== 0x02014b50) break;
            const nameLen = cd.readUInt16LE(p + 28);
            const extraLen = cd.readUInt16LE(p + 30);
            const commentLen = cd.readUInt16LE(p + 32);
            entries.push({
                name: cd.toString('utf8', p + 46, p + 46 + nameLen),
                method: cd.readUInt16LE(p + 10),
                compSize: cd.readUInt32LE(p + 20),
                uncompSize: cd.readUInt32LE(p + 24),
                localOffset: cd.readUInt32LE(p + 42),
            });
            p += 46 + nameLen + extraLen + commentLen;
        }
        return entries;
    } finally {
        fs.closeSync(fd);
    }
}

function extractEntry(buf, entry) {
    const at = entry.localOffset;
    if (at + 30 > buf.length || buf.readUInt32LE(at) !== 0x04034b50) return null;
    const nameLen = buf.readUInt16LE(at + 26);
    const extraLen = buf.readUInt16LE(at + 28);
    const start = at + 30 + nameLen + extraLen;
    const data = buf.subarray(start, start + entry.compSize);
    if (entry.method === 0) return data;
    if (entry.method === 8) {
        // maxOutputLength is the belt to the size check's braces: even a lying
        // header cannot inflate past the per-entry cap.
        return zlib.inflateRawSync(data, { maxOutputLength: LIMITS.entryBytes });
    }
    return null; // other methods are refused rather than guessed at
}

/** Scan an archive. `depth` starts at 1 for the uploaded file. */
async function scanArchive(filePath, { depth = 1, label = '' } = {}) {
    const size = fs.statSync(filePath).size;
    const entries = readZipEntries(filePath, size);
    if (!entries) return { ok: false, reason: 'not a readable zip', files: [], refused: [] };

    const buf = fs.readFileSync(filePath);
    const files = [];
    const refused = [];
    let total = 0;
    let analysed = 0;

    if (entries.length > LIMITS.entries) {
        refused.push({ name: `${entries.length - LIMITS.entries} entries`, reason: `over the ${LIMITS.entries}-entry cap` });
    }

    for (const entry of entries.slice(0, LIMITS.entries)) {
        const bad = unsafeName(entry.name);
        if (bad) { refused.push({ name: entry.name, reason: bad }); continue; }
        if (entry.name.endsWith('/')) continue;
        if (entry.uncompSize > LIMITS.entryBytes) {
            refused.push({ name: entry.name, reason: `larger than the ${Math.round(LIMITS.entryBytes / 1048576)} MB per-file cap` });
            continue;
        }
        if (total + entry.uncompSize > LIMITS.totalBytes) {
            refused.push({ name: entry.name, reason: 'would pass the 50 MB total cap' });
            continue;
        }

        let data;
        try {
            data = extractEntry(buf, entry);
        } catch (err) {
            refused.push({ name: entry.name, reason: err.code === 'ERR_BUFFER_TOO_LARGE' ? 'expands past the per-file cap (zip bomb shape)' : `could not be read: ${err.message}` });
            continue;
        }
        if (!data) { refused.push({ name: entry.name, reason: 'unsupported compression method' }); continue; }

        total += data.length;

        const tmp = path.join(os.tmpdir(), `hawkeye-zip-${process.pid}-${Math.random().toString(36).slice(2)}`);
        fs.writeFileSync(tmp, data);
        try {
            const row = { name: entry.name, size: data.length };
            if (analysed < LIMITS.analysed) {
                analysed += 1;
                const h = await heuristics.analyzeFile(tmp, path.basename(entry.name));
                const matches = yara.scanBuffer(data, { rules: yara.loadRules().rules });
                row.verdict = matches.some((m) => m.severity === 'high') ? 'malicious' : h.verdict;
                row.score = h.score;
                row.summary = h.summary;
                row.yara = matches.map((m) => m.rule);
                row.type = h.meta?.type || 'unknown';
            } else {
                row.skipped = 'not analysed: archive is over the analysis cap';
            }

            if (row.type === 'zip' || /\.(zip|docx|xlsx|pptx|docm|jar|apk)$/i.test(entry.name)) {
                if (depth < LIMITS.depth) {
                    row.children = (await scanArchive(tmp, { depth: depth + 1, label: entry.name })).files;
                } else {
                    row.note = 'nested archive not opened: depth limit reached';
                }
            }
            files.push(row);
        } catch (err) {
            refused.push({ name: entry.name, reason: `analysis failed: ${err.message}` });
        } finally {
            try { fs.unlinkSync(tmp); } catch (e) { /* best effort */ }
        }
    }

    return {
        ok: true,
        label,
        depth,
        entries: entries.length,
        files,
        refused,
        totals: { bytes: total, analysed, refused: refused.length },
        truncated: entries.length > LIMITS.entries,
    };
}

module.exports = { scanArchive, unsafeName, LIMITS };
