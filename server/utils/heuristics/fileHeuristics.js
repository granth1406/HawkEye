/**
 * Local file heuristics.
 *
 * Reads the bytes, never calls an API, and returns a score plus the list of
 * signals that produced it. Every signal carries its weight and a sentence a
 * person can argue with, which is the whole point: "3 signals: unsigned binary,
 * entropy 7.4, embedded URL" is a verdict someone can check, unlike a boolean.
 *
 * Speed: the file is streamed in 256 KB chunks, so a 30 MB upload yields to the
 * event loop between chunks instead of blocking it.
 */
const fs = require('fs');
const fsp = require('fs/promises');
const path = require('path');
const config = require('./config');

const F = config.file;
const W = F.weights;

const signal = (id, weight, label, detail) => ({ id, weight, label, detail });

/* ------------------------------------------------------------------ */
/* byte helpers                                                        */
/* ------------------------------------------------------------------ */

async function readRange(filePath, start, length) {
    if (length <= 0) return Buffer.alloc(0);
    const fh = await fsp.open(filePath, 'r');
    try {
        const buf = Buffer.alloc(length);
        const { bytesRead } = await fh.read(buf, 0, length, start);
        return buf.subarray(0, bytesRead);
    } finally {
        await fh.close();
    }
}

function entropyOf(histogram, total) {
    if (!total) return 0;
    let h = 0;
    for (let i = 0; i < 256; i += 1) {
        const p = histogram[i] / total;
        if (p > 0) h -= p * Math.log2(p);
    }
    return h;
}

/** Shannon entropy of a byte range, streamed. */
async function entropyRange(filePath, start, length) {
    const histogram = new Uint32Array(256);
    let total = 0;
    if (length <= 0) return { entropy: 0, bytes: 0 };
    const stream = fs.createReadStream(filePath, {
        start,
        end: start + length - 1,
        highWaterMark: F.chunkBytes,
    });
    for await (const chunk of stream) {
        for (let i = 0; i < chunk.length; i += 1) histogram[chunk[i]] += 1;
        total += chunk.length;
    }
    return { entropy: entropyOf(histogram, total), bytes: total };
}

function looksLikeText(buf) {
    if (!buf.length) return false;
    let printable = 0;
    for (let i = 0; i < buf.length; i += 1) {
        const b = buf[i];
        if (b === 9 || b === 10 || b === 13 || (b >= 32 && b < 127) || b >= 160) printable += 1;
    }
    return printable / buf.length > 0.9;
}

/* ------------------------------------------------------------------ */
/* type detection                                                      */
/* ------------------------------------------------------------------ */

const OLE2_MAGIC = Buffer.from([0xd0, 0xcf, 0x11, 0xe0, 0xa1, 0xb1, 0x1a, 0xe1]);

function detectType(head) {
    if (head.length >= 2 && head[0] === 0x4d && head[1] === 0x5a) {
        if (head.length >= 0x40) {
            const e = head.readUInt32LE(0x3c);
            if (e > 0 && e + 4 <= head.length && head.toString('latin1', e, e + 4) === 'PE\0\0') return 'pe';
        }
        return 'mz';
    }
    if (head.toString('latin1', 0, 4) === '%PDF') return 'pdf';
    if (head[0] === 0x50 && head[1] === 0x4b && [3, 5, 7].includes(head[2])) return 'zip';
    if (head.length >= 8 && head.subarray(0, 8).equals(OLE2_MAGIC)) return 'ole2';
    if (head.toString('latin1', 0, 4) === 'Rar!') return 'rar';
    if (head.length >= 6 && head[0] === 0x37 && head[1] === 0x7a && head[2] === 0xbc && head[3] === 0xaf) return '7z';
    if (head[0] === 0x1f && head[1] === 0x8b) return 'gzip';
    if (head.toString('latin1', 0, 4) === '\x7fELF') return 'elf';
    if (looksLikeText(head)) return 'text';
    return 'unknown';
}

const TYPE_LABEL = {
    pe: 'Windows executable',
    mz: 'DOS executable',
    pdf: 'PDF document',
    zip: 'ZIP container (Office, JAR or archive)',
    ole2: 'OLE2 compound file (legacy Office or MSI)',
    rar: 'RAR archive',
    '7z': '7-Zip archive',
    gzip: 'gzip stream',
    elf: 'ELF binary',
    text: 'text',
    unknown: 'unrecognised',
};

/* ------------------------------------------------------------------ */
/* PE                                                                  */
/* ------------------------------------------------------------------ */

function parsePe(head) {
    const e = head.readUInt32LE(0x3c);
    if (e + 24 > head.length) return null;

    const machine = head.readUInt16LE(e + 4);
    const numberOfSections = head.readUInt16LE(e + 6);
    const timeDateStamp = head.readUInt32LE(e + 8);
    const sizeOfOptionalHeader = head.readUInt16LE(e + 20);
    const optionalStart = e + 24;
    if (optionalStart + 2 > head.length) return null;

    const magic = head.readUInt16LE(optionalStart);
    const pe32Plus = magic === 0x20b;
    const dirOffset = optionalStart + (pe32Plus ? 112 : 96);
    let signed = false;
    if (dirOffset + 8 <= head.length) {
        const certSize = head.readUInt32LE(dirOffset + 4);
        signed = certSize > 0;
    }

    const addressOfEntryPoint = head.readUInt32LE(optionalStart + 16);
    const sections = [];
    const sectionStart = optionalStart + sizeOfOptionalHeader;
    for (let i = 0; i < numberOfSections; i += 1) {
        const off = sectionStart + i * 40;
        if (off + 40 > head.length) break;
        const rawName = head.subarray(off, off + 8);
        const name = rawName.toString('latin1').replace(/\0+$/, '');
        sections.push({
            name,
            virtualSize: head.readUInt32LE(off + 8),
            virtualAddress: head.readUInt32LE(off + 12),
            rawSize: head.readUInt32LE(off + 16),
            rawPointer: head.readUInt32LE(off + 20),
            characteristics: head.readUInt32LE(off + 36),
        });
    }

    return { machine, numberOfSections, timeDateStamp, pe32Plus, signed, addressOfEntryPoint, sections };
}

/* ------------------------------------------------------------------ */
/* ZIP central directory (no decompression needed for names/flags)     */
/* ------------------------------------------------------------------ */

async function readZipEntries(filePath, size) {
    const tailLen = Math.min(size, 66 * 1024);
    const tail = await readRange(filePath, size - tailLen, tailLen);
    let eocd = -1;
    for (let i = tail.length - 22; i >= 0; i -= 1) {
        if (tail.readUInt32LE(i) === 0x06054b50) {
            eocd = i;
            break;
        }
    }
    if (eocd < 0) return null;

    const count = tail.readUInt16LE(eocd + 10);
    const cdSize = tail.readUInt32LE(eocd + 12);
    const cdOffset = tail.readUInt32LE(eocd + 16);
    if (!cdOffset || !cdSize) return null;

    const cd = await readRange(filePath, cdOffset, Math.min(cdSize, 4 * 1024 * 1024));
    const entries = [];
    let p = 0;
    for (let i = 0; i < count && p + 46 <= cd.length; i += 1) {
        if (cd.readUInt32LE(p) !== 0x02014b50) break;
        const flags = cd.readUInt16LE(p + 8);
        const method = cd.readUInt16LE(p + 10);
        const compSize = cd.readUInt32LE(p + 20);
        const nameLen = cd.readUInt16LE(p + 28);
        const extraLen = cd.readUInt16LE(p + 30);
        const commentLen = cd.readUInt16LE(p + 32);
        const localOffset = cd.readUInt32LE(p + 42);
        entries.push({
            name: cd.toString('utf8', p + 46, p + 46 + nameLen),
            flags,
            method,
            compSize,
            localOffset,
        });
        p += 46 + nameLen + extraLen + commentLen;
    }
    return entries;
}

/** For a stored (uncompressed) entry, the bytes are right there - check for MZ. */
async function storedEntryStartsWithMz(filePath, entry) {
    if (entry.method !== 0) return false;
    const local = await readRange(filePath, entry.localOffset, 30);
    if (local.length < 30 || local.readUInt32LE(0) !== 0x04034b50) return false;
    const nameLen = local.readUInt16LE(26);
    const extraLen = local.readUInt16LE(28);
    const data = await readRange(filePath, entry.localOffset + 30 + nameLen + extraLen, 2);
    return data.length >= 2 && data[0] === 0x4d && data[1] === 0x5a;
}

/* ------------------------------------------------------------------ */
/* string scan                                                         */
/* ------------------------------------------------------------------ */

function utf16Pattern(re) {
    // Match the pattern against a UTF-16LE view without decoding the whole buffer.
    return re;
}

async function scanStrings(filePath, size) {
    const limit = Math.min(size, F.maxStringScanBytes);
    const found = { hits: new Map(), urls: new Set(), ips: new Set(), base64: 0 };
    if (!limit) return found;

    const stream = fs.createReadStream(filePath, { start: 0, end: limit - 1, highWaterMark: F.chunkBytes });
    let carry = Buffer.alloc(0);
    const urlRe = /https?:\/\/[^\s"'<>)\]]{4,200}/g;
    const ipRe = /\b(?:\d{1,3}\.){3}\d{1,3}\b/g;
    const b64Re = new RegExp(`[A-Za-z0-9+/]{${F.base64MinRun},}={0,2}`);

    for await (const chunk of stream) {
        const buf = carry.length ? Buffer.concat([carry, chunk]) : chunk;
        const text = buf.toString('latin1').toLowerCase();
        const utf16 = buf.toString('utf16le').toLowerCase();

        for (const rule of F.stringSignals) {
            if (found.hits.has(rule.id)) continue;
            const haystack = rule.utf16 ? `${text}\n${utf16}` : text;
            if (rule.re.test(haystack)) found.hits.set(rule.id, rule.weight);
        }
        if (!found.base64 && b64Re.test(text)) found.base64 = 1;

        let m;
        while ((m = urlRe.exec(text)) && found.urls.size < F.maxEmbeddedUrls * 4) found.urls.add(m[0]);
        while ((m = ipRe.exec(text)) && found.ips.size < F.maxEmbeddedIps * 4) found.ips.add(m[0]);

        carry = buf.subarray(Math.max(0, buf.length - 512));
    }
    return found;
}

/* ------------------------------------------------------------------ */
/* the analysis                                                        */
/* ------------------------------------------------------------------ */

async function analyzeFile(filePath, originalName = '') {
    const stat = await fsp.stat(filePath);
    const size = stat.size;
    const head = await readRange(filePath, 0, Math.min(size, 64 * 1024));
    const type = detectType(head);
    const ext = path.extname(originalName || filePath).replace('.', '').toLowerCase();
    const signals = [];
    const meta = { size, type, typeLabel: TYPE_LABEL[type] || type, extension: ext || null };

    // --- extension games
    if (ext) {
        const parts = String(originalName).toLowerCase().split('.');
        if (parts.length >= 3 && F.riskyExtensions.includes(parts[parts.length - 1])) {
            signals.push(
                signal('double_extension', W.double_extension, 'Double extension',
                    `"${originalName}" ends in .${parts[parts.length - 2]}.${parts[parts.length - 1]} - the safe-looking extension is not the real one.`)
            );
        }
        const family = F.extensionFamily[ext];
        if (family && family !== type && !(family === 'zip' && type === 'zip')) {
            const real = TYPE_LABEL[type] || type;
            if (!(family === 'pe' && (type === 'pe' || type === 'mz'))) {
                signals.push(
                    signal('extension_mismatch', W.extension_mismatch, 'Extension does not match the bytes',
                        `.${ext} should be ${family}, but the file really is ${real}.`)
                );
            }
        }
        // An executable wearing a document's extension is the same lie as a
        // double extension, just told with one dot.
        const execExtensions = ['exe', 'dll', 'sys', 'scr', 'ocx', 'cpl', 'drv'];
        if ((type === 'pe' || type === 'mz') && ext && !execExtensions.includes(ext)) {
            signals.push(
                signal('extension_mismatch', W.extension_mismatch, 'Executable named as something else',
                    `.${ext} is not an executable extension, but the file is a Windows PE binary - it only runs because the real extension was hidden.`)
            );
        }
        if (F.riskyExtensions.includes(ext) && ['text', 'unknown', 'pe', 'mz'].includes(type)) {
            signals.push(
                signal('risky_script_type', W.risky_script_type, 'Script or shortcut type',
                    `.${ext} files run code when opened; they are the usual delivery vehicle for malware.`)
            );
        }
    }

    // --- whole-file entropy
    const whole = await entropyRange(filePath, 0, Math.min(size, F.maxStringScanBytes));
    meta.entropy = Number(whole.entropy.toFixed(2));
    if (whole.bytes >= F.entropy.minBytes) {
        if (whole.entropy > F.entropy.packed) {
            signals.push(
                signal('entropy_packed', W.entropy_packed, 'Packed or encrypted content',
                    `Entropy ${meta.entropy}/8.0 over ${whole.bytes} bytes - normal code sits near 6.5, this looks compressed or encrypted.`)
            );
        } else if (whole.entropy > F.entropy.high) {
            signals.push(
                signal('entropy_high', W.entropy_high, 'High entropy',
                    `Entropy ${meta.entropy}/8.0 - possibly compressed or obfuscated.`)
            );
        }
    }

    // --- PE
    if (type === 'pe') {
        const pe = parsePe(head);
        if (pe) {
            meta.pe = {
                signed: pe.signed,
                sections: pe.sections.map((s) => s.name),
                timestamp: pe.timeDateStamp,
            };
            const odd = pe.sections.filter((s) => s.name && !F.standardSections.includes(s.name));
            if (odd.length) {
                signals.push(
                    signal('pe_nonstandard_sections', W.pe_nonstandard_sections, 'Non-standard section names',
                        `Sections named ${odd.map((s) => s.name).join(', ')} - packers and protectors rename sections.`)
                );
            }
            // >>> 0 because the high bit makes these negative as int32, and a
            // signed comparison against the literal never matches.
            const rwx = pe.sections.filter((s) => ((s.characteristics & 0xe0000000) >>> 0) === 0xe0000000);
            if (rwx.length) {
                signals.push(
                    signal('pe_rwx_section', W.pe_rwx_section, 'Writable and executable section',
                        `${rwx.map((s) => s.name || '(unnamed)').join(', ')} is both writable and executable - that is how self-modifying code hides.`)
                );
            }
            if (pe.timeDateStamp === 0) {
                signals.push(signal('pe_zero_timestamp', W.pe_zero_timestamp, 'Build timestamp zeroed',
                    'The PE header has no build time, which packed or tampered binaries often do to break timeline analysis.'));
            }
            const inside = pe.sections.some(
                (s) => pe.addressOfEntryPoint >= s.virtualAddress && pe.addressOfEntryPoint < s.virtualAddress + Math.max(s.virtualSize, s.rawSize)
            );
            if (!inside) {
                signals.push(
                    signal('pe_entrypoint_outside', W.pe_entrypoint_outside, 'Entry point outside every section',
                        `AddressOfEntryPoint 0x${pe.addressOfEntryPoint.toString(16)} falls in no section - a classic packer/stub layout.`)
                );
            }
            if (!pe.signed) {
                signals.push(signal('pe_unsigned', W.pe_unsigned, 'Not digitally signed',
                    'No Authenticode signature. Most legitimate Windows software is signed; unsigned binaries are unverifiable.'));
            }

            // Per-section entropy: a packed .text hides behind a normal-looking file.
            let worst = null;
            for (const s of pe.sections) {
                if (!s.rawSize || !s.rawPointer) continue;
                const len = Math.min(s.rawSize, F.maxSectionEntropyBytes);
                if (len < F.entropy.minSectionBytes) continue;
                const { entropy } = await entropyRange(filePath, s.rawPointer, len);
                if (!worst || entropy > worst.entropy) worst = { name: s.name || '(unnamed)', entropy };
            }
            if (worst) {
                meta.pe.worstSectionEntropy = { name: worst.name, entropy: Number(worst.entropy.toFixed(2)) };
                if (worst.entropy > F.entropy.packed) {
                    signals.push(
                        signal('entropy_packed', W.entropy_packed, 'Packed section',
                            `Section ${worst.name} has entropy ${worst.entropy.toFixed(2)}/8.0 - packed or encrypted code.`)
                    );
                }
            }
        }
    }

    // --- PDF
    if (type === 'pdf') {
        const scanLen = Math.min(size, F.maxStringScanBytes);
        const body = await readRange(filePath, 0, Math.min(scanLen, 4 * 1024 * 1024));
        const text = body.toString('latin1');
        if (/\/JavaScript|\/JS\b/.test(text)) {
            signals.push(
                signal('pdf_javascript', W.pdf_javascript, 'PDF contains JavaScript',
                    'The document carries JavaScript, which is used to exploit readers and to drop files.')
            );
        }
        const embeddedPe = findEmbeddedPe(body);
        if (embeddedPe !== -1) {
            signals.push(
                signal('embedded_pe_in_pdf', W.embedded_pe_in_pdf, 'Executable inside the PDF',
                    `A Windows PE header was found inside the document at offset ${embeddedPe} - that is a dropper, not a document.`)
            );
        }
    }

    // --- ZIP family: Office, JAR, APK, plain archives
    if (type === 'zip') {
        const entries = await readZipEntries(filePath, size);
        if (entries && entries.length) {
            const names = entries.map((e) => e.name);
            meta.archive = { entries: names.length, sample: names.slice(0, 8) };

            const hasVba = names.some((n) => /vbaproject\.bin$/i.test(n));
            if (hasVba) {
                signals.push(
                    signal('office_macro', W.office_macro, 'VBA macro project',
                        'The package contains vbaProject.bin - a macro that runs when the document is opened or content is enabled.')
                );
            }
            const encrypted = entries.some((e) => (e.flags & 0x1) === 1);
            if (encrypted) {
                signals.push(
                    signal('encrypted_archive', W.encrypted_archive, 'Password-protected archive',
                        'At least one entry is encrypted - scanners cannot see inside without the password, and that is why malware ships this way.')
                );
            }
            const nested = names.filter((n) => /\.(zip|rar|7z|tar|gz|tgz)$/i.test(n));
            if (nested.length) {
                signals.push(
                    signal('nested_archive', W.nested_archive, 'Archive inside the archive',
                        `Contains ${nested.length} archive(s), e.g. ${nested[0]} - a common way to get past a single-layer scan.`)
                );
            }
            const execs = names.filter((n) => /\.(exe|dll|scr|com|pif|hta|vbs|js|wsf|lnk|ps1|bat|cmd)$/i.test(n));
            if (execs.length) {
                signals.push(
                    signal('archive_contains_executable', W.archive_contains_executable, 'Executable inside the archive',
                        `Contains ${execs.length} executable or script file(s), e.g. ${execs[0]}.`)
                );
            }
            for (const entry of entries) {
                if (!/\.(exe|dll|scr)$/i.test(entry.name)) continue;
                if (await storedEntryStartsWithMz(filePath, entry)) {
                    signals.push(
                        signal('archive_contains_embedded_pe', W.archive_contains_embedded_pe, 'Stored PE inside the archive',
                            `${entry.name} starts with an MZ header - a Windows executable stored uncompressed inside the package.`)
                    );
                    break;
                }
            }
        }
    }

    // --- OLE2 (legacy Office, MSI)
    if (type === 'ole2') {
        const body = await readRange(filePath, 0, Math.min(size, 4 * 1024 * 1024));
        const latin = body.toString('latin1');
        const utf16 = body.toString('utf16le');
        const both = `${latin}\n${utf16}`.toLowerCase();
        if (/vbaproject|_vba_project|\bVBA\b/.test(latin) || both.includes('vbaproject')) {
            signals.push(
                signal('office_macro', W.office_macro, 'VBA macro storage',
                    'The OLE2 container holds a VBA project - legacy Office macros that execute on open.')
            );
        }
        if (F.autoExecKeywords.some((k) => both.includes(k))) {
            signals.push(
                signal('office_autoexec', W.office_autoexec, 'Auto-executing macro entry point',
                    'Contains an AutoOpen / Document_Open / Workbook_Open handler - code that runs without the user clicking anything.')
            );
        }
    }

    // --- strings, in one pass over the same bytes
    const strings = await scanStrings(filePath, size);
    for (const [id, weightKey] of strings.hits) {
        const rule = F.stringSignals.find((r) => r.id === id);
        const label = {
            powershell_encoded: 'Encoded PowerShell command',
            powershell_hidden: 'Hidden PowerShell window',
            wscript_shell: 'WScript.Shell invocation',
            mshta: 'mshta remote payload',
            cmd_c: 'Shell command execution',
        }[id] || id;
        signals.push(
            signal(id, W[weightKey] || 10, label,
                `The file contains "${rule ? rule.re.source.replace(/\\/g, '') : id}" - a command pattern used to run code quietly.`)
        );
    }
    if (strings.base64) {
        signals.push(
            signal('base64_blob', W.base64_blob, 'Large base64 blob',
                `A base64 run of ${F.base64MinRun}+ characters is embedded - usually an encoded payload or configuration.`)
        );
    }
    if (strings.urls.size) {
        meta.embeddedUrls = Array.from(strings.urls).slice(0, 5);
        if (strings.urls.size >= F.maxEmbeddedUrls) {
            signals.push(
                signal('embedded_urls', W.embedded_urls, 'Embedded URLs',
                    `${strings.urls.size} URL(s) inside the file, e.g. ${meta.embeddedUrls[0]}.`)
            );
        }
    }
    if (strings.ips.size) {
        meta.embeddedIps = Array.from(strings.ips).slice(0, 5);
        if (strings.ips.size >= F.maxEmbeddedIps) {
            signals.push(
                signal('embedded_ips', W.embedded_ips, 'Embedded IP addresses',
                    `${strings.ips.size} IP address(es) inside the file, e.g. ${meta.embeddedIps[0]}.`)
            );
        }
    }

    return finalise(signals, meta, 'file');
}

function findEmbeddedPe(buf) {
    for (let i = 0; i < buf.length - 0x40; i += 1) {
        if (buf[i] === 0x4d && buf[i + 1] === 0x5a) {
            const e = buf.readUInt32LE(i + 0x3c);
            if (e > 0 && e < 4096 && i + e + 4 <= buf.length && buf.toString('latin1', i + e, i + e + 4) === 'PE\0\0') return i;
        }
    }
    return -1;
}

/** Score, band and the sentence that summarises it. Shared with the URL side. */
function finalise(signals, meta, kind) {
    // Two rules can fire the same id (whole-file and per-section entropy); keep
    // the heavier one so the score is not double-counted for the same fact.
    const byId = new Map();
    for (const s of signals) {
        const prev = byId.get(s.id);
        if (!prev || s.weight > prev.weight) byId.set(s.id, s);
    }
    const unique = Array.from(byId.values()).sort((a, b) => b.weight - a.weight);
    const raw = unique.reduce((sum, s) => sum + s.weight, 0);
    const score = Math.min(config.thresholds.maxScore, raw);

    // Heuristics never declare something clean: below the band the honest answer
    // is "nothing found", which is not the same as safe.
    let verdict = 'unknown';
    if (score >= config.thresholds.malicious) verdict = 'malicious';
    else if (score >= config.thresholds.suspicious) verdict = 'suspicious';

    const summary = unique.length
        ? `${unique.length} signal${unique.length === 1 ? '' : 's'}, score ${score}/${config.thresholds.maxScore}`
        : `no ${kind} signals fired, score 0/${config.thresholds.maxScore}`;

    return {
        engine: 'heuristics',
        version: config.version,
        kind,
        score,
        verdict,
        summary,
        signals: unique,
        meta,
        thresholds: { suspicious: config.thresholds.suspicious, malicious: config.thresholds.malicious },
    };
}

module.exports = { analyzeFile, finalise, detectType, parsePe, readZipEntries };
