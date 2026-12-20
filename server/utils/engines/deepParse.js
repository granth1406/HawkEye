/**
 * Deep parsing for PDF and Office files.
 *
 * The heuristics answer "is there something odd in these bytes"; this answers
 * "what does the document actually do". For a PDF: does it run JavaScript, does
 * it act on open, does it carry files, does it launch anything. For Office: is
 * it OLE2 or OOXML, is there a VBA project, what does the macro source say, and
 * which auto-exec entry points does it define.
 *
 * Everything here reads only; nothing executes or renders the document.
 */
const fs = require('fs');
const zlib = require('zlib');

const PDF_FLAGS = [
    { id: 'pdf_javascript', re: /\/JavaScript|\/JS[\s/<>[\]]/, label: 'Runs JavaScript', detail: 'The document contains JavaScript, which can exploit the reader or fetch a payload.' },
    { id: 'pdf_autoaction', re: /\/OpenAction|\/AA[\s/<>[\]]/, label: 'Acts on open', detail: 'An /OpenAction or additional-actions dictionary runs something as soon as the file is opened.' },
    { id: 'pdf_launch', re: /\/Launch/, label: 'Launch action', detail: 'A /Launch action can start an external program from the document.' },
    { id: 'pdf_embedded', re: /\/EmbeddedFile|\/Filespec/, label: 'Carries embedded files', detail: 'The document embeds other files, the usual way a PDF delivers a payload.' },
    { id: 'pdf_objstm', re: /\/ObjStm/, label: 'Object streams', detail: 'Objects are packed into streams, which hides structure from simple scanners.' },
    { id: 'pdf_xfa', re: /\/XFA/, label: 'XFA form', detail: 'An XFA form is scriptable and is used in targeted attacks.' },
];

const WEIGHTS = { pdf_javascript: 20, pdf_autoaction: 25, pdf_launch: 35, pdf_embedded: 30, pdf_objstm: 5, pdf_xfa: 15, vba_macro: 40, vba_autoexec: 20, vba_shell: 30 };

function pdfDetails(buf) {
    const text = buf.toString('latin1');
    const signals = [];
    const facts = {};
    for (const flag of PDF_FLAGS) {
        const hit = flag.re.test(text);
        facts[flag.id] = hit;
        if (hit) signals.push({ id: flag.id, weight: WEIGHTS[flag.id] || 10, label: flag.label, detail: flag.detail });
    }
    return { kind: 'pdf', facts, signals };
}

/** Read a ZIP entry's bytes, inflating it when it is deflated. */
function readZipEntry(buf, entry) {
    const localOffset = entry.localOffset;
    if (localOffset + 30 > buf.length || buf.readUInt32LE(localOffset) !== 0x04034b50) return null;
    const nameLen = buf.readUInt16LE(localOffset + 26);
    const extraLen = buf.readUInt16LE(localOffset + 28);
    const start = localOffset + 30 + nameLen + extraLen;
    const data = buf.subarray(start, start + entry.compSize);
    if (entry.method === 0) return data;
    try {
        return zlib.inflateRawSync(data, { maxOutputLength: 8 * 1024 * 1024 });
    } catch (e) {
        return null;
    }
}

function readableStrings(buf, min = 4) {
    const out = [];
    let run = '';
    for (let i = 0; i < buf.length; i += 1) {
        const c = buf[i];
        if (c >= 32 && c < 127) run += String.fromCharCode(c);
        else {
            if (run.length >= min) out.push(run);
            run = '';
        }
        if (out.length > 4000) break;
    }
    if (run.length >= min) out.push(run);
    return out;
}

function vbaDetails(sourceText) {
    const lower = sourceText.toLowerCase();
    const signals = [];
    const autoExec = ['AutoOpen', 'Document_Open', 'Workbook_Open', 'Auto_Close', 'Workbook_BeforeClose']
        .filter((k) => lower.includes(k.toLowerCase()));

    signals.push({ id: 'vba_macro', weight: WEIGHTS.vba_macro, label: 'VBA macro project', detail: 'The document carries a VBA project; macros run when the document is opened or content is enabled.' });
    if (autoExec.length) {
        signals.push({ id: 'vba_autoexec', weight: WEIGHTS.vba_autoexec, label: `Auto-exec entry point: ${autoExec.join(', ')}`, detail: 'These run without the user clicking anything.' });
    }
    const shellish = /wscript\.shell|createobject|shell\s*\(|powershell|cmd\.exe/i.test(sourceText);
    if (shellish) {
        signals.push({ id: 'vba_shell', weight: WEIGHTS.vba_shell, label: 'Macro calls the shell', detail: 'The macro source invokes a shell or script host - the usual way a document drops or runs something.' });
    }
    const lines = sourceText.split(/\r?\n/).map((l) => l.trim()).filter(Boolean);
    const interesting = lines.filter((l) => /^(Sub|Private Sub|Public Sub|Function)\b|wscript|createobject|shell|autoopen|document_open|workbook_open|powershell|cmd/i.test(l));
    const excerpt = (interesting.length ? interesting : lines).slice(0, 40).join('\n').slice(0, 4000);

    return { signals, autoExec, excerpt };
}

function zipDetails(buf, entries) {
    const names = entries.map((e) => e.name);
    const vbaEntry = entries.find((e) => /vbaproject\.bin$/i.test(e.name));
    const facts = { kind: 'ooxml', entries: names.length, hasVba: Boolean(vbaEntry), autoExec: [], vbaExcerpt: '' };
    const signals = [];

    if (vbaEntry) {
        const raw = readZipEntry(buf, vbaEntry);
        if (raw) {
            const text = readableStrings(raw).join('\n');
            const vba = vbaDetails(text);
            facts.autoExec = vba.autoExec;
            facts.vbaExcerpt = vba.excerpt;
            signals.push(...vba.signals);
        } else {
            signals.push({ id: 'vba_macro', weight: WEIGHTS.vba_macro, label: 'VBA macro project', detail: 'The package contains vbaProject.bin, which could not be decompressed here.' });
        }
    }

    return { kind: 'ooxml', facts, signals };
}

function ole2Details(buf) {
    const latin = buf.toString('latin1');
    const utf16 = buf.toString('utf16le');
    const both = `${latin}\n${utf16}`;
    const hasVba = /VBA|Macro|ThisDocument|_VBA_PROJECT/i.test(both);
    const facts = { kind: 'ole2', hasVba, autoExec: [], vbaExcerpt: '' };
    const signals = [];
    if (hasVba) {
        const text = readableStrings(buf).join('\n');
        const vba = vbaDetails(text);
        facts.autoExec = vba.autoExec;
        facts.vbaExcerpt = vba.excerpt;
        signals.push(...vba.signals);
    }
    return { kind: 'ole2', facts, signals };
}

/**
 * Deep-parse a file already identified by the heuristics. Returns the facts, a
 * readable detail for the panel, and the signals to fold into the score.
 */
function analyzeDocument(filePath, type, entries = null) {
    let buf;
    try {
        buf = fs.readFileSync(filePath);
        if (buf.length > 64 * 1024 * 1024) return { kind: type, facts: {}, signals: [], note: 'file too large to deep-parse' };
    } catch (e) {
        return { kind: type, facts: {}, signals: [], note: e.message };
    }

    if (type === 'pdf') return pdfDetails(buf);
    if (type === 'zip' && entries) return zipDetails(buf, entries);
    if (type === 'ole2') return ole2Details(buf);
    return { kind: type, facts: {}, signals: [] };
}

module.exports = { analyzeDocument, readableStrings, WEIGHTS };
