/**
 * Unit tests for the local heuristics, built from hand-made fixtures.
 *
 * Every heuristic is tested twice: a fixture that should fire it, and one that
 * should not. The fixtures are generated here rather than committed, so each one
 * is exactly the bytes the test claims it is.
 *
 * Run: node scripts/heuristic-tests.js
 */
const fs = require('fs');
const os = require('os');
const path = require('path');
const { analyzeFile, analyzeUrl, combineVerdicts } = require('../utils/heuristics');

const DIR = fs.mkdtempSync(path.join(os.tmpdir(), 'hawkeye-heuristics-'));
let pass = 0;
const failures = [];
const check = (name, ok, detail = '') => {
    if (ok) {
        pass += 1;
        console.log(`PASS  ${name}${detail ? '  — ' + detail : ''}`);
    } else {
        failures.push(name);
        console.log(`FAIL  ${name}${detail ? '  — ' + detail : ''}`);
    }
};

const { buildPe, buildZip, buildPdf, randomBytes } = require('./heuristic-fixtures');

function writeFixture(name, buf) {
    const p = path.join(DIR, name);
    fs.writeFileSync(p, buf);
    return p;
}

const ids = (r) => r.signals.map((s) => s.id);

(async () => {
    /* ---------------- PE ---------------- */
    const cleanPe = await analyzeFile(writeFixture('app.exe', buildPe()), 'app.exe');
    const packedPe = await analyzeFile(writeFixture('packed.exe', buildPe({ packed: true })), 'packed.exe');

    check('clean PE: no packed-signal', !ids(cleanPe).includes('entropy_packed'), ids(cleanPe).join(',') || 'no signals');
    check('clean PE: standard sections not flagged', !ids(cleanPe).includes('pe_nonstandard_sections'));
    check('clean PE: no RWX signal', !ids(cleanPe).includes('pe_rwx_section'));
    check('clean PE: entry point inside a section', !ids(cleanPe).includes('pe_entrypoint_outside'));
    check('clean PE: unsigned is the one expected signal', ids(cleanPe).includes('pe_unsigned'), `score ${cleanPe.score}`);

    check('packed PE: packed section flagged', ids(packedPe).includes('entropy_packed'));
    check('packed PE: non-standard section names flagged', ids(packedPe).includes('pe_nonstandard_sections'));
    check('packed PE: RWX section flagged', ids(packedPe).includes('pe_rwx_section'));
    check('packed PE: zero timestamp flagged', ids(packedPe).includes('pe_zero_timestamp'));
    check('packed PE: entry point outside sections flagged', ids(packedPe).includes('pe_entrypoint_outside'));
    check('packed PE: score is in the malicious band', packedPe.verdict === 'malicious', `score ${packedPe.score}`);
    check('packed PE: every signal carries a reason', packedPe.signals.every((s) => s.detail && s.detail.length > 20));

    /* ---------------- Office ---------------- */
    const docm = buildZip([
        { name: '[Content_Types].xml', data: '<Types/>' },
        { name: 'word/document.xml', data: '<w:document/>' },
        { name: 'word/vbaProject.bin', data: randomBytes(512) },
    ]);
    const docx = buildZip([
        { name: '[Content_Types].xml', data: '<Types/>' },
        { name: 'word/document.xml', data: '<w:document>Hello</w:document>' },
    ]);
    const macroDoc = await analyzeFile(writeFixture('invoice.docm', docm), 'invoice.docm');
    const cleanDoc = await analyzeFile(writeFixture('report.docx', docx), 'report.docx');
    check('docm: macro project flagged', ids(macroDoc).includes('office_macro'), ids(macroDoc).join(','));
    check('docm: verdict suspicious or worse', ['suspicious', 'malicious'].includes(macroDoc.verdict), `${macroDoc.verdict} ${macroDoc.score}`);
    check('docx: no macro signal', !ids(cleanDoc).includes('office_macro'));
    check('docx: score low', cleanDoc.score < 40, `score ${cleanDoc.score}`);
    check('docx: extension matches the bytes', !ids(cleanDoc).includes('extension_mismatch'));

    /* ---------------- archives ---------------- */
    const zipExe = buildZip([
        { name: 'readme.txt', data: 'hello' },
        { name: 'setup.exe', data: buildPe({ packed: true }) },
    ]);
    const zipWithExe = await analyzeFile(writeFixture('bundle.zip', zipExe), 'bundle.zip');
    check('zip with an exe: executable inside flagged', ids(zipWithExe).includes('archive_contains_executable'), ids(zipWithExe).join(','));
    check('zip with an exe: stored PE detected', ids(zipWithExe).includes('archive_contains_embedded_pe'));

    const encZip = buildZip([{ name: 'secret.pdf', data: 'x' }], { encrypted: true });
    const encrypted = await analyzeFile(writeFixture('locked.zip', encZip), 'locked.zip');
    check('encrypted zip: flagged', ids(encrypted).includes('encrypted_archive'));

    const nested = buildZip([{ name: 'inner.zip', data: buildZip([{ name: 'a.txt', data: 'a' }]) }]);
    const nestedZip = await analyzeFile(writeFixture('nested.zip', nested), 'nested.zip');
    check('nested archive: flagged', ids(nestedZip).includes('nested_archive'));

    /* ---------------- PDF ---------------- */
    const pdfPe = await analyzeFile(writeFixture('dropper.pdf', buildPdf({ withPe: true })), 'dropper.pdf');
    const pdfJs = await analyzeFile(writeFixture('scripted.pdf', buildPdf({ withJs: true })), 'scripted.pdf');
    const plainPdf = await analyzeFile(writeFixture('plain.pdf', buildPdf()), 'plain.pdf');
    check('pdf with an embedded PE: flagged', ids(pdfPe).includes('embedded_pe_in_pdf'), ids(pdfPe).join(','));
    check('pdf with an embedded PE: malicious band', pdfPe.verdict === 'malicious', `score ${pdfPe.score}`);
    check('pdf with JavaScript: flagged', ids(pdfJs).includes('pdf_javascript'));
    check('plain pdf: no embedded-PE signal', !ids(plainPdf).includes('embedded_pe_in_pdf'));

    /* ---------------- names and scripts ---------------- */
    const hta = await analyzeFile(writeFixture('invoice.pdf.hta', Buffer.from('<html><script>alert(1)</script></html>')), 'invoice.pdf.hta');
    check('double extension: flagged', ids(hta).includes('double_extension'), ids(hta).join(','));
    check('script type: flagged', ids(hta).includes('risky_script_type'));

    const renamed = await analyzeFile(writeFixture('photo.jpg', buildPe({ packed: true })), 'photo.jpg');
    check('PE renamed .jpg: extension mismatch flagged', ids(renamed).includes('extension_mismatch'));

    const ps = Buffer.from('powershell.exe -nop -w hidden -enc SQBFAFgAIAAoAE4AZQB3AC0ATwBiAGoAZQBjAHQAKQ==\r\n');
    const psFile = await analyzeFile(writeFixture('run.ps1', ps), 'run.ps1');
    check('encoded powershell: flagged', ids(psFile).includes('powershell_encoded'), ids(psFile).join(','));

    const txt = await analyzeFile(writeFixture('notes.txt', Buffer.from('meeting notes, nothing else here\n'.repeat(20))), 'notes.txt');
    check('plain text: no signals, not called clean', txt.score === 0 && txt.verdict === 'unknown', `${txt.verdict} ${txt.score}`);

    /* ---------------- URL ---------------- */
    const badUrl = analyzeUrl('http://paypa1-secure.login.verify.example.top/account.pdf.exe?x=YWJjZGVmZ2hpamtsbW5vcHFyc3R1dnd4eXoxMjM0NTY3ODkw');
    check('url: brand lookalike flagged', ids(badUrl).includes('brand_lookalike'), ids(badUrl).join(','));
    check('url: double extension in path flagged', ids(badUrl).includes('double_extension_path'));

    const ipUrl = analyzeUrl('http://192.168.1.10:8080/x');
    check('url: raw IP flagged', ids(ipUrl).includes('raw_ip_host'));
    check('url: non-standard port flagged', ids(ipUrl).includes('nonstandard_port'));

    const puny = analyzeUrl('https://xn--pypal-4ve.com/login');
    check('url: punycode flagged', ids(puny).includes('punycode'));

    const short = analyzeUrl('https://bit.ly/abc123');
    check('url: shortener flagged', ids(short).includes('shortener'));

    const good = analyzeUrl('https://github.com/granth1406/HawkEye');
    check('url: a normal URL scores zero', good.score === 0 && good.verdict === 'unknown', `${good.verdict} ${good.score}`);

    /* ---------------- combining with the engines ---------------- */
    const vtSafe = combineVerdicts({ vtVerdict: 'safe', vtAvailable: true, heuristic: packedPe });
    check('combine: VT clean + strong heuristics is not called safe', vtSafe.verdict === 'suspicious', vtSafe.verdict);
    check('combine: that disagreement is named', vtSafe.disagreement === 'heuristics-only', String(vtSafe.disagreement));

    const vtMalicious = combineVerdicts({ vtVerdict: 'malicious', vtAvailable: true, heuristic: cleanPe });
    check('combine: VT detection is never overruled by a low score', vtMalicious.verdict === 'malicious');

    const noVt = combineVerdicts({ vtVerdict: null, vtAvailable: false, heuristic: txt });
    check('combine: no engines + low score stays unknown', noVt.verdict === 'unknown');

    const noVtBad = combineVerdicts({ vtVerdict: null, vtAvailable: false, heuristic: packedPe });
    check('combine: no engines + strong heuristics can flag', noVtBad.verdict === 'malicious');

    /* ---------------- speed ---------------- */
    const big = Buffer.alloc(30 * 1024 * 1024, 0x41);
    randomBytes(1024).copy(big, 0);
    const bigPath = writeFixture('big.bin', big);
    const started = Date.now();
    let ticks = 0;
    const timer = setInterval(() => (ticks += 1), 10);
    const bigResult = await analyzeFile(bigPath, 'big.bin');
    clearInterval(timer);
    const elapsed = Date.now() - started;
    check('30 MB file analysed in under 2.5s', elapsed < 2500, `${elapsed}ms`);
    check('30 MB file did not block the event loop', ticks >= 3, `${ticks} timer ticks during the analysis`);
    check('30 MB file still returns a score', typeof bigResult.score === 'number', `score ${bigResult.score}`);

    fs.rmSync(DIR, { recursive: true, force: true });
    console.log(`\n${pass}/${pass + failures.length} checks passed`);
    if (failures.length) {
        console.log('Failed checks:\n - ' + failures.join('\n - '));
        process.exit(1);
    }
})();
