/**
 * Hand-built fixtures for the heuristic tests and the end-to-end checks.
 *
 * Generated rather than committed so each file is exactly the bytes the test
 * claims it is: a packed PE really is packed, a docm really has a vbaProject.
 */
const crypto = require('crypto');

function randomBytes(n) {
    return crypto.randomBytes(n);
}

/** A small but structurally valid PE. `packed` flips every anomaly on. */
function buildPe({ packed = false } = {}) {
    const eLfanew = 0x80;
    const optionalSize = 224;
    const sectionCount = 2;
    const buf = Buffer.alloc(0x400 + 0x200 * 2);

    buf.write('MZ', 0, 'latin1');
    buf.writeUInt32LE(eLfanew, 0x3c);
    buf.write('PE\0\0', eLfanew, 'latin1');

    const coff = eLfanew + 4;
    buf.writeUInt16LE(0x14c, coff);            // machine i386
    buf.writeUInt16LE(sectionCount, coff + 2);
    buf.writeUInt32LE(packed ? 0 : 0x65a1b2c3, coff + 4); // TimeDateStamp
    buf.writeUInt16LE(optionalSize, coff + 16);

    const opt = eLfanew + 24;
    buf.writeUInt16LE(0x10b, opt);             // PE32
    buf.writeUInt32LE(packed ? 0x999999 : 0x1000, opt + 16); // AddressOfEntryPoint
    // Data directory 4 (certificate table) sits at opt + 96 for PE32.
    buf.writeUInt32LE(0, opt + 96 + 4);        // certificate size: 0 = unsigned

    const sectionStart = opt + optionalSize;
    const sections = packed
        ? [
            { name: '.packd', rawSize: 0x200, rawPointer: 0x400, characteristics: 0xe0000040, virtualAddress: 0x1000, virtualSize: 0x200 },
            { name: 'zzz', rawSize: 0x200, rawPointer: 0x600, characteristics: 0x40000040, virtualAddress: 0x2000, virtualSize: 0x200 },
        ]
        : [
            { name: '.text', rawSize: 0x200, rawPointer: 0x400, characteristics: 0x60000020, virtualAddress: 0x1000, virtualSize: 0x200 },
            { name: '.rdata', rawSize: 0x200, rawPointer: 0x600, characteristics: 0x40000040, virtualAddress: 0x2000, virtualSize: 0x200 },
        ];

    sections.forEach((s, i) => {
        const off = sectionStart + i * 40;
        buf.write(s.name, off, 'latin1');
        buf.writeUInt32LE(s.virtualSize, off + 8);
        buf.writeUInt32LE(s.virtualAddress, off + 12);
        buf.writeUInt32LE(s.rawSize, off + 16);
        buf.writeUInt32LE(s.rawPointer, off + 20);
        buf.writeUInt32LE(s.characteristics, off + 36);
    });

    // Section bodies: normal code is repetitive (low entropy), a packed section is not.
    if (packed) {
        randomBytes(0x200).copy(buf, 0x400);
        randomBytes(0x200).copy(buf, 0x600);
    } else {
        for (let i = 0; i < 0x200; i += 1) {
            buf[0x400 + i] = i % 16;
            buf[0x600 + i] = 0x90;
        }
    }
    return buf;
}

/* Minimal ZIP writer: stored entries, real CRCs, central directory, EOCD. */
const CRC_TABLE = (() => {
    const table = new Int32Array(256);
    for (let n = 0; n < 256; n += 1) {
        let c = n;
        for (let k = 0; k < 8; k += 1) c = c & 1 ? 0xedb88320 ^ (c >>> 1) : c >>> 1;
        table[n] = c;
    }
    return table;
})();

function crc32(buf) {
    let c = 0 ^ -1;
    for (let i = 0; i < buf.length; i += 1) c = (c >>> 8) ^ CRC_TABLE[(c ^ buf[i]) & 0xff];
    return (c ^ -1) >>> 0;
}

function buildZip(entries, { encrypted = false } = {}) {
    const locals = [];
    const centrals = [];
    let offset = 0;
    for (const entry of entries) {
        const name = Buffer.from(entry.name, 'utf8');
        const data = Buffer.isBuffer(entry.data) ? entry.data : Buffer.from(entry.data);
        const flags = encrypted ? 0x1 : 0;
        const crc = crc32(data);

        const local = Buffer.alloc(30);
        local.writeUInt32LE(0x04034b50, 0);
        local.writeUInt16LE(20, 4);
        local.writeUInt16LE(flags, 6);
        local.writeUInt16LE(0, 8);       // stored
        local.writeUInt32LE(crc, 14);
        local.writeUInt32LE(data.length, 18);
        local.writeUInt32LE(data.length, 22);
        local.writeUInt16LE(name.length, 26);
        local.writeUInt16LE(0, 28);
        locals.push(local, name, data);

        const central = Buffer.alloc(46);
        central.writeUInt32LE(0x02014b50, 0);
        central.writeUInt16LE(20, 4);
        central.writeUInt16LE(20, 6);
        central.writeUInt16LE(flags, 8);
        central.writeUInt16LE(0, 10);
        central.writeUInt32LE(crc, 16);
        central.writeUInt32LE(data.length, 20);
        central.writeUInt32LE(data.length, 24);
        central.writeUInt16LE(name.length, 28);
        central.writeUInt32LE(offset, 42);
        centrals.push(central, name);

        offset += local.length + name.length + data.length;
    }
    const cd = Buffer.concat(centrals);
    const eocd = Buffer.alloc(22);
    eocd.writeUInt32LE(0x06054b50, 0);
    eocd.writeUInt16LE(entries.length, 8);
    eocd.writeUInt16LE(entries.length, 10);
    eocd.writeUInt32LE(cd.length, 12);
    eocd.writeUInt32LE(offset, 16);
    return Buffer.concat([...locals, cd, eocd]);
}

function buildPdf({ withPe = false, withJs = false } = {}) {
    const head = Buffer.from('%PDF-1.7\n1 0 obj\n<< /Type /Catalog >>\nendobj\n', 'latin1');
    const js = withJs ? Buffer.from('4 0 obj\n<< /S /JavaScript /JS (app.alert(1)) >>\nendobj\n', 'latin1') : Buffer.alloc(0);
    const pe = withPe ? buildPe({ packed: true }) : Buffer.alloc(0);
    const tail = Buffer.from('\ntrailer\n<< /Root 1 0 R >>\n%%EOF\n', 'latin1');
    return Buffer.concat([head, js, pe, tail]);
}


module.exports = { buildPe, buildZip, buildPdf, crc32, randomBytes };
