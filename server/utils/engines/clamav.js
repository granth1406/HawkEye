/**
 * ClamAV over clamd.
 *
 * A local engine, not a cloud one: no key, no quota, works offline. Configured
 * with CLAMAV_HOST/CLAMAV_PORT (TCP) or CLAMAV_SOCKET (unix socket). When it is
 * not configured, or the daemon is down, the scan carries on and says so - the
 * same contract as VirusTotal being absent.
 */
const net = require('net');

const TIMEOUT_MS = Number(process.env.CLAMAV_TIMEOUT_MS || 15000);

function isConfigured() {
    return Boolean(process.env.CLAMAV_HOST || process.env.CLAMAV_SOCKET);
}

function connect() {
    return new Promise((resolve, reject) => {
        const socket = process.env.CLAMAV_SOCKET
            ? net.createConnection({ path: process.env.CLAMAV_SOCKET })
            : net.createConnection({ host: process.env.CLAMAV_HOST, port: Number(process.env.CLAMAV_PORT || 3310) });
        const timer = setTimeout(() => {
            socket.destroy();
            reject(new Error('clamd did not answer in time'));
        }, TIMEOUT_MS);
        socket.once('connect', () => { clearTimeout(timer); resolve(socket); });
        socket.once('error', (err) => { clearTimeout(timer); reject(err); });
    });
}

/** INSTREAM: send the bytes in chunks, then a zero-length chunk to finish. */
async function scanBuffer(buf) {
    if (!isConfigured()) return { configured: false, ok: false, reason: 'not_configured' };

    let socket;
    try {
        socket = await connect();
    } catch (err) {
        return { configured: true, ok: false, reason: 'unreachable', message: err.message };
    }

    try {
        const reply = await new Promise((resolve, reject) => {
            let data = '';
            const timer = setTimeout(() => reject(new Error('clamd timed out')), TIMEOUT_MS);
            socket.on('data', (chunk) => {
                data += chunk.toString('utf8');
                if (data.includes('\0') || /\n$/.test(data)) {
                    clearTimeout(timer);
                    resolve(data.trim().replace(/\0/g, ''));
                }
            });
            socket.once('error', (err) => { clearTimeout(timer); reject(err); });
            socket.write('zINSTREAM\0');
            const CHUNK = 64 * 1024;
            for (let offset = 0; offset < buf.length; offset += CHUNK) {
                const part = buf.subarray(offset, offset + CHUNK);
                const size = Buffer.alloc(4);
                size.writeUInt32BE(part.length, 0);
                socket.write(size);
                socket.write(part);
            }
            socket.write(Buffer.from([0, 0, 0, 0]));
        });

        socket.end();

        if (/FOUND$/.test(reply)) {
            const signature = reply.split(':')[1]?.replace(/\s*FOUND$/, '').trim() || 'unknown';
            return { configured: true, ok: true, infected: true, signature, raw: reply };
        }
        if (/OK$/.test(reply)) return { configured: true, ok: true, infected: false, raw: reply };
        return { configured: true, ok: false, reason: 'unexpected_reply', message: reply.slice(0, 200) };
    } catch (err) {
        try { socket.destroy(); } catch (e) {}
        return { configured: true, ok: false, reason: 'unreachable', message: err.message };
    }
}

module.exports = { scanBuffer, isConfigured };
