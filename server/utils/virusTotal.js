// utils/virusTotal.js
const axios = require('axios');
const fs = require('fs');
const FormData = require('form-data');
const { URLSearchParams } = require('url');
const userKeys = require('./userKeys');

const API = process.env.VT_API_BASE || 'https://www.virustotal.com/api/v3';

/**
 * A VirusTotal call that failed in a way the caller has to tell the user about.
 * `kind` is what the API layer maps to a status and a message, so a rate limit
 * never gets reported as "the upload failed".
 */
class VirusTotalError extends Error {
    constructor(kind, message, status) {
        super(message);
        this.name = 'VirusTotalError';
        this.kind = kind;
        this.status = status;
    }
}

/**
 * The key to use for the request in flight: the signed-in account's own key if
 * it set one, otherwise the server's VT_API_KEY. Read per call, never captured
 * at load, because it depends on who is asking.
 */
function apiKey() {
    return userKeys.currentKey('virusTotal');
}

/**
 * Generic axios request wrapper.
 * Returns the response body on success, null when VirusTotal answers 404 (which
 * for a hash lookup just means "not cached yet"), and throws VirusTotalError for
 * everything else.
 */
async function vtRequest(method, endpoint, config = {}) {
    const key = apiKey();
    if (!key) {
        throw new VirusTotalError('not_configured', 'VT_API_KEY is not set on this server.', 503);
    }

    const url = `${API}${endpoint}`;
    const headers = { 'x-apikey': key, ...config.headers };
    const timeout = config.timeout || 15000;

    try {
        const res = await axios({ method, url, timeout, ...config, headers });
        return res.data;
    } catch (e) {
        if (e.response) {
            const status = e.response.status;
            if (status === 404) return null;
            if (status === 429) {
                throw new VirusTotalError(
                    'rate_limited',
                    'VirusTotal rate limit reached. The free tier allows 4 requests a minute.',
                    429
                );
            }
            if (status === 401 || status === 403) {
                throw new VirusTotalError('unauthorized', 'VirusTotal rejected this server\'s API key.', 502);
            }
            throw new VirusTotalError('upstream', `VirusTotal answered ${status}.`, 502);
        }
        if (e.code === 'ECONNABORTED') {
            throw new VirusTotalError('timeout', 'VirusTotal did not answer in time.', 504);
        }
        throw new VirusTotalError('network', 'Could not reach VirusTotal.', 502);
    }
}

/** Look up a file hash. null means "not in VirusTotal yet", not a failure. */
async function lookupHash(hash) {
    return vtRequest('get', `/files/${hash}`);
}

async function uploadFile(filePath) {
    const form = new FormData();
    form.append('file', fs.createReadStream(filePath));

    return vtRequest('post', `/files`, {
        data: form,
        headers: { ...form.getHeaders() },
        maxContentLength: Infinity,
        maxBodyLength: Infinity
    });
}

async function submitUrl(url) {
    const params = new URLSearchParams();
    params.append('url', url);

    return vtRequest('post', `/urls`, {
        data: params.toString(),
        headers: { 'Content-Type': 'application/x-www-form-urlencoded' }
    });
}

async function getAnalysis(analysisIdOrResource) {
    return vtRequest('get', `/analyses/${analysisIdOrResource}`);
}

module.exports = {
    lookupHash,
    uploadFile,
    submitUrl,
    getAnalysis,
    isConfigured: () => Boolean(apiKey()),
    VirusTotalError,
};
