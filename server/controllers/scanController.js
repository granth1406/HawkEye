// scanController.js
const fs = require('fs');
const computeFileHash = require('../utils/hashFile');
const vt = require('../utils/virusTotal');
const ScanReport = require('../models/ScanReport');

// Analysis polling is configurable so tests do not wait minutes for a verdict.
const POLL_RETRIES = Number(process.env.VT_POLL_RETRIES || 36);
const POLL_DELAY_MS = Number(process.env.VT_POLL_DELAY_MS || 5000);

/**
 * Parses the VirusTotal file analysis report to determine a simple verdict.
 */
function parseVtFileVerdict(vtData) {
    try {
        // /files/{hash} reports `last_analysis_stats`; /analyses/{id} reports `stats`.
        const attrs = vtData?.data?.attributes;
        const stats = attrs?.last_analysis_stats || attrs?.stats;
        if (!stats) return 'unknown';

        if (stats.malicious > 0) return 'malicious';
        if (stats.suspicious > 0) return 'suspicious';

        // If safe, return a good verdict
        return 'safe';
    } catch (e) {
        console.error("Error parsing VT file verdict:", e);
        return 'unknown';
    }
}

/**
 * Polls the VirusTotal analysis endpoint until the report is completed or max retries are reached.
 */
async function pollVtFileAnalysis(id, maxRetries = POLL_RETRIES, delay = POLL_DELAY_MS) {
    for (let i = 0; i < maxRetries; i++) {
        const analysis = await vt.getAnalysis(id);

        // Return analysis if status is completed
        if (analysis?.data?.attributes?.status === 'completed') return analysis;

        // If analysis is null, something went wrong (e.g., API key, rate limit), stop polling.
        if (!analysis) return null;

        await new Promise(r => setTimeout(r, delay));
    }
    // Return null if analysis timed out
    return null;
}

function cleanup(filePath) {
    try {
        if (filePath && fs.existsSync(filePath)) fs.unlinkSync(filePath);
    } catch (e) {
        console.error('[SCAN] Could not delete temp file:', e.message);
    }
}

/**
 * Main handler for scanning an uploaded file.
 */
const scanFile = async (req, res) => {
    // req.file is populated by multer
    if (!req.file) return res.status(400).json({ error: 'No file uploaded' });

    const filePath = req.file.path;

    // Without a VirusTotal key there is nothing to scan against - say so instead
    // of polling a dead API for three minutes.
    if (!vt.isConfigured()) {
        cleanup(filePath);
        return res.status(503).json({
            error: 'File scanning is not configured on this server.',
            details: 'Set VT_API_KEY in server/.env (free key at https://www.virustotal.com/gui/join-us) and restart the server.'
        });
    }

    console.log(`[SCAN] Starting file scan: ${req.file.originalname}`);

    try {
        // 1️⃣ Compute file hash
        const hash = await computeFileHash(filePath);
        console.log(`[SCAN] File hash (SHA256): ${hash}`);

        let vtResult = null;
        let analysisId = null;

        // 2️⃣ Lookup by hash first (fastest, and does not spend upload quota)
        console.log(`[SCAN] Looking up hash in VirusTotal cache...`);
        vtResult = await vt.lookupHash(hash);

        if (vtResult) {
            console.log(`[SCAN] Hash found in cache`);
        } else {
            console.log(`[SCAN] Hash not in cache, uploading file to VirusTotal...`);
            const uploadRes = await vt.uploadFile(filePath);

            if (!uploadRes) {
                cleanup(filePath);
                return res.status(502).json({
                    error: 'VirusTotal did not accept the file.',
                    details: 'The upload failed. Check that VT_API_KEY is valid and the file is under 32 MB.'
                });
            }

            analysisId = uploadRes?.data?.id || uploadRes?.id;
            console.log(`[SCAN] Analysis ID: ${analysisId}`);

            if (analysisId) {
                console.log(`[SCAN] Polling VirusTotal for analysis results...`);
                vtResult = await pollVtFileAnalysis(analysisId);
                if (!vtResult) {
                    cleanup(filePath);
                    return res.status(504).json({
                        error: 'VirusTotal analysis is taking longer than expected.',
                        details: 'The scan is still running on VirusTotal. Try the same file again in a minute.'
                    });
                }
            } else {
                vtResult = uploadRes;
            }
        }

        const verdict = parseVtFileVerdict(vtResult);
        console.log(`[SCAN] Verdict: ${verdict}`);

        // 3️⃣ Save report and respond
        const doc = await ScanReport.create({
            userId: req.user?.id || req.userId,
            type: 'file',
            target: req.file.originalname,
            hash,
            result: vtResult,
            verdict
        });

        cleanup(filePath);
        console.log(`[SCAN] Scan completed`);

        res.json({ id: doc._id, verdict, result: vtResult, hash });

    } catch (err) {
        console.error("[SCAN] Error during file scan:", err.message);
        cleanup(filePath);
        res.status(500).json({ error: 'File scan failed', details: err.message });
    }
};

module.exports = { scanFile };
