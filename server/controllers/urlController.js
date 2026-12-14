const axios = require("axios");
const ScanReport = require("../models/ScanReport");
const vt = require("../utils/virusTotal");

const SAFE_BROWSING_API =
  process.env.SAFE_BROWSING_BASE || "https://safebrowsing.googleapis.com/v4";

// URL analyses on VirusTotal are queued, so poll a few times for real stats.
const POLL_RETRIES = Number(process.env.VT_POLL_RETRIES || 6);
const POLL_DELAY_MS = Number(process.env.VT_POLL_DELAY_MS || 3000);

function isValidHttpUrl(urlString) {
  try {
    const parsed = new URL(urlString);
    return parsed.protocol === "http:" || parsed.protocol === "https:";
  } catch (e) {
    return false;
  }
}

async function safeBrowsingCheck(url) {
  const key = process.env.GOOGLE_API_KEY;
  if (!key) return { configured: false, threat: false, raw: null };

  // Safe Browsing answers 204 No Content when nothing matches.
  const res = await axios.post(
    `${SAFE_BROWSING_API}/threatMatches:find?key=${key}`,
    {
      client: { clientId: "HawkEye", clientVersion: "1.0.0" },
      threatInfo: {
        threatTypes: [
          "MALWARE",
          "SOCIAL_ENGINEERING",
          "UNWANTED_SOFTWARE",
          "POTENTIALLY_HARMFUL_APPLICATION",
        ],
        platformTypes: ["ANY_PLATFORM"],
        threatEntryTypes: ["URL"],
        threatEntries: [{ url }],
      },
    },
    { timeout: 15000 }
  );

  const matches = res.data?.matches || [];
  return { configured: true, threat: matches.length > 0, raw: res.data || null };
}

async function virusTotalCheck(url) {
  if (!vt.isConfigured()) return { configured: false, stats: null, raw: null };

  const submit = await vt.submitUrl(url);
  const analysisId = submit?.data?.id;
  if (!analysisId) return { configured: true, stats: null, raw: null };

  let analysis = null;
  for (let i = 0; i < POLL_RETRIES; i++) {
    analysis = await vt.getAnalysis(analysisId);
    const status = analysis?.data?.attributes?.status;
    if (status === "completed") break;
    if (!analysis) break;
    await new Promise((r) => setTimeout(r, POLL_DELAY_MS));
  }

  return {
    configured: true,
    stats: analysis?.data?.attributes?.stats || null,
    raw: analysis?.data || null,
  };
}

const scanUrl = async (req, res) => {
  const { url } = req.body || {};
  if (!url || typeof url !== "string") {
    return res.status(400).json({ error: "URL is required" });
  }

  const trimmed = url.trim();
  if (!isValidHttpUrl(trimmed)) {
    return res
      .status(400)
      .json({ error: "URL is incorrect. Please provide a valid URL (e.g., https://example.com)" });
  }

  if (!process.env.GOOGLE_API_KEY && !vt.isConfigured()) {
    return res.status(503).json({
      error: "URL scanning is not configured on this server.",
      details:
        "Set GOOGLE_API_KEY and/or VT_API_KEY in server/.env and restart the server.",
    });
  }

  try {
    const [safeBrowsing, virusTotal] = await Promise.all([
      safeBrowsingCheck(trimmed).catch((err) => {
        console.error("Safe Browsing error:", err.response?.data || err.message);
        return { configured: Boolean(process.env.GOOGLE_API_KEY), threat: false, raw: null, failed: true };
      }),
      virusTotalCheck(trimmed).catch((err) => {
        console.error("VirusTotal error:", err.message);
        return { configured: vt.isConfigured(), stats: null, raw: null, failed: true };
      }),
    ]);

    const maliciousCount = virusTotal.stats?.malicious || 0;
    const suspiciousCount = virusTotal.stats?.suspicious || 0;

    let verdict = "safe";
    if (safeBrowsing.threat || maliciousCount > 0) {
      verdict = "malicious";
    } else if (suspiciousCount > 0) {
      verdict = "suspicious";
    } else if (!safeBrowsing.configured && !virusTotal.configured) {
      verdict = "unknown";
    } else if (safeBrowsing.failed && virusTotal.failed) {
      verdict = "unknown";
    }

    const doc = await ScanReport.create({
      userId: req.user?.id || req.userId,
      type: "url",
      target: trimmed,
      result: {
        safeBrowsing: safeBrowsing.raw,
        virusTotal: virusTotal.raw,
      },
      details: {
        safeBrowsingConfigured: safeBrowsing.configured,
        virusTotalConfigured: virusTotal.configured,
        maliciousCount,
        suspiciousCount,
      },
      verdict,
    });

    res.json({
      id: doc._id,
      verdict,
      safeBrowsing: !safeBrowsing.configured
        ? "not-configured"
        : safeBrowsing.threat
        ? "threat-found"
        : "clean",
      virusTotal: !virusTotal.configured
        ? "not-configured"
        : maliciousCount > 0
        ? `${maliciousCount} detections`
        : "clean",
      stats: virusTotal.stats || null,
    });
  } catch (error) {
    console.error("URL scan error:", error.response?.data || error.message);
    res.status(500).json({ error: "Error scanning URL" });
  }
};

module.exports = { scanUrl };
