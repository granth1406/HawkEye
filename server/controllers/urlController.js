const axios = require("axios");
const ScanReport = require("../models/ScanReport");
const vt = require("../utils/virusTotal");
const heuristics = require("../utils/heuristics");
const rdap = require("../utils/engines/rdap");
const safeFetch = require("../utils/safeFetch");
const userKeys = require("../utils/userKeys");

const SAFE_BROWSING_API =
  process.env.SAFE_BROWSING_BASE || "https://safebrowsing.googleapis.com/v4";

// URL analyses on VirusTotal are queued, so poll a few times for real stats.
// Separate knobs from the file scanner: one setting used to stretch both, and a
// file-sized retry count made every URL scan wait minutes.
const POLL_RETRIES = Number(process.env.VT_URL_POLL_RETRIES || 6);
const POLL_DELAY_MS = Number(process.env.VT_URL_POLL_MS || 3000);

const hostOfUrl = (u) => {
  try { return new URL(u).host; } catch (e) { return u; }
};

function isValidHttpUrl(urlString) {
  try {
    const parsed = new URL(urlString);
    return parsed.protocol === "http:" || parsed.protocol === "https:";
  } catch (e) {
    return false;
  }
}

async function safeBrowsingCheck(url) {
  // The account's own key when it has one, the server's GOOGLE_API_KEY otherwise.
  const key = userKeys.currentKey("safeBrowsing");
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

  try {
    const submit = await vt.submitUrl(url);
    const analysisId = submit?.data?.id;
    if (!analysisId) return { configured: true, stats: null, raw: null, pending: true };

    let analysis = null;
    for (let i = 0; i < POLL_RETRIES; i++) {
      analysis = await vt.getAnalysis(analysisId);
      if (analysis?.data?.attributes?.status === "completed") break;
      if (!analysis) break;
      await new Promise((r) => setTimeout(r, POLL_DELAY_MS));
    }

    const completed = analysis?.data?.attributes?.status === "completed";
    return {
      configured: true,
      stats: analysis?.data?.attributes?.stats || null,
      raw: analysis?.data || null,
      pending: !completed,
    };
  } catch (err) {
    // A rate limit or an outage is not "no detections": say which it was.
    return {
      configured: true,
      stats: null,
      raw: null,
      failed: true,
      reason: err.kind || 'upstream',
      message: err.message,
    };
  }
}

const scanUrl = async (req, res) => {
  // Wall clock from the request to the stored report.
  const startedAt = Date.now();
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

  // Follow the redirects first: the interesting URL is usually the one at the
  // end of the chain. safeFetch checks every hop, so a redirect into 127.0.0.1
  // or 169.254.169.254 is refused and reported, never requested.
  const chain = await safeFetch.resolveChain(trimmed).catch((err) => ({
    start: trimmed,
    final: trimmed,
    hops: [{ url: trimmed, status: null, error: err.message }],
    blocked: null,
    hopCount: 1,
    truncated: false,
  }));
  const finalUrl = chain.final && chain.final !== trimmed ? chain.final : trimmed;

  // The local analysis needs no key, so a URL scan always has an answer. What
  // the engines contributed is reported separately rather than as a hard stop.
  const heuristic = (() => {
    try {
      return heuristics.analyzeUrl(trimmed);
    } catch (err) {
      console.error("[URL] Local heuristics failed:", err.message);
      return { engine: "heuristics", score: 0, verdict: "unknown", signals: [], summary: "the local analysis could not run" };
    }
  })();

  // The final URL gets its own analysis: a shortener that lands on a lookalike
  // must not read as the shortener.
  let finalHeuristic = null;
  if (finalUrl !== trimmed) {
    try {
      finalHeuristic = heuristics.analyzeUrl(finalUrl);
    } catch (e) {
      finalHeuristic = null;
    }
  }

  try {
    // RDAP runs alongside the other engines and is allowed to fail: a slow
    // registry costs the verdict a detail, never the answer.
    const host = (() => {
      try { return new URL(trimmed).hostname; } catch (e) { return null; }
    })();
    const domain = rdap.registrableDomain(host);

    const [safeBrowsing, virusTotal, domainInfo] = await Promise.all([
      safeBrowsingCheck(trimmed).catch((err) => {
        console.error("Safe Browsing error:", err.response?.data || err.message);
        return { configured: userKeys.hasKey("safeBrowsing"), threat: false, raw: null, failed: true };
      }),
      virusTotalCheck(trimmed).catch((err) => {
        console.error("VirusTotal error:", err.message);
        return { configured: vt.isConfigured(), stats: null, raw: null, failed: true, reason: err.kind || 'upstream' };
      }),
      rdap.lookupDomain(domain).catch((err) => ({ ok: false, domain, reason: 'unreachable', message: err.message })),
    ]);

    // A domain registered in the last month is the strongest single phishing
    // signal there is, so it carries real weight in the local score.
    let local = heuristic;
    if (finalHeuristic && finalHeuristic.score > (local.score || 0)) {
      local = {
        ...finalHeuristic,
        summary: `The chain ends at ${hostOfUrl(finalUrl)}, which scores ${finalHeuristic.score}/100: ${finalHeuristic.summary}`,
        signals: [
          ...(local.signals || []),
          ...(finalHeuristic.signals || []).map((sig) => ({ ...sig, label: `${sig.label} (final URL)` })),
        ],
      };
    }
    const ageDays = domainInfo?.ageDays;
    if (typeof ageDays === 'number' && ageDays < 30) {
      const weight = ageDays < 7 ? 35 : ageDays < 30 ? 25 : 0;
      const score = Math.min(100, (local.score || 0) + weight);
      const thresholds = local.thresholds || { suspicious: 30, malicious: 70 };
      const verdict = score >= thresholds.malicious ? 'malicious' : score >= thresholds.suspicious ? 'suspicious' : local.verdict;
      local = {
        ...local,
        score,
        verdict: local.verdict === 'malicious' ? 'malicious' : verdict,
        signals: [
          ...(local.signals || []),
          {
            id: 'domain_new',
            weight,
            label: `Domain registered ${ageDays} day${ageDays === 1 ? '' : 's'} ago`,
            detail: 'Newly registered domains are the standard infrastructure for phishing and malware delivery.',
          },
        ],
      };
    }

    const maliciousCount = virusTotal.stats?.malicious || 0;
    const suspiciousCount = virusTotal.stats?.suspicious || 0;

    // Safe Browsing is a detection, not a score: a match is decisive on its own.
    const vtVerdict =
      safeBrowsing.threat || maliciousCount > 0
        ? "malicious"
        : suspiciousCount > 0
        ? "suspicious"
        : virusTotal.failed || !virusTotal.configured
        ? "unknown"
        : "safe";

    const combined = heuristics.combineVerdicts({
      vtVerdict,
      vtAvailable: Boolean(virusTotal.configured) && !virusTotal.failed,
      heuristic: local,
    });
    const verdict = combined.verdict;

    const doc = await ScanReport.create({ durationMs: Date.now() - startedAt,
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
        heuristics: local,
        domain: domainInfo,
        disagreement: combined.disagreement,
      },
      verdict,
    });

    // Anything the user needs to know about a partial answer goes here, so the
    // screen can say "Safe Browsing only" instead of implying a full scan.
    const warnings = [];
    if (virusTotal.failed) {
      warnings.push(
        virusTotal.reason === 'rate_limited'
          ? 'VirusTotal is rate limiting this server, so only Safe Browsing was checked.'
          : 'VirusTotal could not be reached, so only Safe Browsing was checked.'
      );
    } else if (virusTotal.pending) {
      warnings.push('VirusTotal is still analysing this URL; the verdict comes from Safe Browsing only.');
    }
    if (safeBrowsing.failed) {
      warnings.push('Safe Browsing could not be reached, so the verdict comes from VirusTotal only.');
    }
    if (!virusTotal.configured && !safeBrowsing.configured) {
      warnings.push('No URL engine is configured, so this verdict is the local analysis alone. Add a Safe Browsing and a VirusTotal key in Settings, or set GOOGLE_API_KEY and VT_API_KEY in server/.env.');
    }
    if (chain.blocked) {
      warnings.push(`Hop ${chain.blocked.hop + 1} of the redirect chain was blocked: ${chain.blocked.reason}. The scanner does not follow a link into a private or metadata address.`);
    }
    if (chain.hops.some((h) => h.error && !h.blocked)) {
      warnings.push('One hop of the redirect chain could not be reached, so the chain shown may be short.');
    }
    if (domainInfo && domainInfo.ok === false) {
      warnings.push('The domain registry could not be reached, so domain age is missing from this verdict.');
    }
    for (const note of combined.notes || []) warnings.push(note);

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
        : virusTotal.failed
        ? "unavailable"
        : maliciousCount > 0
        ? `${maliciousCount} detections`
        : "clean",
      stats: virusTotal.stats || null,
      heuristics: local,
      domain: domainInfo || null,
      redirects: {
        start: trimmed,
        final: finalUrl,
        hops: chain.hops,
        hopCount: chain.hopCount,
        truncated: chain.truncated,
        blocked: chain.blocked,
      },
      disagreement: combined.disagreement,
      warnings,
    });
  } catch (error) {
    console.error("URL scan error:", error.response?.data || error.message);
    res.status(500).json({ error: "Error scanning URL" });
  }
};

module.exports = { scanUrl };
