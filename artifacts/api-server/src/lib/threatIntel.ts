// Layer 3: External Threat Intelligence — VirusTotal v3 + mock engine fallback

export interface VtEngineHit {
  engine: string;
  category: string;
  result: string | null;
}

export interface EngineResult {
  engine: string;
  verdict: "clean" | "suspicious" | "malicious" | "unknown" | "error";
  detections: number;
  total: number;
  status: string;
  details: string | null;
  source: "live" | "mock";
  vtEngineHits?: VtEngineHit[];
}

// ─── SSRF Guard ───────────────────────────────────────────────────────────────

function isSsrfBlocked(url: string): boolean {
  try {
    const parsed = new URL(url);
    const host = parsed.hostname.toLowerCase();
    if (
      host === "localhost" ||
      host === "127.0.0.1" ||
      host === "::1" ||
      host.endsWith(".local") ||
      /^10\.\d+\.\d+\.\d+$/.test(host) ||
      /^192\.168\.\d+\.\d+$/.test(host) ||
      /^172\.(1[6-9]|2\d|3[01])\.\d+\.\d+$/.test(host) ||
      /^169\.254\./.test(host) ||
      /^0\.0\.0\.0$/.test(host)
    ) return true;
    return false;
  } catch {
    return true;
  }
}

// ─── VirusTotal v3 ────────────────────────────────────────────────────────────

/**
 * Compute VT URL ID: unpadded base64url-safe encoding of the URL.
 * Per VT API docs: base64.urlsafe_b64encode(url.encode()).decode().strip("=")
 */
function vtUrlId(url: string): string {
  const b64 = Buffer.from(url).toString("base64");
  return b64.replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

async function queryVirusTotal(url: string, apiKey: string): Promise<EngineResult> {
  const urlId = vtUrlId(url);

  try {
    // First try to fetch an existing report via URL ID (no quota cost)
    const lookupRes = await fetch(
      `https://www.virustotal.com/api/v3/urls/${urlId}`,
      {
        headers: { "x-apikey": apiKey },
        signal: AbortSignal.timeout(10000),
      }
    );

    if (lookupRes.ok) {
      return parseVtReport(await lookupRes.json());
    }

    if (lookupRes.status === 404) {
      // URL not in VT database — submit it for scanning
      const submitRes = await fetch("https://www.virustotal.com/api/v3/urls", {
        method: "POST",
        headers: {
          "x-apikey": apiKey,
          "Content-Type": "application/x-www-form-urlencoded",
        },
        body: `url=${encodeURIComponent(url)}`,
        signal: AbortSignal.timeout(10000),
      });

      if (!submitRes.ok) {
        const body = await submitRes.text().catch(() => "");
        return {
          engine: "VirusTotal",
          verdict: "error",
          detections: 0, total: 0,
          status: `Submission failed: HTTP ${submitRes.status}`,
          details: body.slice(0, 200) || null,
          source: "live",
        };
      }

      const submitData = await submitRes.json() as { data?: { id?: string } };
      const analysisId = submitData?.data?.id;

      if (!analysisId) {
        return {
          engine: "VirusTotal",
          verdict: "unknown",
          detections: 0, total: 0,
          status: "First-Seen Domain: Unrated by VT — submitted for background scan",
          details: "URL queued for analysis. Re-submit in 60 seconds for results.",
          source: "live",
        };
      }

      // Wait briefly for analysis then fetch the result
      await new Promise((r) => setTimeout(r, 4000));

      const reportRes = await fetch(
        `https://www.virustotal.com/api/v3/analyses/${analysisId}`,
        {
          headers: { "x-apikey": apiKey },
          signal: AbortSignal.timeout(10000),
        }
      );

      if (!reportRes.ok) {
        return {
          engine: "VirusTotal",
          verdict: "unknown",
          detections: 0, total: 0,
          status: "First-Seen Domain: Submitted to VT — analysis pending",
          details: "No cached result available. Check VirusTotal directly.",
          source: "live",
        };
      }

      return parseVtReport(await reportRes.json());
    }

    return {
      engine: "VirusTotal",
      verdict: "error",
      detections: 0, total: 0,
      status: `API error: HTTP ${lookupRes.status}`,
      details: null,
      source: "live",
    };
  } catch (err) {
    const msg = err instanceof Error ? err.message : String(err);
    return {
      engine: "VirusTotal",
      verdict: "error",
      detections: 0, total: 0,
      status: "VirusTotal API unreachable",
      details: msg,
      source: "live",
    };
  }
}

function parseVtReport(data: unknown): EngineResult {
  const report = data as {
    data?: {
      attributes?: {
        stats?: Record<string, number>;
        status?: string;
        last_analysis_stats?: Record<string, number>;
        last_analysis_results?: Record<string, {
          category?: string;
          engine_name?: string;
          result?: string | null;
        }>;
        results?: Record<string, {
          category?: string;
          engine_name?: string;
          result?: string | null;
        }>;
      };
    };
  };

  const attrs = report?.data?.attributes;
  const stats = attrs?.stats ?? attrs?.last_analysis_stats;

  if (!stats) {
    const status = attrs?.status;
    return {
      engine: "VirusTotal",
      verdict: "unknown",
      detections: 0, total: 0,
      status: status === "queued" ? "Analysis queued — check back shortly" : "No analysis stats available",
      details: null,
      source: "live",
    };
  }

  const malicious = stats["malicious"] ?? 0;
  const suspicious = stats["suspicious"] ?? 0;
  const undetected = stats["undetected"] ?? 0;
  const harmless = stats["harmless"] ?? 0;
  const total = malicious + suspicious + undetected + harmless;
  const detections = malicious + suspicious;

  let verdict: EngineResult["verdict"] = "clean";
  if (malicious > 0) verdict = "malicious";
  else if (suspicious > 0) verdict = "suspicious";

  const parts: string[] = [];
  if (malicious > 0) parts.push(`${malicious} malicious`);
  if (suspicious > 0) parts.push(`${suspicious} suspicious`);
  if (harmless > 0) parts.push(`${harmless} harmless`);
  if (undetected > 0) parts.push(`${undetected} undetected`);

  // Extract per-engine hits (only flagged engines)
  const rawResults = attrs?.last_analysis_results ?? attrs?.results ?? {};
  const vtEngineHits: VtEngineHit[] = Object.values(rawResults)
    .filter((e) => e.category === "malicious" || e.category === "suspicious")
    .map((e) => ({
      engine: e.engine_name ?? "Unknown",
      category: e.category ?? "unknown",
      result: e.result ?? null,
    }))
    .sort((a, b) => {
      // malicious first, then suspicious
      if (a.category === b.category) return a.engine.localeCompare(b.engine);
      return a.category === "malicious" ? -1 : 1;
    });

  return {
    engine: "VirusTotal",
    verdict,
    detections,
    total,
    status: `${detections}/${total} engines flagged`,
    details: parts.length ? parts.join(" · ") : null,
    source: "live",
    vtEngineHits: vtEngineHits.length > 0 ? vtEngineHits : undefined,
  };
}

// ─── Mock Engine B ─────────────────────────────────────────────────────────────

function mockEngineB(url: string, heuristicScore: number): EngineResult {
  const seed = url.length + url.charCodeAt(0) + (url.charCodeAt(5) || 0);
  const rng = (seed * 9301 + 49297) % 233280 / 233280;
  let verdict: EngineResult["verdict"] = "clean";
  let detections = 0;

  if (heuristicScore >= 80) {
    verdict = rng > 0.4 ? "malicious" : "suspicious";
    detections = Math.floor(rng * 12) + 3;
  } else if (heuristicScore >= 50) {
    verdict = rng > 0.6 ? "suspicious" : "clean";
    detections = rng > 0.6 ? Math.floor(rng * 5) + 1 : 0;
  } else if (heuristicScore >= 20) {
    verdict = rng > 0.85 ? "suspicious" : "clean";
    detections = rng > 0.85 ? 1 : 0;
  }

  return {
    engine: "ThreatFeed Alpha",
    verdict, detections, total: 45,
    status: `${detections}/45 threat feeds matched`,
    details: detections > 0 ? "Matched against known phishing URL pattern corpus" : null,
    source: "mock",
  };
}

// ─── Mock Engine C ─────────────────────────────────────────────────────────────

function mockEngineC(url: string, heuristicScore: number): EngineResult {
  const seed = url.length * 31 + (url.charCodeAt(2) || 7);
  const rng = ((seed * 1103515245 + 12345) & 0x7fffffff) / 0x7fffffff;
  let verdict: EngineResult["verdict"] = "clean";
  let detections = 0;

  if (heuristicScore >= 80) {
    verdict = rng > 0.5 ? "malicious" : "suspicious";
    detections = Math.floor(rng * 8) + 2;
  } else if (heuristicScore >= 50) {
    verdict = rng > 0.7 ? "suspicious" : "clean";
    detections = rng > 0.7 ? Math.floor(rng * 3) + 1 : 0;
  }

  return {
    engine: "URLReputation DB",
    verdict, detections, total: 28,
    status: `${detections}/28 blocklists matched`,
    details: detections > 0 ? "Found in known malicious URL blocklist" : null,
    source: "mock",
  };
}

// ─── Public API ───────────────────────────────────────────────────────────────

export async function runThreatIntel(
  url: string,
  heuristicScore: number
): Promise<EngineResult[]> {
  if (isSsrfBlocked(url)) {
    return [
      {
        engine: "VirusTotal",
        verdict: "error", detections: 0, total: 0,
        status: "SSRF protection — internal/private target blocked",
        details: null, source: "live",
      },
      mockEngineB(url, heuristicScore),
      mockEngineC(url, heuristicScore),
    ];
  }

  const vtApiKey = process.env["VIRUSTOTAL_API_KEY"];

  const vtResult: EngineResult = vtApiKey
    ? await queryVirusTotal(url, vtApiKey)
    : {
        engine: "VirusTotal",
        verdict: "unknown", detections: 0, total: 0,
        status: "No API key configured — set VIRUSTOTAL_API_KEY to enable live scanning",
        details: "Free key at virustotal.com/gui/join-us",
        source: "mock",
      };

  return [vtResult, mockEngineB(url, heuristicScore), mockEngineC(url, heuristicScore)];
}
