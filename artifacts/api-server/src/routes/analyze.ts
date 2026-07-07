import { Router, type IRouter } from "express";
import { runStaticChecks, computeVerdict } from "../lib/heuristics.js";
import { checkSsl, checkDns } from "../lib/network.js";
import { runThreatIntel } from "../lib/threatIntel.js";
import { AnalyzeUrlBody } from "@workspace/api-zod";

const router: IRouter = Router();

const PRIVATE_HOST_RE = /^(localhost|127\.|0\.0\.0\.0|::1|10\.|192\.168\.|172\.(1[6-9]|2\d|3[01])\.)/i;

function isBlockedHost(hostname: string): boolean {
  return PRIVATE_HOST_RE.test(hostname) || hostname.endsWith(".local");
}

router.post("/analyze", async (req, res): Promise<void> => {
  const parsed = AnalyzeUrlBody.safeParse(req.body);
  if (!parsed.success) {
    res.status(400).json({ error: parsed.error.message });
    return;
  }

  const { url } = parsed.data;

  let parsedUrl: URL;
  try {
    parsedUrl = new URL(url);
  } catch {
    res.status(400).json({ error: "Invalid URL format. Please include a valid protocol (e.g. https://)." });
    return;
  }

  if (isBlockedHost(parsedUrl.hostname)) {
    res.status(400).json({ error: "Target URL resolves to a blocked internal/private address (SSRF protection)." });
    return;
  }

  req.log.info({ url }, "Starting URL analysis");

  try {
    // Layer 1: Static heuristics (fast, synchronous)
    const { checks, typosquatDistance, closestBrand } = runStaticChecks(url, parsedUrl);
    const rawScore = checks.reduce((sum, c) => sum + c.weight, 0);
    const staticScore = Math.min(100, rawScore);
    const staticVerdict = computeVerdict(staticScore);

    const hostname = parsedUrl.hostname;
    const isHttps = parsedUrl.protocol === "https:";

    // Layer 2 + 3: Network checks and threat intel in parallel
    const [sslInfo, dnsInfo, engineResults] = await Promise.all([
      isHttps
        ? checkSsl(hostname)
        : Promise.resolve({
            valid: false,
            status: "No SSL — URL uses HTTP",
            issuer: null, subject: null, validFrom: null,
            validTo: null, daysRemaining: null, error: null,
          }),
      checkDns(hostname),
      runThreatIntel(url, staticScore),
    ]);

    // Composite score: weighted blend of static + network signals + intel
    let networkPenalty = 0;
    if (!sslInfo.valid && isHttps) networkPenalty += 15;
    if (!dnsInfo.resolved) networkPenalty += 10;

    const vtResult = engineResults[0];
    let intelPenalty = 0;
    if (vtResult.verdict === "malicious") intelPenalty += 25;
    else if (vtResult.verdict === "suspicious") intelPenalty += 15;

    const masterScore = Math.min(100, staticScore + networkPenalty + intelPenalty);
    const masterVerdict = computeVerdict(masterScore);

    req.log.info({ url, masterScore, masterVerdict }, "Analysis complete");

    res.json({
      url,
      analyzedAt: new Date().toISOString(),
      masterScore,
      masterVerdict,
      staticAnalysis: {
        score: staticScore,
        verdict: staticVerdict,
        checks,
        typosquatDistance,
        closestBrand,
      },
      networkAnalysis: {
        ssl: sslInfo,
        dns: dnsInfo,
      },
      engineResults,
    });
  } catch (err) {
    const msg = err instanceof Error ? err.message : String(err);
    req.log.error({ url, err }, "Analysis pipeline failed");
    res.status(500).json({ error: `Analysis failed: ${msg}` });
  }
});

export default router;
