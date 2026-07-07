// Layer 4: URLScan.io integration — submit, poll, extract

export interface UrlScanPage {
  title: string | null;
  url: string | null;
  domain: string | null;
  country: string | null;
  server: string | null;
  ip: string | null;
}

export interface UrlScanStats {
  requests: number | null;
  domains: number | null;
  uniqIPs: number | null;
  dataLength: number | null;
}

export interface UrlScanVerdicts {
  score: number | null;
  malicious: boolean | null;
  tags: string[];
}

export interface UrlScanResult {
  uuid: string | null;
  screenshotUrl: string | null;
  domSnapshotUrl: string | null;
  status: "complete" | "timeout" | "error" | "no_key";
  page: UrlScanPage | null;
  stats: UrlScanStats | null;
  verdicts: UrlScanVerdicts | null;
  domains: string[];
  urls: string[];
  ips: string[];
  technologies: string[];
  error: string | null;
}

const URLSCAN_BASE = "https://urlscan.io/api/v1";
const POLL_TIMEOUTS = [3000, 5000, 7000, 10000]; // exponential backoff, then 10s each
const MAX_POLL_MS = 90000;

function extractTechnologies(wappa: unknown): string[] {
  if (!wappa || !Array.isArray(wappa)) return [];
  const techs: string[] = [];
  for (const entry of wappa) {
    if (entry && typeof entry === "object" && "app" in entry && typeof (entry as any).app === "string") {
      techs.push((entry as any).app);
    }
  }
  return [...new Set(techs)];
}

export async function runUrlScan(targetUrl: string, apiKey: string): Promise<UrlScanResult> {
  const empty: UrlScanResult = {
    uuid: null, screenshotUrl: null, domSnapshotUrl: null,
    status: "error", page: null, stats: null, verdicts: null,
    domains: [], urls: [], ips: [], technologies: [], error: null,
  };

  // ── Step 1: Submit ──────────────────────────────────────────────────────
  let uuid: string;
  try {
    const submitRes = await fetch(`${URLSCAN_BASE}/scan/`, {
      method: "POST",
      headers: {
        "API-Key": apiKey,
        "Content-Type": "application/json",
      },
      body: JSON.stringify({ url: targetUrl, visibility: "public" }),
      signal: AbortSignal.timeout(15000),
    });

    if (submitRes.status === 429) {
      return { ...empty, error: "URLScan.io rate limit hit — please wait 60 seconds before retrying." };
    }
    if (!submitRes.ok) {
      const body = await submitRes.text().catch(() => "");
      return { ...empty, error: `URLScan.io submission failed: HTTP ${submitRes.status} — ${body.slice(0, 200)}` };
    }

    const submitData = await submitRes.json() as { uuid?: string };
    uuid = submitData?.uuid ?? "";
    if (!uuid) {
      return { ...empty, error: "URLScan.io returned no UUID." };
    }
  } catch (err) {
    const msg = err instanceof Error ? err.message : String(err);
    return { ...empty, error: `URLScan.io submission error: ${msg}` };
  }

  const screenshotUrl = `https://urlscan.io/screenshots/${uuid}.png`;
  const domSnapshotUrl = `https://urlscan.io/dom/${uuid}/`;

  // ── Step 2: Poll ────────────────────────────────────────────────────────
  const started = Date.now();
  let pollIndex = 0;

  while (Date.now() - started < MAX_POLL_MS) {
    const delay = POLL_TIMEOUTS[Math.min(pollIndex, POLL_TIMEOUTS.length - 1)];
    await new Promise((r) => setTimeout(r, delay));
    pollIndex++;

    try {
      const resultRes = await fetch(`${URLSCAN_BASE}/result/${uuid}/`, {
        signal: AbortSignal.timeout(12000),
      });

      if (resultRes.status === 404) continue; // still processing
      if (!resultRes.ok) continue;

      // ── Step 3: Extract ─────────────────────────────────────────────────
      const data = await resultRes.json() as Record<string, unknown>;

      const page = (data.page ?? {}) as Record<string, unknown>;
      const stats = (data.stats ?? {}) as Record<string, unknown>;
      const lists = (data.lists ?? {}) as Record<string, unknown>;
      const verdicts = (data.verdicts ?? {}) as Record<string, unknown>;
      const overall = (verdicts.overall ?? {}) as Record<string, unknown>;
      const meta = (data.meta ?? {}) as Record<string, unknown>;
      const processors = (meta.processors ?? {}) as Record<string, unknown>;
      const wappa = processors.wappa;

      return {
        uuid,
        screenshotUrl,
        domSnapshotUrl,
        status: "complete",
        page: {
          title: typeof page.title === "string" ? page.title : null,
          url: typeof page.url === "string" ? page.url : null,
          domain: typeof page.domain === "string" ? page.domain : null,
          country: typeof page.country === "string" ? page.country : null,
          server: typeof page.server === "string" ? page.server : null,
          ip: typeof page.ip === "string" ? page.ip : null,
        },
        stats: {
          requests: typeof stats.requests === "number" ? stats.requests : null,
          domains: typeof stats.domains === "number" ? stats.domains : null,
          uniqIPs: typeof stats.uniqIPs === "number" ? stats.uniqIPs : null,
          dataLength: typeof stats.dataLength === "number" ? stats.dataLength : null,
        },
        verdicts: {
          score: typeof overall.score === "number" ? overall.score : null,
          malicious: typeof overall.malicious === "boolean" ? overall.malicious : null,
          tags: Array.isArray(overall.tags) ? (overall.tags as string[]) : [],
        },
        domains: Array.isArray(lists.domains) ? (lists.domains as string[]).slice(0, 200) : [],
        urls: Array.isArray(lists.urls) ? (lists.urls as string[]).slice(0, 500) : [],
        ips: Array.isArray(lists.ips) ? (lists.ips as string[]).slice(0, 100) : [],
        technologies: extractTechnologies(wappa),
        error: null,
      };
    } catch {
      // transient error — keep polling
    }
  }

  // Timed out
  return {
    uuid,
    screenshotUrl,
    domSnapshotUrl,
    status: "timeout",
    page: null, stats: null, verdicts: null,
    domains: [], urls: [], ips: [], technologies: [],
    error: "URLScan.io timed out — showing heuristic analysis only.",
  };
}
