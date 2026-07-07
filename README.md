# URLGUARD — URL Threat Intelligence

A professional URL threat intelligence tool that performs deep, multi-layer analysis on any URL to detect phishing, malware, obfuscation, and other attack vectors — in seconds.

here is the link where the project deployed -> https://url-checker-tnuy.onrender.com/

---

## Features

- **26 static heuristic checks** across 6 categories (protocol, obfuscation, domain, URL structure, attack patterns, phishing)
- **SSL/TLS verification** — certificate validity, issuer, expiry, days remaining
- **DNS resolution + GeoIP** — IP address, country, ISP, city
- **VirusTotal v3 integration** — per-engine scan results with malicious/suspicious/clean verdict
- **Composite risk score (0–100)** — weighted blend of static signals, network checks, and threat intelligence
- **ThreatProfile panel** — dominant threat type badge and categorized attack vectors
- **Typosquatting detection** — Levenshtein distance against a curated brand list
- **SSRF protection** — blocks scans of private/internal/localhost addresses

## Heuristic Check Categories

| ID | Category | Examples |
|----|----------|---------|
| P01–P02 | Protocol | Missing HTTPS, non-HTTP(S) scheme |
| O01–O04 | Obfuscation | IDN homograph, IP encoding, double URL encoding, leet-speak |
| D01–D08 | Domain | Bare IP host, brand-in-subdomain hijack, excessive subdomains, high-risk TLD, excessive hyphens, long domain, URL shortener, high-entropy (DGA) domain |
| U01–U05 | URL Structure | URL length >100, `@` credential masking, double slash, path traversal `../`, encoded HTML/JS chars |
| A01–A03 | Attack Patterns | XSS/script injection payload, SQL injection signature, dangerous executable extension |
| PH01–PH03 | Phishing | Phishing keywords in path/query, open redirect parameter, multi-hop redirect chain |

---

## Stack

| Layer | Technology |
|-------|-----------|
| Runtime | Node.js 24, TypeScript 5.9 |
| API | Express 5 (`artifacts/api-server`) |
| Frontend | React 18 + Vite + Tailwind CSS + shadcn/ui (`artifacts/threat-dashboard`) |
| Validation | Zod v4, Drizzle-Zod |
| Logging | Pino + pino-http |
| Build | esbuild (API bundle), Vite (frontend SPA) |
| Monorepo | pnpm workspaces |

---

## Project Structure

```
.
├── artifacts/
│   ├── api-server/         # Express 5 API — heuristics, SSL, DNS, VirusTotal
│   └── threat-dashboard/   # React + Vite frontend
├── lib/
│   ├── api-client-react/   # Generated React Query hooks
│   ├── api-spec/           # OpenAPI spec + Orval codegen config
│   ├── api-zod/            # Generated Zod validation schemas
│   └── db/                 # Drizzle ORM schema (PostgreSQL)
├── scripts/                # Utility scripts
└── pnpm-workspace.yaml
```

---

## Getting Started

### Prerequisites

- Node.js 24+
- pnpm 9+

### Install

```bash
pnpm install
```

### Environment Variables

Create a `.env` file (or set these in your host's dashboard):

```env
VIRUSTOTAL_API_KEY=your_virustotal_api_key
SESSION_SECRET=a_random_secret_string
NODE_ENV=development
```

`VIRUSTOTAL_API_KEY` is required for threat intel scans. Get a free API key at [virustotal.com](https://www.virustotal.com/).

### Run in Development

The project uses two separate services in dev, proxied to a single origin:

```bash
# Terminal 1 — API server (port 8080)
PORT=8080 pnpm --filter @workspace/api-server run dev

# Terminal 2 — Frontend (port 3000)
PORT=3000 BASE_PATH=/ pnpm --filter @workspace/threat-dashboard run dev
```

Or via the pnpm workspace shorthand:

```bash
pnpm run build          # typecheck + build all packages
pnpm run typecheck      # full typecheck across all packages
```

---

## Deployment

### Render (single web service)

The API server automatically serves the built frontend static files when they are present alongside it — no separate frontend service or CORS configuration needed.

**New Web Service settings:**

| Field | Value |
|-------|-------|
| Language | Node |
| Root Directory | *(leave blank)* |
| Build Command | `pnpm install --frozen-lockfile && pnpm run typecheck:libs && BASE_PATH=/ PORT=10000 pnpm --filter @workspace/threat-dashboard run build && pnpm --filter @workspace/api-server run build` |
| Start Command | `node artifacts/api-server/dist/index.mjs` |

**Environment variables to set in Render dashboard:**

| Key | Value |
|-----|-------|
| `VIRUSTOTAL_API_KEY` | Your VirusTotal API key |
| `NODE_ENV` | `production` |
| `SESSION_SECRET` | A random secret string |

Render injects `PORT` automatically at runtime — no need to set it manually.

### Replit

This project is pre-configured for Replit's multi-artifact workspace. Each artifact (API server and frontend) runs as its own workflow behind Replit's shared path-based proxy.

---

## API Reference

### `POST /api/analyze`

Analyze a URL across all three layers.

**Request body:**

```json
{
  "url": "https://example.com/some/path"
}
```

**Response:**

```json
{
  "url": "https://example.com/some/path",
  "analyzedAt": "2024-01-01T00:00:00.000Z",
  "masterScore": 72,
  "masterVerdict": "high",
  "staticAnalysis": {
    "score": 55,
    "verdict": "medium",
    "checks": [ ... ],
    "typosquatDistance": 2,
    "closestBrand": "paypal"
  },
  "networkAnalysis": {
    "ssl": { "valid": true, "issuer": "Let's Encrypt", "daysRemaining": 45, ... },
    "dns": { "resolved": true, "ipAddress": "1.2.3.4", "country": "US", "org": "Cloudflare", ... }
  },
  "engineResults": [
    { "engine": "VirusTotal", "verdict": "suspicious", "vtEngineHits": 3, ... }
  ]
}
```

**Verdict levels:** `clean` · `low` · `medium` · `high` · `critical`

### `GET /api/health`

Returns `{ "status": "ok" }`.

---

## License

MIT
