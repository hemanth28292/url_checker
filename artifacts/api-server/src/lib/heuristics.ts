// Deep-Heuristic URL Threat Detection Engine
// Covers: Lexical Obfuscation, Behavioral/App-Layer, Domain Integrity, Protocol, Phishing

export interface CheckResult {
  id: string;
  label: string;
  category: string;
  status: "pass" | "warn" | "fail";
  message: string;
  weight: number;
}

// ─── Constants ───────────────────────────────────────────────────────────────

const BRANDS = [
  "paypal", "google", "amazon", "apple", "microsoft", "netflix",
  "facebook", "instagram", "twitter", "bank", "chase", "wellsfargo",
  "citibank", "linkedin", "dropbox", "gmail", "yahoo", "outlook",
  "hsbc", "barclays", "coinbase", "binance", "kraken",
];

const HIGH_RISK_TLDS = [
  ".tk", ".ml", ".ga", ".cf", ".gq", ".xyz", ".pw",
  ".top", ".club", ".icu", ".vip", ".buzz", ".cyou",
];

const SHORT_DOMAINS = [
  "bit.ly", "tinyurl.com", "t.co", "goo.gl", "ow.ly",
  "rb.gy", "cutt.ly", "short.io", "is.gd", "buff.ly",
];

const PHISHING_KEYWORDS = [
  "login", "signin", "verify", "account", "password", "secure",
  "update", "confirm", "banking", "authenticate", "credential",
  "wallet", "reset", "support", "billing",
];

const DANGEROUS_EXTENSIONS = [
  ".exe", ".scr", ".msi", ".dmg", ".vbs", ".sh", ".bat", ".cmd",
  ".ps1", ".jar", ".apk", ".deb", ".rpm", ".iso", ".lnk",
];

const REDIRECT_PARAMS = [
  "next=", "url=", "redirect=", "return=", "forward=", "dest=",
  "destination=", "rurl=", "target=",
];

// Cyrillic and other confusable Unicode ranges
const CONFUSABLE_RANGES = [
  /[\u0400-\u04FF]/, // Cyrillic
  /[\u0370-\u03FF]/, // Greek
  /[\u0600-\u06FF]/, // Arabic
  /[\u4E00-\u9FFF]/, // CJK
];

// ─── Utilities ────────────────────────────────────────────────────────────────

function levenshtein(a: string, b: string): number {
  const m = a.length, n = b.length;
  const dp: number[][] = Array.from({ length: m + 1 }, (_, i) =>
    Array.from({ length: n + 1 }, (_, j) => (i === 0 ? j : j === 0 ? i : 0))
  );
  for (let i = 1; i <= m; i++)
    for (let j = 1; j <= n; j++)
      dp[i][j] = a[i - 1] === b[j - 1]
        ? dp[i - 1][j - 1]
        : 1 + Math.min(dp[i - 1][j], dp[i][j - 1], dp[i - 1][j - 1]);
  return dp[m][n];
}

function shannonEntropy(str: string): number {
  const freq: Record<string, number> = {};
  for (const c of str) freq[c] = (freq[c] || 0) + 1;
  return Object.values(freq).reduce((e, f) => {
    const p = f / str.length;
    return e - p * Math.log2(p);
  }, 0);
}

// Detect hexadecimal IP: 0x7f000001 or 0x7f.0x0.0x0.0x1
function isHexIp(host: string): boolean {
  return /^0x[0-9a-f]+$/i.test(host) ||
    /^(0x[0-9a-f]+\.){3}0x[0-9a-f]+$/i.test(host);
}

// Detect octal IP: 0177.0000.0000.0001
function isOctalIp(host: string): boolean {
  return /^(0\d+\.){3}0\d+$/.test(host);
}

// Detect DWORD (pure decimal integer) IP: 2130706433
function isDwordIp(host: string): boolean {
  if (!/^\d+$/.test(host)) return false;
  const n = parseInt(host, 10);
  return n >= 0 && n <= 4294967295;
}

// Detect standard IPv4
function isIpv4(host: string): boolean {
  return /^(\d{1,3}\.){3}\d{1,3}$/.test(host);
}

// Check for non-ASCII / confusable Unicode in hostname
function hasConfusableUnicode(raw: string): { found: boolean; scripts: string[] } {
  try {
    // Extract hostname from raw URL before URL() normalizes it
    const match = raw.match(/^https?:\/\/([^/?#:]+)/i);
    if (!match) return { found: false, scripts: [] };
    const rawHost = match[1];
    const scripts: string[] = [];
    if (/[\u0400-\u04FF]/.test(rawHost)) scripts.push("Cyrillic");
    if (/[\u0370-\u03FF]/.test(rawHost)) scripts.push("Greek");
    if (/[\u0600-\u06FF]/.test(rawHost)) scripts.push("Arabic");
    if (/[\u4E00-\u9FFF]/.test(rawHost)) scripts.push("CJK");
    // Check if URL() produced punycode xn-- prefix (IDN encoding)
    const parsed = new URL(raw);
    const hasXn = parsed.hostname.includes("xn--");
    if (hasXn && !scripts.length) scripts.push("IDN-encoded");
    return { found: scripts.length > 0 || hasXn, scripts };
  } catch {
    return { found: false, scripts: [] };
  }
}

// ─── Check runner ─────────────────────────────────────────────────────────────

export function runStaticChecks(raw: string, parsed: URL): {
  checks: CheckResult[];
  typosquatDistance: number | null;
  closestBrand: string | null;
} {
  const checks: CheckResult[] = [];
  const host = parsed.hostname.toLowerCase();
  const path = (parsed.pathname + parsed.search).toLowerCase();
  const fullLower = raw.toLowerCase();

  // ── CATEGORY: Protocol & Scheme ───────────────────────────────────────────

  checks.push({
    id: "P01", label: "HTTPS Encryption Required",
    category: "Protocol & Scheme",
    status: parsed.protocol === "http:" ? "fail" : "pass",
    message: parsed.protocol === "http:"
      ? "URL transmits data over unencrypted HTTP — credentials and content exposed in plaintext."
      : "URL uses encrypted HTTPS transport.",
    weight: parsed.protocol === "http:" ? 20 : 0,
  });

  const badProto = parsed.protocol !== "http:" && parsed.protocol !== "https:";
  checks.push({
    id: "P02", label: "Non-HTTP(S) Protocol",
    category: "Protocol & Scheme",
    status: badProto ? "fail" : "pass",
    message: badProto
      ? `Unusual protocol "${parsed.protocol}" detected — may bypass browser security controls.`
      : "Protocol is http or https.",
    weight: badProto ? 25 : 0,
  });

  // ── CATEGORY: Obfuscation Vectors ─────────────────────────────────────────

  // IDN Homograph Attack
  const idn = hasConfusableUnicode(raw);
  checks.push({
    id: "O01", label: "IDN Homograph / Unicode Confusable",
    category: "Obfuscation Vectors",
    status: idn.found ? "fail" : "pass",
    message: idn.found
      ? `Domain uses ${idn.scripts.join(", ")} characters that visually mimic Latin script — classic homograph spoofing attack (e.g., Cyrillic 'о' for Latin 'o').`
      : "No Unicode confusable characters detected in domain.",
    weight: idn.found ? 45 : 0,
  });

  // IP Encoding Obfuscation (hex, octal, DWORD)
  const hexIp = isHexIp(host);
  const octalIp = isOctalIp(host);
  const dwordIp = isDwordIp(host);
  const encodedIpBad = hexIp || octalIp || dwordIp;
  const encodedIpType = hexIp ? "Hexadecimal" : octalIp ? "Octal" : dwordIp ? "DWORD/decimal" : "";
  checks.push({
    id: "O02", label: "IP Address Encoding Obfuscation",
    category: "Obfuscation Vectors",
    status: encodedIpBad ? "fail" : "pass",
    message: encodedIpBad
      ? `Host uses ${encodedIpType} IP encoding (e.g. 0x7f000001) — a technique to disguise IP addresses and evade naive URL filters.`
      : "No obfuscated IP encoding detected.",
    weight: encodedIpBad ? 40 : 0,
  });

  // URL Double Encoding (%2520 = double-encoded %)
  const doubleEncoded = /%25[0-9a-f]{2}/i.test(raw);
  checks.push({
    id: "O03", label: "Double URL Encoding (%25xx)",
    category: "Obfuscation Vectors",
    status: doubleEncoded ? "fail" : "pass",
    message: doubleEncoded
      ? "URL contains double-encoded characters (%25xx) — used to bypass WAF/filter inspection layers."
      : "No double-encoding sequences detected.",
    weight: doubleEncoded ? 35 : 0,
  });

  // Leet-speak / Digit substitution
  const hasLeet = /[0@35]/.test(host);
  const decodedHost = host.replace(/0/g, "o").replace(/1/g, "i").replace(/@/g, "a").replace(/3/g, "e").replace(/5/g, "s");
  const leetBad = hasLeet && decodedHost !== host;
  checks.push({
    id: "O04", label: "Homoglyph / Leet-Speak Substitution",
    category: "Obfuscation Vectors",
    status: leetBad ? "fail" : "pass",
    message: leetBad
      ? `Domain uses digit/symbol substitution (e.g. "paypa1" for "paypal") — phishing brand mimicry technique.`
      : "No leet-speak digit substitutions detected.",
    weight: leetBad ? 35 : 0,
  });

  // ── CATEGORY: Domain Integrity ─────────────────────────────────────────────

  // Bare IP address
  const isIp = isIpv4(host) || host.startsWith("[");
  checks.push({
    id: "D01", label: "Bare IP Address as Host",
    category: "Domain Integrity",
    status: isIp ? "fail" : "pass",
    message: isIp
      ? `Host is a raw IP address (${host}) — legitimate services use registered domain names, not bare IPs.`
      : "Host uses a registered domain name.",
    weight: isIp ? 30 : 0,
  });

  // Brand as subdomain
  const parts = host.split(".");
  const rootDomain = parts.slice(-2).join(".");
  const subParts = parts.slice(0, -2);
  const rootHasBrand = BRANDS.some((b) => rootDomain.includes(b));
  const foundBrandInSub = BRANDS.find((b) => subParts.some((s) => s.includes(b)));
  const brandSubBad = !!foundBrandInSub && !rootHasBrand && subParts.length > 0;
  checks.push({
    id: "D02", label: "Brand Name Hijacked as Subdomain",
    category: "Domain Integrity",
    status: brandSubBad ? "fail" : "pass",
    message: brandSubBad
      ? `"${foundBrandInSub}" appears as a subdomain of the unrelated root "${rootDomain}" — a known phishing technique to fake legitimacy.`
      : "No brand-hijacking subdomain pattern detected.",
    weight: brandSubBad ? 40 : 0,
  });

  // Excessive subdomains
  const subCount = parts.length - 2;
  checks.push({
    id: "D03", label: "Excessive Subdomain Depth",
    category: "Domain Integrity",
    status: subCount > 3 ? "warn" : "pass",
    message: subCount > 3
      ? `${subCount} subdomain levels detected — unusually deep nesting is used to obscure the real host.`
      : `Subdomain depth normal (${Math.max(0, subCount)} levels).`,
    weight: subCount > 3 ? 15 : 0,
  });

  // High-risk TLD
  const riskyTld = HIGH_RISK_TLDS.find((t) => host.endsWith(t));
  checks.push({
    id: "D04", label: "High-Risk or Abused TLD",
    category: "Domain Integrity",
    status: riskyTld ? "warn" : "pass",
    message: riskyTld
      ? `TLD "${riskyTld}" has an elevated abuse rate and is frequently exploited in phishing campaigns.`
      : "TLD not in high-abuse list.",
    weight: riskyTld ? 20 : 0,
  });

  // Multiple hyphens
  const hyphens = (host.match(/-/g) || []).length;
  checks.push({
    id: "D05", label: "Excessive Hyphens in Domain",
    category: "Domain Integrity",
    status: hyphens > 2 ? "warn" : "pass",
    message: hyphens > 2
      ? `${hyphens} hyphens in domain — phishing sites often use hyphenated brand mimics (e.g. paypal-secure-login.com).`
      : "Hyphen count normal.",
    weight: hyphens > 2 ? 10 : 0,
  });

  // Long domain
  checks.push({
    id: "D06", label: "Excessively Long Domain Name",
    category: "Domain Integrity",
    status: host.length > 30 ? "warn" : "pass",
    message: host.length > 30
      ? `Domain is ${host.length} characters — long domains often embed fake brand names to trick users.`
      : `Domain length acceptable (${host.length} chars).`,
    weight: host.length > 30 ? 10 : 0,
  });

  // URL shortener
  const shortMatch = SHORT_DOMAINS.find((d) => host === d || host.endsWith("." + d));
  checks.push({
    id: "D07", label: "URL Shortener Service",
    category: "Domain Integrity",
    status: shortMatch ? "warn" : "pass",
    message: shortMatch
      ? `"${shortMatch}" is a URL shortening service — the final destination is hidden and cannot be verified.`
      : "Not a known URL shortener.",
    weight: shortMatch ? 15 : 0,
  });

  // High entropy domain
  const domainPart = host.split(".")[0] || host;
  const entropy = shannonEntropy(domainPart);
  const highEntropy = entropy > 4.0 && domainPart.length > 8;
  checks.push({
    id: "D08", label: "High Entropy Domain (Random-Generated)",
    category: "Domain Integrity",
    status: highEntropy ? "warn" : "pass",
    message: highEntropy
      ? `Domain entropy is ${entropy.toFixed(2)} — high-entropy strings suggest algorithmically generated (DGA) domains used by malware C2.`
      : `Domain entropy normal (${entropy.toFixed(2)}).`,
    weight: highEntropy ? 15 : 0,
  });

  // ── CATEGORY: URL Structure ───────────────────────────────────────────────

  // URL length
  checks.push({
    id: "U01", label: "URL Length > 100 Characters",
    category: "URL Structure",
    status: raw.length > 100 ? "warn" : "pass",
    message: raw.length > 100
      ? `URL is ${raw.length} characters — excessively long URLs are used to overwhelm preview tools and hide the actual destination.`
      : `URL length acceptable (${raw.length} chars).`,
    weight: raw.length > 100 ? 10 : 0,
  });

  // @ symbol credential trick
  const withoutProto = raw.replace(/^https?:\/\//i, "");
  const atBad = withoutProto.includes("@");
  checks.push({
    id: "U02", label: "@ Symbol (Credential Masking)",
    category: "URL Structure",
    status: atBad ? "fail" : "pass",
    message: atBad
      ? 'URL contains "@" — browsers interpret everything before "@" as user:password credentials, allowing the real destination host to be hidden after it.'
      : 'No "@" credential masking detected.',
    weight: atBad ? 35 : 0,
  });

  // Double slash in path
  const doubleSlashInPath = withoutProto.replace(/^[^/]+\/\//, "").includes("//");
  checks.push({
    id: "U03", label: "Double Slash in Path",
    category: "URL Structure",
    status: doubleSlashInPath ? "warn" : "pass",
    message: doubleSlashInPath
      ? "Extra double slashes in path may confuse URL parsers and trigger unexpected server-side redirect behavior."
      : "No suspicious double slashes.",
    weight: doubleSlashInPath ? 15 : 0,
  });

  // Path traversal
  const traversal = /\.\.(\/|%2F|%5C)/i.test(raw) || /\.\.%252[Ff]/i.test(raw);
  checks.push({
    id: "U04", label: "Path Traversal Sequence (../)",
    category: "URL Structure",
    status: traversal ? "fail" : "pass",
    message: traversal
      ? 'URL contains path traversal sequences ("../") — used to escape the web root and access restricted server files.'
      : "No path traversal sequences detected.",
    weight: traversal ? 25 : 0,
  });

  // Encoded special chars (XSS vectors)
  const encodedXss = ["%3C", "%3E", "%22", "%27", "%3D", "%28", "%29"];
  const foundEncoded = encodedXss.filter((e) => raw.toUpperCase().includes(e));
  checks.push({
    id: "U05", label: "Encoded HTML/JS Special Characters",
    category: "URL Structure",
    status: foundEncoded.length > 0 ? "fail" : "pass",
    message: foundEncoded.length > 0
      ? `Found URL-encoded chars: ${foundEncoded.join(", ")} — these encode < > " ' = ( ) and indicate HTML/JS injection payloads.`
      : "No dangerous encoded characters detected.",
    weight: foundEncoded.length > 0 ? 30 : 0,
  });

  // ── CATEGORY: Application Vulnerabilities ─────────────────────────────────

  // XSS signatures
  const xssPatterns = [
    { p: /<script/i, label: "<script>" },
    { p: /javascript:/i, label: "javascript:" },
    { p: /onerror\s*=/i, label: "onerror=" },
    { p: /onload\s*=/i, label: "onload=" },
    { p: /vbscript:/i, label: "vbscript:" },
    { p: /data:text\/html/i, label: "data:text/html" },
  ];
  const foundXss = xssPatterns.filter((x) => x.p.test(raw)).map((x) => x.label);
  checks.push({
    id: "A01", label: "XSS / Script Injection Payload",
    category: "Application Vulnerabilities",
    status: foundXss.length > 0 ? "fail" : "pass",
    message: foundXss.length > 0
      ? `Critical: URL contains XSS payload signatures: ${foundXss.join(", ")} — direct cross-site scripting attack vector.`
      : "No XSS injection signatures detected.",
    weight: foundXss.length > 0 ? 50 : 0,
  });

  // SQL Injection signatures
  const sqliPatterns = [
    { p: /\bSELECT\b.*\bFROM\b/i, label: "SELECT...FROM" },
    { p: /\bUNION\b.*\bSELECT\b/i, label: "UNION SELECT" },
    { p: /'\s*OR\s*'1'\s*=\s*'1/i, label: "' OR '1'='1" },
    { p: /;\s*DROP\s+TABLE/i, label: "DROP TABLE" },
    { p: /--\s*$/, label: "SQL comment (--)" },
    { p: /xp_cmdshell/i, label: "xp_cmdshell" },
  ];
  const foundSqli = sqliPatterns.filter((x) => x.p.test(raw)).map((x) => x.label);
  checks.push({
    id: "A02", label: "SQL Injection Signature",
    category: "Application Vulnerabilities",
    status: foundSqli.length > 0 ? "fail" : "pass",
    message: foundSqli.length > 0
      ? `SQL injection patterns found: ${foundSqli.join(", ")} — indicates attempted database extraction or destruction.`
      : "No SQL injection patterns detected.",
    weight: foundSqli.length > 0 ? 45 : 0,
  });

  // Dangerous file extensions
  const pathLower = parsed.pathname.toLowerCase();
  const dangerExt = DANGEROUS_EXTENSIONS.find((ext) => pathLower.endsWith(ext));
  checks.push({
    id: "A03", label: "Dangerous Executable File Extension",
    category: "Application Vulnerabilities",
    status: dangerExt ? "fail" : "pass",
    message: dangerExt
      ? `URL directly targets an executable or script file (${dangerExt}) — clicking this link will attempt to download a potentially malicious file.`
      : "No dangerous file extensions in path.",
    weight: dangerExt ? 35 : 0,
  });

  // ── CATEGORY: Phishing Signals ────────────────────────────────────────────

  // Phishing keywords in path
  const foundKw = PHISHING_KEYWORDS.filter((k) => path.includes(k));
  checks.push({
    id: "PH01", label: "Phishing Keywords in Path/Query",
    category: "Phishing Signals",
    status: foundKw.length > 0 ? "warn" : "pass",
    message: foundKw.length > 0
      ? `Path/query contains credential-harvesting keywords: ${foundKw.join(", ")}.`
      : "No phishing keywords detected in path.",
    weight: foundKw.length > 0 ? 20 : 0,
  });

  // Open redirect parameters
  const qs = parsed.search.toLowerCase();
  const foundRedirects = REDIRECT_PARAMS.filter((p) => {
    const idx = qs.indexOf(p);
    return idx !== -1 && qs.slice(idx + p.length).includes("http");
  });
  checks.push({
    id: "PH02", label: "Open Redirect Parameter",
    category: "Phishing Signals",
    status: foundRedirects.length > 0 ? "warn" : "pass",
    message: foundRedirects.length > 0
      ? `Query parameter(s) ${foundRedirects.join(", ")} contain absolute external URLs — classic open-redirect exploitation.`
      : "No open-redirect parameters containing external URLs.",
    weight: foundRedirects.length > 0 ? 20 : 0,
  });

  // Redirect chain count
  const allRedirectParams = ["url=", "redirect=", "return=", "next=", "forward=", "dest=", "rurl=", "target="];
  const chainCount = allRedirectParams.filter((p) => qs.includes(p)).length;
  checks.push({
    id: "PH03", label: "Multi-Hop Redirect Chain",
    category: "Phishing Signals",
    status: chainCount > 1 ? "warn" : "pass",
    message: chainCount > 1
      ? `${chainCount} redirect parameters present simultaneously — multi-hop redirect chain designed to obscure final destination.`
      : "No multi-hop redirect chain detected.",
    weight: chainCount > 1 ? 25 : 0,
  });

  // ── Typosquatting check ───────────────────────────────────────────────────

  let typosquatDistance: number | null = null;
  let closestBrand: string | null = null;
  const rootWithoutTld = rootDomain.split(".")[0];
  for (const brand of BRANDS) {
    const dist = levenshtein(rootWithoutTld, brand);
    if (dist <= 3 && dist > 0 && (typosquatDistance === null || dist < typosquatDistance)) {
      typosquatDistance = dist;
      closestBrand = brand + ".com";
    }
  }

  if (typosquatDistance !== null && typosquatDistance <= 2) {
    checks.push({
      id: "PH04", label: "Typosquatting / Brand Mimicry",
      category: "Phishing Signals",
      status: "warn",
      message: `Domain "${rootDomain}" is within edit-distance ${typosquatDistance} of "${closestBrand}" — likely a typosquat spoofing a trusted brand.`,
      weight: 25,
    });
  } else {
    checks.push({
      id: "PH04", label: "Typosquatting / Brand Mimicry",
      category: "Phishing Signals",
      status: "pass",
      message: typosquatDistance !== null
        ? `Closest brand match is "${closestBrand}" (edit distance ${typosquatDistance}) — not close enough to flag.`
        : "No close brand name matches found.",
      weight: 0,
    });
  }

  return { checks, typosquatDistance, closestBrand };
}

export function computeVerdict(score: number): "SAFE" | "SUSPICIOUS" | "HIGH_RISK" | "DANGEROUS" {
  if (score <= 20) return "SAFE";
  if (score <= 50) return "SUSPICIOUS";
  if (score <= 79) return "HIGH_RISK";
  return "DANGEROUS";
}
