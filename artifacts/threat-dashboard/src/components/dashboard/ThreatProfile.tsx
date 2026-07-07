import { StaticAnalysis, EngineResult } from "@workspace/api-client-react/src/generated/api.schemas";
import { AlertTriangle, Zap, ShieldAlert, Bug, Eye, Lock } from "lucide-react";

// Map each check ID → { attack type, what attackers can do, severity }
const ATTACK_MAP: Record<string, {
  type: string;
  family: string;
  what: string;
  icon: string;
  severity: "critical" | "high" | "medium";
}> = {
  P01: {
    type: "Man-in-the-Middle (MITM)",
    family: "Interception",
    what: "Attackers on the same network can intercept all data you send — including passwords, tokens, and form submissions — because the connection is unencrypted HTTP.",
    icon: "🔓",
    severity: "high",
  },
  P02: {
    type: "Protocol Exploitation",
    family: "Evasion",
    what: "A non-standard protocol (e.g. ftp://, data:, javascript:) is used to bypass browser security restrictions and execute code or exfiltrate data.",
    icon: "⚡",
    severity: "critical",
  },
  O01: {
    type: "IDN Homograph Attack",
    family: "Visual Spoofing",
    what: "Unicode characters that look identical to Latin letters (e.g. Cyrillic 'а' vs Latin 'a') are used to create a domain that appears legitimate to the human eye but leads to an attacker-controlled server.",
    icon: "👁",
    severity: "critical",
  },
  O02: {
    type: "IP Address Obfuscation",
    family: "Evasion",
    what: "The server IP is encoded in hexadecimal or octal to bypass URL scanners and human inspection. Used to route traffic to malicious servers without revealing the destination.",
    icon: "🎭",
    severity: "high",
  },
  O03: {
    type: "Double-Encoding Bypass",
    family: "Evasion",
    what: "Double URL-encoding (%25xx) is used to smuggle malicious characters past Web Application Firewalls (WAFs) and security filters that only decode once.",
    icon: "🎭",
    severity: "high",
  },
  O04: {
    type: "Homoglyph / Leet-Speak Spoofing",
    family: "Visual Spoofing",
    what: "Character substitutions (o→0, l→1, a→@) disguise a malicious domain as a trusted brand, tricking users into entering credentials on a fake site.",
    icon: "👁",
    severity: "high",
  },
  D01: {
    type: "Anonymous Server / C2 Infrastructure",
    family: "Infrastructure",
    what: "Using a raw IP instead of a domain hides the attacker's identity and is a common indicator of malware Command & Control (C2) servers, botnet infrastructure, or servers that can't obtain a legitimate domain.",
    icon: "🖥",
    severity: "critical",
  },
  D02: {
    type: "Brand Impersonation Phishing",
    family: "Phishing",
    what: "A major brand name (PayPal, Google, etc.) is used as a subdomain on an attacker-controlled root domain. This tricks users into thinking the URL belongs to the trusted brand.",
    icon: "🎣",
    severity: "critical",
  },
  D03: {
    type: "Domain Confusion / Evasion",
    family: "Evasion",
    what: "Excessive subdomain levels are used to push the real malicious domain far to the right, making users focus on the familiar-looking subdomain prefix instead.",
    icon: "🎭",
    severity: "medium",
  },
  D04: {
    type: "Disposable Phishing Domain",
    family: "Phishing",
    what: "This TLD (.tk, .xyz, .top, etc.) is heavily abused for phishing because registrations are free or very cheap. Attackers spin up and abandon these domains constantly.",
    icon: "🎣",
    severity: "high",
  },
  D05: {
    type: "Domain Obfuscation",
    family: "Evasion",
    what: "Multiple hyphens are used to create domain names that mimic legitimate brands (e.g. pay-pal-secure-login.com), making the URL look trustworthy at a glance.",
    icon: "🎭",
    severity: "medium",
  },
  D06: {
    type: "Domain Obfuscation via Length",
    family: "Evasion",
    what: "Excessively long domain names are used to hide the real malicious domain in a long string that most users won't read in full.",
    icon: "🎭",
    severity: "medium",
  },
  D07: {
    type: "Destination Cloaking",
    family: "Phishing",
    what: "URL shorteners hide the true destination of a link. Attackers use them to prevent pre-click inspection by security tools and to redirect victims through chains of URLs.",
    icon: "🎣",
    severity: "medium",
  },
  D08: {
    type: "DGA / Malware C2 Domain",
    family: "Malware",
    what: "High-entropy, algorithmically generated domain names are the signature of Domain Generation Algorithm (DGA) malware — used by botnets and ransomware to maintain resilient Command & Control communication.",
    icon: "🦠",
    severity: "critical",
  },
  U01: {
    type: "Obfuscation via URL Complexity",
    family: "Evasion",
    what: "Extremely long URLs are used to bury malicious parameters past the visible portion of the address bar, or to confuse automated scanning tools.",
    icon: "🎭",
    severity: "medium",
  },
  U02: {
    type: "Credential Masking Attack",
    family: "Phishing",
    what: "Browsers ignore everything before the @ symbol as optional credentials. Attackers construct URLs like http://paypal.com@evil.com so the victim sees 'paypal.com' but lands on 'evil.com'.",
    icon: "🎣",
    severity: "critical",
  },
  U03: {
    type: "Path Confusion Attack",
    family: "Evasion",
    what: "Double slashes in the path can confuse server-side routing, potentially bypassing access controls or hitting unintended endpoints.",
    icon: "🎭",
    severity: "medium",
  },
  U04: {
    type: "Directory Traversal / LFI",
    family: "Exploitation",
    what: "Path traversal sequences (../) attempt to navigate outside the web root to read sensitive system files like /etc/passwd, configuration files, or private keys.",
    icon: "💉",
    severity: "critical",
  },
  U05: {
    type: "XSS Payload / Filter Evasion",
    family: "Exploitation",
    what: "Percent-encoded HTML/JS characters (%3C, %3E, %22) are used to smuggle Cross-Site Scripting payloads past input filters. If executed, attackers can steal session cookies or redirect victims.",
    icon: "💉",
    severity: "critical",
  },
  A01: {
    type: "Cross-Site Scripting (XSS)",
    family: "Exploitation",
    what: "JavaScript injection patterns (eval(), <script>, onerror=) in the URL can execute malicious code in the victim's browser — stealing cookies, session tokens, or performing actions on behalf of the victim.",
    icon: "💉",
    severity: "critical",
  },
  A02: {
    type: "SQL Injection",
    family: "Exploitation",
    what: "SQL keywords (UNION, SELECT, DROP, etc.) in the URL suggest an attempt to manipulate database queries — potentially exfiltrating all stored data, bypassing authentication, or destroying records.",
    icon: "💉",
    severity: "critical",
  },
  A03: {
    type: "Malware / Drive-by Download",
    family: "Malware",
    what: "The URL points to an executable file (.exe, .msi, .dmg, etc.). Visiting this link may trigger an automatic download of malware, ransomware, or a remote access trojan (RAT).",
    icon: "🦠",
    severity: "critical",
  },
  PH01: {
    type: "Credential Harvesting",
    family: "Phishing",
    what: "Phishing keywords (login, password, verify, wallet, reset) in the URL path strongly indicate a fake page designed to steal user credentials, banking details, or cryptocurrency wallet keys.",
    icon: "🎣",
    severity: "high",
  },
  PH02: {
    type: "Open Redirect / Session Hijacking",
    family: "Phishing",
    what: "Open redirect parameters allow attackers to chain this URL with a trusted domain — sending victims from a legitimate site to a malicious one, bypassing user suspicion and email security filters.",
    icon: "🎣",
    severity: "high",
  },
  PH03: {
    type: "Redirect Chain Phishing",
    family: "Phishing",
    what: "Multiple redirect hops are used to obscure the final malicious destination and bypass link-scanning security tools that only inspect the first URL.",
    icon: "🎣",
    severity: "high",
  },
  PH04: {
    type: "Typosquatting / Brand Mimicry",
    family: "Phishing",
    what: "This domain is a near-identical misspelling of a trusted brand — designed to catch users who mistype a URL or click a link without reading it carefully, then steal their credentials.",
    icon: "🎣",
    severity: "critical",
  },
};

const FAMILY_META: Record<string, { color: string; bg: string; border: string; icon: React.ComponentType<{ className?: string }> }> = {
  Phishing:      { color: "text-orange-400",    bg: "bg-orange-400/8",    border: "border-orange-400/25",  icon: Eye },
  Exploitation:  { color: "text-red-400",       bg: "bg-red-400/8",       border: "border-red-400/25",     icon: Bug },
  Malware:       { color: "text-red-500",       bg: "bg-red-500/8",       border: "border-red-500/30",     icon: Zap },
  "Visual Spoofing": { color: "text-yellow-400", bg: "bg-yellow-400/8", border: "border-yellow-400/25",  icon: Eye },
  Evasion:       { color: "text-purple-400",    bg: "bg-purple-400/8",    border: "border-purple-400/25",  icon: ShieldAlert },
  Infrastructure:{ color: "text-red-400",       bg: "bg-red-400/8",       border: "border-red-400/25",     icon: AlertTriangle },
};

const SEVERITY_ORDER = ["critical", "high", "medium"] as const;

interface ThreatProfileProps {
  staticAnalysis: StaticAnalysis;
  engineResults: EngineResult[];
}

export function ThreatProfile({ staticAnalysis, engineResults }: ThreatProfileProps) {
  const triggeredChecks = staticAnalysis.checks.filter(
    (c) => c.status === "fail" || c.status === "warn"
  );

  // Build unique attack list from triggered checks
  const attackMap = new Map<string, typeof ATTACK_MAP[string] & { checkIds: string[] }>();
  for (const check of triggeredChecks) {
    const mapped = ATTACK_MAP[check.id];
    if (!mapped) continue;
    const existing = attackMap.get(mapped.type);
    if (existing) {
      existing.checkIds.push(check.id);
    } else {
      attackMap.set(mapped.type, { ...mapped, checkIds: [check.id] });
    }
  }

  // Check if VirusTotal flagged anything
  const vtResult = engineResults.find((e) => e.engine === "VirusTotal");
  const vtFlagged = vtResult && vtResult.detections > 0;

  if (attackMap.size === 0 && !vtFlagged) {
    return (
      <div className="flex items-center gap-3 px-4 py-4 border border-safe/20 bg-safe/5">
        <Lock className="w-4 h-4 text-safe shrink-0" />
        <div>
          <div className="text-sm font-medium text-safe">No attack vectors detected</div>
          <div className="text-xs text-muted-foreground mt-0.5">
            All heuristic checks passed. No known threat patterns found in this URL.
          </div>
        </div>
      </div>
    );
  }

  // Sort by severity
  const attacks = [...attackMap.values()].sort(
    (a, b) => SEVERITY_ORDER.indexOf(a.severity) - SEVERITY_ORDER.indexOf(b.severity)
  );

  // Group by family
  const byFamily = new Map<string, typeof attacks>();
  for (const attack of attacks) {
    if (!byFamily.has(attack.family)) byFamily.set(attack.family, []);
    byFamily.get(attack.family)!.push(attack);
  }

  return (
    <div className="flex flex-col gap-3">
      {/* VirusTotal alert if flagged */}
      {vtFlagged && vtResult && (
        <div className="flex items-start gap-3 px-4 py-3 border border-red-500/40 bg-red-500/8">
          <span className="text-lg shrink-0 mt-0.5">🦠</span>
          <div>
            <div className="text-sm font-semibold text-red-400">
              Known Malicious URL — {vtResult.detections}/{vtResult.total} engines flagged
            </div>
            <div className="text-xs text-muted-foreground mt-1 leading-relaxed">
              VirusTotal confirmed this URL is actively detected by {vtResult.detections} antivirus and threat intelligence engine{vtResult.detections > 1 ? "s" : ""}. 
              This URL is on threat blacklists and should not be visited under any circumstances.
            </div>
          </div>
        </div>
      )}

      {/* Attack vectors */}
      {[...byFamily.entries()].map(([family, familyAttacks]) => {
        const meta = FAMILY_META[family] ?? FAMILY_META["Evasion"];
        const FamilyIcon = meta.icon;
        return (
          <div key={family} className={`border ${meta.border} ${meta.bg}`}>
            {/* Family header */}
            <div className={`flex items-center gap-2 px-4 py-2.5 border-b ${meta.border}`}>
              <FamilyIcon className={`w-3.5 h-3.5 ${meta.color}`} />
              <span className={`font-mono text-[10px] uppercase tracking-widest font-semibold ${meta.color}`}>
                {family}
              </span>
              <span className="ml-auto font-mono text-[9px] text-muted-foreground/60 uppercase">
                {familyAttacks.length} vector{familyAttacks.length > 1 ? "s" : ""}
              </span>
            </div>

            {/* Attacks in this family */}
            <div className="divide-y divide-border/30">
              {familyAttacks.map((attack) => (
                <div key={attack.type} className="px-4 py-3 flex flex-col gap-1.5">
                  <div className="flex items-center gap-2 flex-wrap">
                    <span className="text-base leading-none">{attack.icon}</span>
                    <span className="font-semibold text-sm text-foreground">{attack.type}</span>
                    <SeverityBadge severity={attack.severity} />
                  </div>
                  <p className="text-xs text-muted-foreground leading-relaxed">{attack.what}</p>
                </div>
              ))}
            </div>
          </div>
        );
      })}
    </div>
  );
}

function SeverityBadge({ severity }: { severity: "critical" | "high" | "medium" }) {
  const styles = {
    critical: "border-red-500/50 text-red-400 bg-red-500/10",
    high:     "border-orange-400/50 text-orange-400 bg-orange-400/10",
    medium:   "border-yellow-400/40 text-yellow-400 bg-yellow-400/8",
  };
  return (
    <span className={`font-mono text-[9px] uppercase tracking-widest border px-1.5 py-0.5 ${styles[severity]}`}>
      {severity}
    </span>
  );
}
