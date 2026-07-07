import { EngineResult } from "@workspace/api-client-react/src/generated/api.schemas";
import { useState } from "react";
import { ChevronDown } from "lucide-react";

// Well-known threat category labels from VirusTotal
const CATEGORY_LABEL: Record<string, { label: string; color: string; bg: string; border: string }> = {
  malicious:  { label: "Malicious",  color: "text-red-400",    bg: "bg-red-500/8",    border: "border-red-500/30" },
  suspicious: { label: "Suspicious", color: "text-orange-400", bg: "bg-orange-400/8", border: "border-orange-400/25" },
  phishing:   { label: "Phishing",   color: "text-red-400",    bg: "bg-red-500/8",    border: "border-red-500/30" },
  malware:    { label: "Malware",    color: "text-red-500",    bg: "bg-red-500/10",   border: "border-red-500/40" },
  spam:       { label: "Spam",       color: "text-orange-400", bg: "bg-orange-400/8", border: "border-orange-400/25" },
};

function categoryStyle(cat: string) {
  return CATEGORY_LABEL[cat.toLowerCase()] ?? {
    label: cat,
    color: "text-muted-foreground",
    bg: "bg-muted/10",
    border: "border-border/40",
  };
}

// Normalise VT result strings into a clean threat label
function normalizeThreatLabel(result: string | null | undefined): string | null {
  if (!result) return null;
  return result
    .replace(/\.\d+$/, "")
    .replace(/([A-Z])/g, " $1")
    .replace(/[._-]+/g, " · ")
    .replace(/\s+/g, " ")
    .trim();
}

// Derive the dominant threat family from engine hits
// e.g. "Phishing.Script.Generic" → "Phishing", "Trojan.Agent" → "Trojan"
function dominantThreatType(hits: NonNullable<EngineResult["vtEngineHits"]>): {
  label: string;
  icon: string;
  color: string;
  bg: string;
  border: string;
} | null {
  if (!hits || hits.length === 0) return null;

  const counts: Record<string, number> = {};
  for (const hit of hits) {
    if (!hit.result) continue;
    const family = hit.result.split(/[._\-\s]/)[0]?.toLowerCase() ?? "";
    if (family) counts[family] = (counts[family] ?? 0) + 1;
  }

  // Sort by frequency
  const top = Object.entries(counts).sort((a, b) => b[1] - a[1])[0]?.[0];
  if (!top) return null;

  const MAP: Record<string, { label: string; icon: string; color: string; bg: string; border: string }> = {
    phishing:    { label: "Phishing",    icon: "🎣", color: "text-red-400",    bg: "bg-red-500/10",    border: "border-red-500/40" },
    trojan:      { label: "Trojan",      icon: "🐴", color: "text-red-500",    bg: "bg-red-600/10",    border: "border-red-600/40" },
    malware:     { label: "Malware",     icon: "🦠", color: "text-red-400",    bg: "bg-red-500/10",    border: "border-red-500/40" },
    ransomware:  { label: "Ransomware",  icon: "🔒", color: "text-red-600",    bg: "bg-red-700/10",    border: "border-red-700/40" },
    spyware:     { label: "Spyware",     icon: "👁",  color: "text-orange-400", bg: "bg-orange-500/10", border: "border-orange-500/35" },
    adware:      { label: "Adware",      icon: "📢", color: "text-orange-400", bg: "bg-orange-400/8",  border: "border-orange-400/30" },
    spam:        { label: "Spam",        icon: "📧", color: "text-orange-300", bg: "bg-orange-300/8",  border: "border-orange-300/25" },
    backdoor:    { label: "Backdoor",    icon: "🚪", color: "text-red-500",    bg: "bg-red-600/10",    border: "border-red-600/40" },
    exploit:     { label: "Exploit",     icon: "💉", color: "text-red-400",    bg: "bg-red-500/10",    border: "border-red-500/40" },
    suspicious:  { label: "Suspicious",  icon: "⚠️", color: "text-orange-400", bg: "bg-orange-400/8",  border: "border-orange-400/30" },
    malicious:   { label: "Malicious",   icon: "☠️", color: "text-red-400",    bg: "bg-red-500/10",    border: "border-red-500/40" },
  };

  return MAP[top] ?? { label: top.charAt(0).toUpperCase() + top.slice(1), icon: "⚠️", color: "text-orange-400", bg: "bg-orange-400/8", border: "border-orange-400/30" };
}

function DetectionBar({ detections, total }: { detections: number; total: number }) {
  const pct = total > 0 ? (detections / total) * 100 : 0;
  const color = detections === 0 ? "bg-safe" : detections <= 5 ? "bg-warning" : "bg-danger";
  return (
    <div className="flex items-center gap-2">
      <div className="flex-1 h-1.5 bg-muted/25 overflow-hidden rounded-full" style={{ minWidth: 60 }}>
        <div className={`h-full transition-all duration-700 ${color}`} style={{ width: `${pct}%` }} />
      </div>
      <span className="font-mono text-xs tabular-nums shrink-0">
        <span className={detections > 0 ? "text-danger font-bold" : "text-safe"}>{detections}</span>
        <span className="text-muted-foreground">/{total}</span>
      </span>
    </div>
  );
}

function VtEngineBreakdown({ hits }: { hits: NonNullable<EngineResult["vtEngineHits"]> }) {
  const [expanded, setExpanded] = useState(false);
  const MAX_VISIBLE = 6;
  const visible = expanded ? hits : hits.slice(0, MAX_VISIBLE);
  const hasMore = hits.length > MAX_VISIBLE;

  return (
    <div className="flex flex-col gap-2 pt-2 border-t border-border/40">
      <div className="font-mono text-[10px] uppercase tracking-widest text-muted-foreground">
        Flagging Engines ({hits.length})
      </div>

      <div className="grid grid-cols-1 sm:grid-cols-2 gap-1.5">
        {visible.map((hit, i) => {
          const style = categoryStyle(hit.category);
          const threatLabel = normalizeThreatLabel(hit.result);
          return (
            <div
              key={`${hit.engine}-${i}`}
              className={`flex flex-col gap-0.5 border px-3 py-2 ${style.border} ${style.bg}`}
            >
              <div className="flex items-center justify-between gap-2">
                <span className="font-mono text-xs text-foreground font-medium truncate">{hit.engine}</span>
                <span className={`font-mono text-[9px] uppercase tracking-wider shrink-0 ${style.color}`}>
                  {hit.category}
                </span>
              </div>
              {threatLabel && (
                <span className="font-mono text-[10px] text-muted-foreground truncate" title={threatLabel}>
                  {threatLabel}
                </span>
              )}
            </div>
          );
        })}
      </div>

      {hasMore && (
        <button
          onClick={() => setExpanded((e) => !e)}
          className="flex items-center gap-1 font-mono text-[10px] text-muted-foreground hover:text-foreground uppercase tracking-wider transition-colors mt-1"
        >
          <ChevronDown className={`w-3 h-3 transition-transform ${expanded ? "rotate-180" : ""}`} />
          {expanded ? "Show less" : `Show ${hits.length - MAX_VISIBLE} more engines`}
        </button>
      )}
    </div>
  );
}

export function EngineResults({ results }: { results: EngineResult[] }) {
  if (!results || results.length === 0) {
    return <div className="py-6 text-center text-xs font-mono text-muted-foreground">No engine data available</div>;
  }

  const vtResult = results.find((r) => r.engine === "VirusTotal");
  const others = results.filter((r) => r.engine !== "VirusTotal");
  const threatType = vtResult?.vtEngineHits ? dominantThreatType(vtResult.vtEngineHits) : null;

  return (
    <div className="flex flex-col gap-4">
      {/* VirusTotal — hero display */}
      {vtResult && (
        <div className={`border p-4 flex flex-col gap-3 ${
          vtResult.detections > 0
            ? "border-danger/40 bg-danger/5"
            : "border-safe/25 bg-safe/5"
        }`}>
          <div className="flex items-start justify-between gap-4">
            <div className="flex-1 min-w-0">
              <div className="flex items-center gap-2 flex-wrap">
                <span className="text-base">🦠</span>
                <span className="font-semibold text-sm text-foreground">VirusTotal</span>
                <span className={`font-mono text-[9px] uppercase tracking-widest border px-1.5 py-0.5 ${
                  vtResult.source === "live"
                    ? "border-safe/30 text-safe bg-safe/5"
                    : "border-border text-muted-foreground"
                }`}>
                  {vtResult.source === "live" ? "● LIVE" : "CACHED"}
                </span>

                {/* Prominent threat type badge */}
                {threatType && (
                  <span className={`flex items-center gap-1 font-mono text-[10px] font-bold uppercase tracking-widest border px-2 py-0.5 ${threatType.color} ${threatType.bg} ${threatType.border}`}>
                    <span>{threatType.icon}</span>
                    <span>{threatType.label} Detected</span>
                  </span>
                )}
              </div>
              <p className="text-xs text-muted-foreground mt-1.5 leading-relaxed">
                {vtResult.detections === 0
                  ? `Checked against ${vtResult.total} antivirus engines — no threats detected.`
                  : `${vtResult.detections} out of ${vtResult.total} engines flagged this URL${threatType ? ` as ${threatType.label.toLowerCase()}` : " as dangerous"}.`}
              </p>
            </div>
            <div className="shrink-0 text-right">
              <div className={`font-mono font-bold text-2xl tabular-nums ${
                vtResult.detections === 0 ? "text-safe" : "text-danger"
              }`}>
                {vtResult.detections}/{vtResult.total}
              </div>
              <div className="font-mono text-[9px] text-muted-foreground uppercase tracking-widest">engines</div>
            </div>
          </div>

          <DetectionBar detections={vtResult.detections} total={vtResult.total} />

          {/* Per-engine breakdown — only shown when there are hits */}
          {vtResult.vtEngineHits && vtResult.vtEngineHits.length > 0 && (
            <VtEngineBreakdown hits={vtResult.vtEngineHits} />
          )}
        </div>
      )}

      {/* Other engines */}
      {others.length > 0 && (
        <div className="flex flex-col divide-y divide-border/30 border border-border/60">
          {others.map((r, i) => {
            const verdictStyle =
              r.verdict === "clean"      ? "text-safe" :
              r.verdict === "suspicious" ? "text-warning" :
              r.verdict === "malicious"  ? "text-danger" :
              "text-muted-foreground";

            return (
              <div key={`${r.engine}-${i}`} className="flex items-center gap-3 px-3 py-2.5 hover:bg-muted/10 transition-colors">
                <div className="flex-1 min-w-0">
                  <div className="font-mono text-xs text-foreground">{r.engine}</div>
                  {r.details && (
                    <div className="font-mono text-[9px] text-muted-foreground/60 truncate mt-0.5">{r.details}</div>
                  )}
                </div>
                <div className="shrink-0 flex items-center gap-3">
                  <DetectionBar detections={r.detections} total={r.total} />
                  <span className={`font-mono text-[9px] uppercase font-semibold w-16 text-right ${verdictStyle}`}>
                    {r.verdict}
                  </span>
                </div>
              </div>
            );
          })}
        </div>
      )}
    </div>
  );
}
