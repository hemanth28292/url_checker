import { StaticAnalysis, LexicalCheck } from "@workspace/api-client-react/src/generated/api.schemas";
import { Badge } from "@/components/ui/badge";
import { Collapsible, CollapsibleContent, CollapsibleTrigger } from "@/components/ui/collapsible";
import { ChevronDown, Check, AlertTriangle, X } from "lucide-react";
import { useState } from "react";

// Category display order — determines section order in the UI
const CATEGORY_ORDER = [
  "Obfuscation Vectors",
  "Protocol & Scheme",
  "Domain Integrity",
  "URL Structure",
  "Application Vulnerabilities",
  "Phishing Signals",
];

// Category → icon label mapping
const CATEGORY_ICONS: Record<string, string> = {
  "Obfuscation Vectors": "OBF",
  "Protocol & Scheme": "PRO",
  "Domain Integrity": "DOM",
  "URL Structure": "URL",
  "Application Vulnerabilities": "APP",
  "Phishing Signals": "PHI",
};

export function StaticChecks({ analysis }: { analysis: StaticAnalysis }) {
  if (!analysis || !analysis.checks) return null;

  // Group by the category field now provided by the API
  const grouped: Record<string, LexicalCheck[]> = {};
  for (const check of analysis.checks) {
    const cat = check.category ?? "Other";
    if (!grouped[cat]) grouped[cat] = [];
    grouped[cat].push(check);
  }

  // Render in defined order, then any remaining categories
  const orderedKeys = [
    ...CATEGORY_ORDER.filter((c) => grouped[c]),
    ...Object.keys(grouped).filter((c) => !CATEGORY_ORDER.includes(c)),
  ];

  const failCount = analysis.checks.filter((c) => c.status === "fail").length;
  const warnCount = analysis.checks.filter((c) => c.status === "warn").length;
  const passCount = analysis.checks.filter((c) => c.status === "pass").length;

  return (
    <div className="flex flex-col gap-2">
      {/* Summary bar */}
      <div className="flex items-center gap-3 font-mono text-[10px] mb-2 text-muted-foreground">
        <span className="text-safe">{passCount} PASS</span>
        <span className="text-muted-foreground/40">·</span>
        <span className="text-warning">{warnCount} WARN</span>
        <span className="text-muted-foreground/40">·</span>
        <span className="text-danger">{failCount} FAIL</span>
        <span className="text-muted-foreground/40">·</span>
        <span>{analysis.checks.length} total checks</span>
      </div>

      {orderedKeys.map((category) => (
        <CheckGroup
          key={category}
          title={category}
          tag={CATEGORY_ICONS[category] ?? "CHK"}
          checks={grouped[category]}
        />
      ))}

      {(analysis.typosquatDistance != null) && (
        <div className="mt-3 pt-3 border-t border-border/30 font-mono text-xs flex justify-between items-center text-muted-foreground">
          <span>Typosquat edit distance</span>
          <span className={analysis.typosquatDistance <= 2 ? "text-warning font-bold" : "text-foreground"}>
            {analysis.typosquatDistance}
          </span>
        </div>
      )}
      {analysis.closestBrand && (
        <div className="font-mono text-xs flex justify-between items-center text-muted-foreground">
          <span>Closest brand match</span>
          <span className="text-primary">{analysis.closestBrand}</span>
        </div>
      )}
    </div>
  );
}

function CheckGroup({ title, tag, checks }: { title: string; tag: string; checks: LexicalCheck[] }) {
  const failCount = checks.filter((c) => c.status === "fail").length;
  const warnCount = checks.filter((c) => c.status === "warn").length;
  const hasBadge = failCount > 0 || warnCount > 0;
  const [open, setOpen] = useState(hasBadge);

  return (
    <Collapsible open={open} onOpenChange={setOpen} className="border border-border/30 bg-card/20">
      <CollapsibleTrigger
        className="flex items-center justify-between w-full p-3 font-mono text-xs uppercase tracking-wider hover:bg-muted/20 transition-colors"
        data-testid={`collapsible-${tag}`}
      >
        <div className="flex items-center gap-2">
          <span className="text-[9px] border border-border/50 text-muted-foreground px-1 py-0.5 leading-none tracking-widest">
            {tag}
          </span>
          <span className={hasBadge ? "text-foreground" : "text-muted-foreground"}>{title}</span>
        </div>
        <div className="flex items-center gap-2">
          {failCount > 0 && (
            <span className="text-[9px] text-danger border border-danger/30 bg-danger/5 px-1.5 py-0.5 leading-none">
              {failCount} FAIL
            </span>
          )}
          {warnCount > 0 && (
            <span className="text-[9px] text-warning border border-warning/30 bg-warning/5 px-1.5 py-0.5 leading-none">
              {warnCount} WARN
            </span>
          )}
          <ChevronDown className={`w-3 h-3 text-muted-foreground transition-transform ${open ? "rotate-180" : ""}`} />
        </div>
      </CollapsibleTrigger>

      <CollapsibleContent>
        <div className="flex flex-col divide-y divide-border/20 border-t border-border/30">
          {checks.map((check) => (
            <div
              key={check.id}
              className="p-3 flex items-start gap-3"
              data-testid={`check-row-${check.id}`}
            >
              <StatusBadge status={check.status} />
              <div className="flex-1 font-mono min-w-0">
                <div className="flex items-center gap-2">
                  <span className="text-[9px] text-muted-foreground/50 tabular-nums shrink-0">{check.id}</span>
                  <span className="text-xs text-foreground leading-snug">{check.label}</span>
                </div>
                <div className="text-[10px] text-muted-foreground mt-1 leading-relaxed break-words">
                  {check.message}
                </div>
              </div>
              {check.weight > 0 && (
                <span className="shrink-0 text-[9px] font-bold text-muted-foreground tabular-nums mt-0.5">
                  +{check.weight}
                </span>
              )}
            </div>
          ))}
        </div>
      </CollapsibleContent>
    </Collapsible>
  );
}

function StatusBadge({ status }: { status: string }) {
  if (status === "pass") {
    return (
      <div className="shrink-0 mt-0.5">
        <Check className="w-3 h-3 text-safe" />
      </div>
    );
  }
  if (status === "warn") {
    return (
      <div className="shrink-0 mt-0.5">
        <AlertTriangle className="w-3 h-3 text-warning" />
      </div>
    );
  }
  return (
    <div className="shrink-0 mt-0.5">
      <X className="w-3 h-3 text-danger" />
    </div>
  );
}
