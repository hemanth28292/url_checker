import { UrlScanData } from "@workspace/api-client-react/src/generated/api.schemas";
import { ExternalLink, Globe, MapPin, Server, Wifi, Package, Database, Cpu, Image as ImageIcon } from "lucide-react";
import { useState } from "react";
import { Collapsible, CollapsibleContent, CollapsibleTrigger } from "@/components/ui/collapsible";
import { ChevronDown } from "lucide-react";

function formatBytes(bytes: number | null | undefined): string {
  if (bytes == null) return "—";
  if (bytes < 1024) return `${bytes} B`;
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`;
  return `${(bytes / (1024 * 1024)).toFixed(2)} MB`;
}

function InfoRow({ icon, label, value }: { icon: React.ReactNode; label: string; value: React.ReactNode }) {
  return (
    <div className="flex items-start gap-3 py-2 border-b border-border/40 last:border-0">
      <span className="text-primary shrink-0 mt-0.5">{icon}</span>
      <span className="text-muted-foreground font-mono text-[10px] uppercase tracking-wider w-24 shrink-0 mt-0.5">{label}</span>
      <span className="font-mono text-xs text-foreground break-all">{value ?? "—"}</span>
    </div>
  );
}

export function UrlScanPanel({ data }: { data: UrlScanData }) {
  const [screenshotError, setScreenshotError] = useState(false);
  const [domainsOpen, setDomainsOpen] = useState(false);
  const [urlsOpen, setUrlsOpen] = useState(false);

  if (data.status === "no_key") {
    return (
      <div className="p-4 font-mono text-xs text-muted-foreground border border-border/30 bg-card/20">
        URLScan.io not configured — URLSCAN_API_KEY missing.
      </div>
    );
  }

  if (data.status === "error") {
    return (
      <div className="p-4 font-mono text-xs text-danger border border-danger/20 bg-danger/5">
        URLScan.io error: {data.error}
      </div>
    );
  }

  if (data.status === "timeout") {
    return (
      <div className="p-4 font-mono text-xs text-warning border border-warning/20 bg-warning/5">
        ⏱ {data.error ?? "URLScan.io timed out — showing heuristic analysis only."}
      </div>
    );
  }

  const { page, stats, verdicts, screenshotUrl, domSnapshotUrl, technologies, domains, urls } = data;

  return (
    <div className="flex flex-col gap-4">
      {/* URLScan verdict tags */}
      {verdicts && (
        <div className="flex flex-wrap items-center gap-2">
          {verdicts.malicious && (
            <span className="font-mono text-[10px] uppercase tracking-widest border border-danger/50 bg-danger/10 text-danger px-2 py-0.5">
              ⚠ MALICIOUS
            </span>
          )}
          {(verdicts.score != null) && (
            <span className="font-mono text-[10px] uppercase tracking-widest border border-border/40 text-muted-foreground px-2 py-0.5">
              URLScan Score: {verdicts.score}
            </span>
          )}
          {verdicts.tags?.map((tag) => (
            <span key={tag} className="font-mono text-[10px] uppercase tracking-widest border border-primary/30 bg-primary/5 text-primary px-2 py-0.5">
              {tag}
            </span>
          ))}
        </div>
      )}

      {/* Two-column: Screenshot + Intelligence */}
      <div className="grid grid-cols-1 xl:grid-cols-2 gap-4">

        {/* Live Screenshot */}
        <div className="flex flex-col gap-2">
          <div className="text-[10px] font-mono uppercase tracking-widest text-muted-foreground mb-1 flex items-center gap-2">
            <ImageIcon className="w-3 h-3 text-primary" /> Live Screenshot
          </div>

          {/* Browser chrome mock */}
          <div className={`border flex flex-col overflow-hidden ${verdicts?.malicious ? "border-danger/60 shadow-[0_0_16px_hsl(0_84%_55%/0.2)]" : "border-border/50"}`}>
            {/* Fake browser bar */}
            <div className="bg-card flex items-center gap-2 px-3 py-2 border-b border-border/50">
              <div className="flex gap-1.5">
                <div className="w-2 h-2 rounded-full bg-danger/60" />
                <div className="w-2 h-2 rounded-full bg-warning/60" />
                <div className="w-2 h-2 rounded-full bg-safe/60" />
              </div>
              <div className="flex-1 bg-background border border-border/40 px-2 py-0.5 font-mono text-[9px] text-muted-foreground truncate">
                {page?.url ?? "—"}
              </div>
            </div>

            {/* Screenshot */}
            {screenshotUrl && !screenshotError ? (
              <img
                src={screenshotUrl}
                alt="Live site screenshot"
                className="w-full object-cover object-top"
                style={{ maxHeight: "240px" }}
                onError={() => setScreenshotError(true)}
              />
            ) : (
              <div className="w-full h-40 bg-muted/10 flex flex-col items-center justify-center gap-2 text-muted-foreground/40 font-mono text-xs">
                <ImageIcon className="w-8 h-8 stroke-1" />
                <span>Screenshot not available</span>
              </div>
            )}
          </div>

          {/* Page meta */}
          <div className="font-mono text-xs flex flex-col gap-1 mt-1">
            {page?.title && (
              <div className="text-foreground/80 truncate">{page.title}</div>
            )}
            {domSnapshotUrl && (
              <a
                href={domSnapshotUrl}
                target="_blank"
                rel="noopener noreferrer"
                className="inline-flex items-center gap-1 text-primary hover:text-primary/80 text-[10px] uppercase tracking-wider transition-colors"
              >
                <ExternalLink className="w-3 h-3" /> View Full DOM →
              </a>
            )}
          </div>
        </div>

        {/* Site Intelligence */}
        <div className="flex flex-col">
          <div className="text-[10px] font-mono uppercase tracking-widest text-muted-foreground mb-3 flex items-center gap-2">
            <Cpu className="w-3 h-3 text-primary" /> Site Intelligence
          </div>

          <div className="flex flex-col border border-border/40 bg-card/20 px-3 divide-y divide-border/20">
            <InfoRow icon={<Globe className="w-3 h-3" />} label="Domain" value={page?.domain} />
            <InfoRow icon={<MapPin className="w-3 h-3" />} label="Country" value={page?.country} />
            <InfoRow icon={<Server className="w-3 h-3" />} label="Server" value={page?.server} />
            <InfoRow icon={<Wifi className="w-3 h-3" />} label="IP" value={page?.ip} />
            <InfoRow icon={<Package className="w-3 h-3" />} label="Requests" value={stats?.requests?.toString()} />
            <InfoRow icon={<Globe className="w-3 h-3" />} label="Domains Hit" value={stats?.domains?.toString()} />
            <InfoRow icon={<Wifi className="w-3 h-3" />} label="Unique IPs" value={stats?.uniqIPs?.toString()} />
            <InfoRow icon={<Database className="w-3 h-3" />} label="Data" value={formatBytes(stats?.dataLength)} />
            {technologies && technologies.length > 0 && (
              <InfoRow
                icon={<Cpu className="w-3 h-3" />}
                label="Tech"
                value={
                  <span className="flex flex-wrap gap-1">
                    {technologies.map((t) => (
                      <span key={t} className="border border-primary/20 bg-primary/5 text-primary px-1 py-0.5 text-[9px]">{t}</span>
                    ))}
                  </span>
                }
              />
            )}
          </div>
        </div>
      </div>

      {/* Network domains tag cloud */}
      {domains && domains.length > 0 && (
        <Collapsible open={domainsOpen} onOpenChange={setDomainsOpen} className="border border-border/30">
          <CollapsibleTrigger className="flex items-center justify-between w-full p-3 font-mono text-[10px] uppercase tracking-widest text-muted-foreground hover:bg-muted/10 transition-colors">
            <span className="flex items-center gap-2">
              <Globe className="w-3 h-3 text-primary" /> Network Map ({domains.length} domains)
            </span>
            <ChevronDown className={`w-3 h-3 transition-transform ${domainsOpen ? "rotate-180" : ""}`} />
          </CollapsibleTrigger>
          <CollapsibleContent>
            <div className="p-3 border-t border-border/30 flex flex-wrap gap-1.5 max-h-40 overflow-y-auto">
              {domains.map((d) => (
                <span
                  key={d}
                  className="font-mono text-[9px] px-2 py-0.5 border border-border/40 text-muted-foreground hover:text-foreground hover:border-primary/40 transition-colors cursor-default"
                  title={d}
                >
                  {d}
                </span>
              ))}
            </div>
          </CollapsibleContent>
        </Collapsible>
      )}

      {/* Raw URLs */}
      {urls && urls.length > 0 && (
        <Collapsible open={urlsOpen} onOpenChange={setUrlsOpen} className="border border-border/30">
          <CollapsibleTrigger className="flex items-center justify-between w-full p-3 font-mono text-[10px] uppercase tracking-widest text-muted-foreground hover:bg-muted/10 transition-colors">
            <span className="flex items-center gap-2">
              <ExternalLink className="w-3 h-3 text-primary" /> Raw URLs Loaded ({urls.length})
            </span>
            <ChevronDown className={`w-3 h-3 transition-transform ${urlsOpen ? "rotate-180" : ""}`} />
          </CollapsibleTrigger>
          <CollapsibleContent>
            <div className="border-t border-border/30 max-h-48 overflow-y-auto divide-y divide-border/20">
              {urls.map((u, i) => (
                <div key={i} className="px-3 py-1.5 font-mono text-[9px] text-muted-foreground hover:text-foreground hover:bg-muted/10 transition-colors truncate" title={u}>
                  {u.length > 80 ? u.slice(0, 80) + "…" : u}
                </div>
              ))}
            </div>
          </CollapsibleContent>
        </Collapsible>
      )}
    </div>
  );
}
