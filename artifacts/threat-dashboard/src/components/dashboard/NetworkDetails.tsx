import { NetworkAnalysis } from "@workspace/api-client-react/src/generated/api.schemas";
import { Accordion, AccordionContent, AccordionItem, AccordionTrigger } from "@/components/ui/accordion";
import { Globe, Lock, Server, MapPin, Building } from "lucide-react";

function Row({ label, value, accent }: { label: string; value: React.ReactNode; accent?: string }) {
  return (
    <div className="grid grid-cols-[90px_1fr] gap-x-3 gap-y-1 py-1.5 border-b border-border/20 last:border-0">
      <div className="font-mono text-[9px] uppercase tracking-wider text-muted-foreground flex items-center">{label}</div>
      <div className={`font-mono text-xs break-all ${accent ?? "text-foreground"}`}>{value}</div>
    </div>
  );
}

export function NetworkDetails({ analysis }: { analysis: NetworkAnalysis }) {
  if (!analysis) return null;
  const { ssl, dns } = analysis;

  return (
    <Accordion type="multiple" defaultValue={["ssl", "dns"]} className="w-full font-mono text-xs">
      <AccordionItem value="ssl" className="border-border/30">
        <AccordionTrigger className="hover:no-underline py-3 text-muted-foreground hover:text-foreground [&[data-state=open]>svg]:rotate-180">
          <div className="flex items-center gap-2 font-mono text-[10px] uppercase tracking-widest">
            <Lock className="w-3 h-3 text-primary" /> SSL / TLS
          </div>
        </AccordionTrigger>
        <AccordionContent className="pb-3">
          <div className="bg-muted/5 border border-border/20 px-3 py-1">
            <Row label="Status" value={ssl.status} accent={ssl.valid ? "text-safe" : "text-danger"} />
            {ssl.issuer   && <Row label="Issuer"   value={ssl.issuer} />}
            {ssl.subject  && <Row label="Subject"  value={ssl.subject} />}
            {ssl.validTo  && <Row label="Expiry"   value={new Date(ssl.validTo).toLocaleDateString()} />}
            {ssl.daysRemaining != null && (
              <Row
                label="Validity"
                value={`${ssl.daysRemaining} days remaining`}
                accent={ssl.daysRemaining < 30 ? "text-warning" : "text-foreground"}
              />
            )}
            {ssl.error && (
              <div className="mt-2 text-danger text-[10px] bg-danger/10 border border-danger/20 px-2 py-1.5">{ssl.error}</div>
            )}
          </div>
        </AccordionContent>
      </AccordionItem>

      <AccordionItem value="dns" className="border-border/30">
        <AccordionTrigger className="hover:no-underline py-3 text-muted-foreground hover:text-foreground [&[data-state=open]>svg]:rotate-180">
          <div className="flex items-center gap-2 font-mono text-[10px] uppercase tracking-widest">
            <Globe className="w-3 h-3 text-primary" /> DNS Resolution
          </div>
        </AccordionTrigger>
        <AccordionContent className="pb-3">
          <div className="bg-muted/5 border border-border/20 px-3 py-1">
            <Row label="Status"  value={dns.status} accent={dns.resolved ? "text-safe" : "text-warning"} />
            {dns.ipAddress && <Row label="IP" value={<span className="text-primary">{dns.ipAddress}</span>} />}
            {dns.org       && <Row label="Org" value={dns.org} />}
            {dns.country   && <Row label="Geo" value={`${dns.country}${dns.city ? ` — ${dns.city}` : ""}`} />}
            {dns.isp       && <Row label="ISP" value={dns.isp} />}
            {dns.error     && (
              <div className="mt-2 text-danger text-[10px] bg-danger/10 border border-danger/20 px-2 py-1.5">{dns.error}</div>
            )}
          </div>
        </AccordionContent>
      </AccordionItem>
    </Accordion>
  );
}
