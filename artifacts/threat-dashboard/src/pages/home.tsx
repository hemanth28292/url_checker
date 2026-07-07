import { useState } from "react";
import { useForm } from "react-hook-form";
import { zodResolver } from "@hookform/resolvers/zod";
import * as z from "zod";
import { useAnalyzeUrl } from "@workspace/api-client-react";
import { ThreatReport } from "@workspace/api-client-react/src/generated/api.schemas";
import { Loader2, ShieldCheck, ShieldAlert, AlertTriangle, Crosshair, Search } from "lucide-react";

import { ScoreGauge } from "@/components/dashboard/ScoreGauge";
import { EngineResults } from "@/components/dashboard/EngineResults";
import { StaticChecks } from "@/components/dashboard/StaticChecks";
import { NetworkDetails } from "@/components/dashboard/NetworkDetails";
import { LoadingSteps } from "@/components/dashboard/LoadingSteps";
import { ThreatProfile } from "@/components/dashboard/ThreatProfile";

import { Form, FormControl, FormField, FormItem, FormMessage } from "@/components/ui/form";

const formSchema = z.object({
  url: z.string().url({ message: "Please enter a valid URL including http:// or https://" }),
});

const EXAMPLES = [
  { label: "github.com", url: "https://github.com" },
  { label: "phishing example", url: "https://paypal.com.secure-verify.tk/wallet/reset" },
  { label: "injection", url: "http://192.168.1.1/%2F..%2F..%2Fetc%2Fpasswd" },
];

function verdictMeta(v: string) {
  switch (v) {
    case "SAFE":       return { label: "Safe",       color: "#3dba6f", dim: "rgba(61,186,111,0.12)" };
    case "SUSPICIOUS": return { label: "Suspicious", color: "#e6a020", dim: "rgba(230,160,32,0.12)" };
    case "HIGH_RISK":  return { label: "High Risk",  color: "#e04040", dim: "rgba(224,64,64,0.12)" };
    case "DANGEROUS":  return { label: "Dangerous",  color: "#e04040", dim: "rgba(224,64,64,0.18)" };
    default:           return { label: v,            color: "#888",    dim: "rgba(136,136,136,0.1)" };
  }
}

function VerdictIcon({ verdict, size = 20 }: { verdict: string; size?: number }) {
  const cls = `w-${size === 20 ? 5 : 4} h-${size === 20 ? 5 : 4}`;
  if (verdict === "SAFE")        return <ShieldCheck className={cls} />;
  if (verdict === "SUSPICIOUS")  return <AlertTriangle className={cls} />;
  return <ShieldAlert className={cls} />;
}

export default function Home() {
  const [report, setReport] = useState<ThreatReport | null>(null);

  const form = useForm<z.infer<typeof formSchema>>({
    resolver: zodResolver(formSchema),
    defaultValues: { url: "" },
  });

  const analyzeMutation = useAnalyzeUrl({
    mutation: {
      onSuccess: (data) => setReport(data),
      onError: () => form.setError("url", { type: "server", message: "Analysis failed. Please try again." }),
    },
  });

  function onSubmit(values: z.infer<typeof formSchema>) {
    setReport(null);
    analyzeMutation.mutate({ data: { url: values.url } });
  }

  const isPending = analyzeMutation.isPending;
  const hasResult = !!report;

  return (
    <div className="min-h-screen flex flex-col">

      {/* ── Top bar ─────────────────────────────────────────── */}
      <div className="flex items-center justify-between px-8 py-5 border-b border-border/60">
        <div className="flex items-center gap-2.5">
          <div className="w-7 h-7 border border-primary/60 flex items-center justify-center bg-primary/8">
            <Crosshair className="w-3.5 h-3.5 text-primary" />
          </div>
          <span className="font-mono font-bold tracking-widest text-sm">
            URL<span className="text-primary">GUARD</span>
          </span>
        </div>
        <span className="font-mono text-[10px] text-muted-foreground tracking-widest hidden sm:block">
          THREAT INTELLIGENCE PLATFORM
        </span>
      </div>

      {/* ── Hero / Search ────────────────────────────────────── */}
      {!hasResult && !isPending && (
        <div className="flex-1 flex flex-col items-center justify-center px-6 py-16">
          <div className="w-full max-w-2xl flex flex-col items-center gap-10">

            <div className="text-center flex flex-col gap-3">
              <h1 className="text-4xl sm:text-5xl font-bold tracking-tight text-foreground leading-tight">
                Is this URL <span className="text-primary">safe?</span>
              </h1>
              <p className="text-muted-foreground text-sm sm:text-base max-w-md mx-auto leading-relaxed">
                Scan any URL against 26 heuristic checks, VirusTotal engines, SSL validation, and DNS intelligence — in seconds.
              </p>
            </div>

            <Form {...form}>
              <form onSubmit={form.handleSubmit(onSubmit)} className="w-full flex flex-col gap-3">
                <FormField
                  control={form.control}
                  name="url"
                  render={({ field }) => (
                    <FormItem className="space-y-0">
                      <FormControl>
                        <div className="flex gap-0 border border-border/80 bg-card focus-within:border-primary/60 focus-within:shadow-[0_0_0_3px_hsl(0_78%_52%/0.1)] transition-all duration-200">
                          <div className="flex items-center pl-4 text-muted-foreground/50 shrink-0">
                            <Search className="w-4 h-4" />
                          </div>
                          <input
                            {...field}
                            placeholder="https://example.com"
                            autoComplete="off"
                            spellCheck={false}
                            className="flex-1 bg-transparent px-3 py-4 text-sm font-mono outline-none placeholder:text-muted-foreground/30 text-foreground"
                          />
                          <button
                            type="submit"
                            disabled={isPending}
                            className="px-6 py-4 bg-primary text-white font-mono text-xs font-semibold tracking-widest uppercase hover:bg-primary/85 transition-colors disabled:opacity-60 shrink-0"
                          >
                            {isPending ? <Loader2 className="w-4 h-4 animate-spin" /> : "SCAN →"}
                          </button>
                        </div>
                      </FormControl>
                      <FormMessage className="font-mono text-xs text-destructive mt-2 pl-1" />
                    </FormItem>
                  )}
                />

              </form>
            </Form>

          </div>
        </div>
      )}

      {/* ── Loading ──────────────────────────────────────────── */}
      {isPending && (
        <div className="flex-1 flex items-center justify-center px-6 py-16">
          <LoadingSteps />
        </div>
      )}

      {/* ── Results ──────────────────────────────────────────── */}
      {hasResult && report && (
        <div className="flex-1 flex flex-col">

          {/* Compact search bar when results are showing */}
          <div className="px-6 py-4 border-b border-border/60 bg-card/30">
            <Form {...form}>
              <form onSubmit={form.handleSubmit(onSubmit)} className="max-w-4xl mx-auto">
                <FormField
                  control={form.control}
                  name="url"
                  render={({ field }) => (
                    <FormItem className="space-y-0">
                      <FormControl>
                        <div className="flex gap-0 border border-border/80 bg-background/80 focus-within:border-primary/60 transition-all duration-200">
                          <div className="flex items-center pl-3 text-muted-foreground/50 shrink-0">
                            <Search className="w-3.5 h-3.5" />
                          </div>
                          <input
                            {...field}
                            placeholder="Scan another URL..."
                            autoComplete="off"
                            spellCheck={false}
                            className="flex-1 bg-transparent px-3 py-2.5 text-xs font-mono outline-none placeholder:text-muted-foreground/30 text-foreground"
                          />
                          <button
                            type="submit"
                            disabled={isPending}
                            className="px-4 py-2.5 bg-primary text-white font-mono text-[10px] font-semibold tracking-widest uppercase hover:bg-primary/85 transition-colors disabled:opacity-60 shrink-0"
                          >
                            {isPending ? <Loader2 className="w-3 h-3 animate-spin" /> : "SCAN →"}
                          </button>
                        </div>
                      </FormControl>
                    </FormItem>
                  )}
                />
              </form>
            </Form>
          </div>

          <div className="flex-1 max-w-7xl mx-auto w-full px-6 py-6 flex flex-col gap-5 animate-in fade-in duration-400">

            {/* ── Verdict Banner ── */}
            {(() => {
              const vm = verdictMeta(report.masterVerdict);
              return (
                <div
                  className="flex items-center gap-5 px-6 py-5 border"
                  style={{ borderColor: `${vm.color}30`, background: vm.dim }}
                >
                  <div style={{ color: vm.color }}>
                    <VerdictIcon verdict={report.masterVerdict} />
                  </div>
                  <div className="flex-1 min-w-0">
                    <div className="flex items-baseline gap-3 flex-wrap">
                      <span className="font-bold text-lg text-foreground">{vm.label}</span>
                      <span className="font-mono text-xs text-muted-foreground truncate max-w-sm sm:max-w-lg">
                        {report.url}
                      </span>
                    </div>
                    <div className="font-mono text-[10px] text-muted-foreground mt-0.5">
                      {new Date(report.analyzedAt).toLocaleString()} · {report.staticAnalysis.checks.length} checks · VirusTotal + SSL + DNS
                    </div>
                  </div>
                  <div className="shrink-0 text-right">
                    <div className="font-mono font-bold text-3xl" style={{ color: vm.color }}>
                      {report.masterScore}
                    </div>
                    <div className="font-mono text-[9px] text-muted-foreground uppercase tracking-widest">risk score</div>
                  </div>
                </div>
              );
            })()}

            {/* ── Main grid ── */}
            <div className="grid grid-cols-1 lg:grid-cols-12 gap-5">

              {/* Left column */}
              <div className="lg:col-span-4 flex flex-col gap-5">

                {/* Score gauge */}
                <Section title="Risk Score">
                  <div className="flex items-center justify-center py-4">
                    <ScoreGauge score={report.masterScore} />
                  </div>
                </Section>

                {/* Network */}
                <Section title="Network">
                  <NetworkDetails analysis={report.networkAnalysis} />
                </Section>

              </div>

              {/* Right column */}
              <div className="lg:col-span-8 flex flex-col gap-5">

                {/* Engine results */}
                <Section title="Threat Engines">
                  <EngineResults results={report.engineResults} />
                </Section>

                {/* Heuristics */}
                <Section title={`Heuristic Checks (${report.staticAnalysis.checks.length})`}>
                  <StaticChecks analysis={report.staticAnalysis} />
                </Section>

              </div>
            </div>

            {/* ── Threat Profile ── */}
            <Section title="Detected Attack Vectors">
              <ThreatProfile
                staticAnalysis={report.staticAnalysis}
                engineResults={report.engineResults}
              />
            </Section>

          </div>
        </div>
      )}

    </div>
  );
}

function Section({
  title,
  children,
  accent,
}: {
  title: string;
  children: React.ReactNode;
  accent?: boolean | null;
}) {
  return (
    <div
      className={`border bg-card/60 flex flex-col ${
        accent ? "border-danger/40 shadow-[0_0_20px_hsl(0_78%_52%/0.1)]" : "border-border/70"
      }`}
    >
      <div className={`px-4 py-3 border-b flex items-center gap-2 ${accent ? "border-danger/30" : "border-border/60"}`}>
        {accent && <span className="w-1.5 h-1.5 rounded-full bg-danger animate-pulse shrink-0" />}
        <span className="font-mono text-[10px] uppercase tracking-widest text-muted-foreground">{title}</span>
      </div>
      <div className="p-4">{children}</div>
    </div>
  );
}
