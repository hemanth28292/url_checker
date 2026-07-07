import { useEffect, useState } from "react";

const STEPS = [
  { id: 1, total: 4, label: "Decoding URL obfuscation vectors & IDN homograph analysis..." },
  { id: 2, total: 4, label: "Analyzing domain integrity, TLD risk & typosquatting distance..." },
  { id: 3, total: 4, label: "Testing protocol, payload injection & behavioral signatures..." },
  { id: 4, total: 4, label: "Querying live VirusTotal threat intel & DNS/SSL verification..." },
];

const INTERVAL_MS = 800;

export function LoadingSteps() {
  const [visibleCount, setVisibleCount] = useState(1);
  const [dotCount, setDotCount] = useState(0);

  useEffect(() => {
    const interval = setInterval(() => {
      setVisibleCount((c) => Math.min(c + 1, STEPS.length));
    }, INTERVAL_MS);
    return () => clearInterval(interval);
  }, []);

  useEffect(() => {
    const blink = setInterval(() => setDotCount((d) => (d + 1) % 4), 350);
    return () => clearInterval(blink);
  }, []);

  const dots = ".".repeat(dotCount);

  return (
    <div className="w-full max-w-2xl mx-auto font-mono space-y-3 border border-primary/20 p-6 bg-card/30">
      <div className="flex items-center gap-2 text-primary text-xs uppercase tracking-widest mb-5 border-b border-primary/20 pb-4">
        <span className="inline-block w-2 h-2 bg-primary animate-pulse" />
        <span>URLGUARD // Threat Analysis Pipeline</span>
      </div>

      {STEPS.slice(0, visibleCount).map((step, i) => {
        const isActive = i === visibleCount - 1;
        const isDone = i < visibleCount - 1;
        return (
          <div
            key={step.id}
            className={`flex items-start gap-3 text-xs transition-all duration-300 ${
              isDone ? "opacity-35" : isActive ? "text-foreground" : "text-muted-foreground"
            }`}
          >
            <span className="shrink-0 text-primary/70 select-none tabular-nums">
              [{step.id.toString().padStart(2, "0")}/{step.total}]
            </span>
            <span className={`flex-1 ${isDone ? "line-through decoration-muted-foreground/30" : ""}`}>
              {step.label}
              {isActive && <span className="text-primary">{dots}</span>}
            </span>
            {isDone && (
              <span className="shrink-0 text-safe text-[10px] tracking-wider font-bold">DONE</span>
            )}
            {isActive && (
              <span className="shrink-0 text-primary text-[10px] tracking-wider animate-pulse">LIVE</span>
            )}
          </div>
        );
      })}
    </div>
  );
}
