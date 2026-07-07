import { useEffect, useState } from "react";

interface ScoreGaugeProps {
  score: number;
}

export function ScoreGauge({ score }: ScoreGaugeProps) {
  const [value, setValue] = useState(0);

  useEffect(() => {
    const timer = setTimeout(() => setValue(score), 120);
    return () => clearTimeout(timer);
  }, [score]);

  const getColor = (s: number) => {
    if (s <= 20) return "hsl(142 72% 45%)";   // safe green
    if (s <= 50) return "hsl(38 92% 52%)";    // amber
    if (s <= 79) return "hsl(22 100% 52%)";   // orange
    return "hsl(0 84% 55%)";                  // danger red
  };

  const color = getColor(score);

  const radius = 40;
  const circumference = 2 * Math.PI * radius;
  const arcLength = circumference * 0.75;
  const dashoffset = arcLength - (value / 100) * arcLength;

  const getLabel = (s: number) => {
    if (s <= 20) return "SAFE";
    if (s <= 50) return "SUSPICIOUS";
    if (s <= 79) return "HIGH RISK";
    return "DANGEROUS";
  };

  return (
    <div className="relative w-44 h-44 flex flex-col items-center justify-center">
      <svg
        className="w-full h-full transform rotate-[135deg]"
        viewBox="0 0 100 100"
      >
        {/* Track */}
        <circle
          cx="50" cy="50" r={radius}
          fill="none"
          stroke="hsl(0 0% 10%)"
          strokeWidth="7"
          strokeDasharray={`${arcLength} ${circumference}`}
          strokeLinecap="butt"
        />
        {/* Progress */}
        <circle
          cx="50" cy="50" r={radius}
          fill="none"
          stroke={color}
          strokeWidth="7"
          strokeDasharray={`${arcLength} ${circumference}`}
          strokeDashoffset={dashoffset}
          strokeLinecap="butt"
          className="transition-all duration-1000 ease-out"
          style={{ filter: `drop-shadow(0 0 4px ${color})` }}
        />
      </svg>

      {/* Center text */}
      <div className="absolute inset-0 flex flex-col items-center justify-center mt-1">
        <span
          className="text-4xl font-mono font-bold tabular-nums"
          style={{ color }}
        >
          {value}
        </span>
        <span className="text-[8px] font-mono uppercase tracking-[0.3em] text-muted-foreground mt-1">
          {getLabel(score)}
        </span>
      </div>
    </div>
  );
}
