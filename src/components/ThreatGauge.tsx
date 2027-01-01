"use client";

import React from "react";
import type { ThreatSeverity } from "@/lib/security/types";

interface ThreatGaugeProps {
  score: number;
  severity: ThreatSeverity;
}

export function ThreatGauge({ score, severity }: ThreatGaugeProps) {
  const radius = 44;
  const circumference = Math.PI * radius; // semicircle
  const offset = circumference - (Math.min(100, Math.max(0, score)) / 100) * circumference;

  const strokeColor =
    severity === "critical"
      ? "#f43f5e"
      : severity === "high"
      ? "#fb923c"
      : severity === "elevated"
      ? "#fbbf24"
      : "#10b981";

  const badgeCls =
    severity === "critical"
      ? "border-rose-500/50 bg-rose-500/15 text-rose-300"
      : severity === "high"
      ? "border-orange-500/50 bg-orange-500/15 text-orange-300"
      : severity === "elevated"
      ? "border-amber-500/50 bg-amber-500/15 text-amber-300"
      : "border-emerald-500/50 bg-emerald-500/15 text-emerald-300";

  return (
    <div className="flex flex-col items-center justify-center">
      <div className="relative flex h-24 w-36 items-end justify-center">
        <svg viewBox="0 0 110 64" className="h-24 w-36 overflow-visible">
          <path
            d="M 11 56 A 44 44 0 0 1 99 56"
            fill="none"
            stroke="#1e293b"
            strokeWidth="10"
            strokeLinecap="round"
          />
          <path
            d="M 11 56 A 44 44 0 0 1 99 56"
            fill="none"
            stroke={strokeColor}
            strokeWidth="10"
            strokeLinecap="round"
            strokeDasharray={circumference}
            strokeDashoffset={offset}
            className="transition-all duration-700"
          />
        </svg>
        <div className="absolute bottom-1 text-center">
          <div className="font-mono text-2xl font-extrabold text-white">{score}</div>
          <div className="text-[9px] uppercase tracking-widest text-slate-400">
            Risk / 100
          </div>
        </div>
      </div>

      <span
        className={`mt-2 rounded-full border px-3 py-0.5 text-[11px] font-bold uppercase tracking-wider ${badgeCls}`}
      >
        {severity}
      </span>
    </div>
  );
}
