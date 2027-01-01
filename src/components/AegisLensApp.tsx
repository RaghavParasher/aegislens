"use client";

import React, { useEffect, useState } from "react";
import {
  AlertOctagon,
  Bot,
  Check,
  CheckCircle2,
  Copy,
  Download,
  FileCode2,
  History,
  KeyRound,
  Link2Off,
  MailWarning,
  PackageSearch,
  Shield,
  ShieldAlert,
  ShieldCheck,
  Sparkles,
  Upload
} from "lucide-react";
import { ThreatGauge } from "@/components/ThreatGauge";
import {
  fetchGeminiSecondOpinion,
  runStaticThreatScan
} from "@/lib/security/analyzers";
import { THREAT_SAMPLES } from "@/lib/security/samples";
import type { ScanReport, ScanSurface } from "@/lib/security/types";

const HISTORY_KEY = "aegislens_history_v1";

export function AegisLensApp() {
  const [surface, setSurface] = useState<ScanSurface>("phishing");
  const [payload, setPayload] = useState<string>(THREAT_SAMPLES[0].payload);
  const [selectedSampleId, setSelectedSampleId] = useState<string>(THREAT_SAMPLES[0].id);

  const [report, setReport] = useState<ScanReport>(() =>
    runStaticThreatScan(THREAT_SAMPLES[0].payload, "phishing")
  );
  const [history, setHistory] = useState<ScanReport[]>([]);

  const [apiKey, setApiKey] = useState<string>("");
  const [showKeyBar, setShowKeyBar] = useState<boolean>(false);
  const [scanningAi, setScanningAi] = useState<boolean>(false);
  const [aiError, setAiError] = useState<string | null>(null);
  const [copiedIocs, setCopiedIocs] = useState<boolean>(false);
  const [checkedSteps, setCheckedSteps] = useState<Record<number, boolean>>({});

  useEffect(() => {
    try {
      const raw = window.localStorage.getItem(HISTORY_KEY);
      if (raw) {
        const parsed = JSON.parse(raw);
        if (Array.isArray(parsed)) setHistory(parsed);
      }
    } catch {
      // Ignore malformed storage
    }
  }, []);

  async function handleScan(text: string, targetSurface: ScanSurface) {
    if (!text.trim()) return;
    const base = runStaticThreatScan(text, targetSurface);
    setCheckedSteps({});
    setAiError(null);
    setReport(base);

    let finalReport = base;
    if (apiKey.trim()) {
      setScanningAi(true);
      try {
        const opinion = await fetchGeminiSecondOpinion(text, targetSurface, apiKey);
        finalReport = { ...base, aiSecondOpinion: opinion };
        setReport(finalReport);
      } catch (err) {
        setAiError(
          err instanceof Error
            ? `Gemini second opinion unavailable (${err.message}); deterministic scan results remain active.`
            : "Gemini second opinion unavailable; deterministic scan results remain active."
        );
      } finally {
        setScanningAi(false);
      }
    }

    setHistory((prev) => {
      const next = [finalReport, ...prev].slice(0, 8);
      try {
        window.localStorage.setItem(HISTORY_KEY, JSON.stringify(next));
      } catch {}
      return next;
    });
  }

  function handleSelectSample(sampleId: string) {
    const sample = THREAT_SAMPLES.find((s) => s.id === sampleId);
    if (!sample) return;
    setSelectedSampleId(sample.id);
    setSurface(sample.surface);
    setPayload(sample.payload);
    handleScan(sample.payload, sample.surface);
  }

  function handleFileUpload(e: React.ChangeEvent<HTMLInputElement>) {
    const file = e.target.files?.[0];
    e.target.value = "";
    if (!file) return;
    const reader = new FileReader();
    reader.onload = () => {
      const txt = typeof reader.result === "string" ? reader.result : "";
      if (!txt.trim()) return;
      const detectedSurface: ScanSurface = file.name.endsWith(".json")
        ? "supply_chain"
        : surface;
      setSelectedSampleId("custom");
      setSurface(detectedSurface);
      setPayload(txt);
      handleScan(txt, detectedSurface);
    };
    reader.readAsText(file);
  }

  async function copyDefangedIocs() {
    const text = report.iocs.map((i) => `[${i.risk.toUpperCase()}] ${i.defanged}`).join("\n");
    try {
      await navigator.clipboard?.writeText(text || "No IOCs extracted");
      setCopiedIocs(true);
      setTimeout(() => setCopiedIocs(false), 1800);
    } catch {
      // Clipboard API unavailable in restricted contexts
    }
  }

  function exportSocReport() {
    const md = `# AegisLens SOC Incident Report (${report.id})

- **Surface:** ${report.surface}
- **Risk Score:** ${report.riskScore}/100 (${report.severity.toUpperCase()})
- **Verdict:** ${report.verdict}
- **Framework Tags:** ${report.frameworkTags.join(", ") || "None"}

## Threat Findings (${report.findings.length})
${
  report.findings.length > 0
    ? report.findings
        .map(
          (f) =>
            `- **[${f.severity.toUpperCase()}] ${f.title}** (${f.frameworkTag})\n  - Evidence: \`${f.evidence}\`\n  - Fix: ${f.remediation}`
        )
        .join("\n")
    : "- No threat findings detected."
}

## Defanged Indicators of Compromise (IOCs)
${
  report.iocs.length > 0
    ? report.iocs.map((i) => `- \`${i.defanged}\` (${i.risk}) — ${i.note}`).join("\n")
    : "- None"
}

## Remediation Checklist
${report.remediationChecklist.map((r) => `- [ ] ${r}`).join("\n")}
${report.aiSecondOpinion ? `\n## AI Second Opinion\n${report.aiSecondOpinion}\n` : ""}
`;
    const blob = new Blob([md], { type: "text/markdown;charset=utf-8" });
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = `aegislens-report-${report.surface}.md`;
    a.click();
    setTimeout(() => URL.revokeObjectURL(url), 1000);
  }

  return (
    <div className="min-h-screen bg-[#05080f] text-slate-100">
      {/* Header */}
      <header className="sticky top-0 z-30 border-b border-slate-800/90 bg-[#080d18]/95 backdrop-blur">
        <div className="mx-auto flex max-w-7xl flex-wrap items-center justify-between gap-3 px-5 py-3.5">
          <div className="flex items-center gap-3">
            <div className="flex h-10 w-10 items-center justify-center rounded-2xl bg-gradient-to-br from-cyan-400 to-emerald-400 text-slate-950 font-bold shadow-lg shadow-cyan-500/20">
              <Shield className="h-5 w-5" />
            </div>
            <div>
              <div className="flex items-center gap-2">
                <span className="text-base font-bold tracking-tight text-white">
                  AegisLens
                </span>
                <span className="rounded-full border border-cyan-500/30 bg-cyan-500/10 px-2.5 py-0.5 text-[10px] font-semibold uppercase tracking-wider text-cyan-300">
                  SOC Threat Analyzer
                </span>
              </div>
              <p className="text-xs text-slate-400">
                Phishing Lookalikes, Prompt-Injection Guard &amp; npm Supply-Chain Scanner
              </p>
            </div>
          </div>

          <div className="flex flex-wrap items-center gap-2 text-xs">
            <button
              type="button"
              onClick={() => setShowKeyBar((v) => !v)}
              className={`inline-flex items-center gap-1.5 rounded-xl border px-3 py-2 font-medium transition ${
                apiKey
                  ? "border-cyan-500/50 bg-cyan-500/10 text-cyan-300"
                  : "border-slate-800 bg-slate-900 text-slate-300 hover:border-slate-700"
              }`}
            >
              <KeyRound className="h-3.5 w-3.5" />
              {apiKey ? "Gemini AI Active" : "Optional Gemini Key"}
            </button>

            <button
              type="button"
              onClick={exportSocReport}
              className="inline-flex items-center gap-1.5 rounded-xl bg-cyan-500 px-3.5 py-2 font-semibold text-slate-950 hover:bg-cyan-400"
            >
              <Download className="h-3.5 w-3.5" />
              Export SOC Report
            </button>
          </div>
        </div>

        {showKeyBar && (
          <div className="border-t border-slate-800 bg-[#0b111e] px-5 py-2.5">
            <div className="mx-auto flex max-w-7xl flex-wrap items-center gap-2 text-xs">
              <span className="text-slate-400">
                Optional Gemini API Key (adds live AI analyst second opinion; core scanners work offline with zero keys):
              </span>
              <input
                type="password"
                value={apiKey}
                onChange={(e) => setApiKey(e.target.value)}
                placeholder="AIza..."
                className="w-72 rounded-lg border border-slate-700 bg-slate-950 px-3 py-1 text-xs text-slate-100 focus:border-cyan-500 focus:outline-none"
              />
            </div>
          </div>
        )}
      </header>

      <main className="mx-auto grid max-w-7xl grid-cols-1 gap-6 px-5 py-6 lg:grid-cols-12">
        {/* Left Input & Attack Surface Controls */}
        <aside className="lg:col-span-5 space-y-4">
          <div className="rounded-3xl border border-slate-800/90 bg-[#0b111e] p-5 space-y-4">
            {/* Attack Surface Switcher */}
            <div>
              <div className="mb-2 text-[11px] font-semibold uppercase tracking-wider text-slate-400">
                1. Attack Surface Engine
              </div>
              <div className="grid grid-cols-3 gap-1.5 rounded-2xl border border-slate-800 bg-[#060a13] p-1 text-xs">
                {[
                  { id: "phishing", label: "Phishing / URL", icon: MailWarning },
                  { id: "prompt_injection", label: "AI Prompt", icon: Bot },
                  { id: "supply_chain", label: "package.json", icon: PackageSearch }
                ].map((tab) => {
                  const Icon = tab.icon;
                  const active = surface === tab.id;
                  return (
                    <button
                      key={tab.id}
                      type="button"
                      onClick={() => {
                        const s = tab.id as ScanSurface;
                        setSurface(s);
                        handleScan(payload, s);
                      }}
                      className={`inline-flex items-center justify-center gap-1.5 rounded-xl px-2 py-2 font-medium transition ${
                        active
                          ? "bg-cyan-500/15 text-cyan-300 border border-cyan-500/40"
                          : "text-slate-400 hover:text-slate-200"
                      }`}
                    >
                      <Icon className="h-3.5 w-3.5" />
                      <span className="truncate">{tab.label}</span>
                    </button>
                  );
                })}
              </div>
            </div>

            {/* Realistic Samples */}
            <div>
              <div className="mb-2 text-[11px] font-semibold uppercase tracking-wider text-slate-400">
                2. Test Threat Samples
              </div>
              <div className="grid grid-cols-1 gap-2 sm:grid-cols-2">
                {THREAT_SAMPLES.map((sample) => {
                  const active = selectedSampleId === sample.id;
                  return (
                    <button
                      key={sample.id}
                      type="button"
                      onClick={() => handleSelectSample(sample.id)}
                      className={`rounded-2xl border p-2.5 text-left transition ${
                        active
                          ? "border-cyan-500/60 bg-cyan-500/10"
                          : "border-slate-800 bg-[#070b14] hover:border-slate-700"
                      }`}
                    >
                      <div className="text-xs font-semibold text-slate-100 truncate">
                        {sample.label}
                      </div>
                      <div className="mt-1 text-[10px] font-mono text-cyan-300">
                        {sample.badge}
                      </div>
                    </button>
                  );
                })}
              </div>
            </div>

            {/* Artifact Input */}
            <div>
              <div className="mb-1.5 flex items-center justify-between text-xs">
                <span className="font-medium text-slate-300 flex items-center gap-1.5">
                  <FileCode2 className="h-3.5 w-3.5 text-cyan-400" />
                  Artifact Payload
                </span>
                <label className="inline-flex cursor-pointer items-center gap-1 rounded-lg border border-slate-700 bg-slate-900 px-2.5 py-1 text-[11px] text-slate-300 hover:bg-slate-800">
                  <Upload className="h-3 w-3" />
                  Load .txt/.json
                  <input
                    type="file"
                    accept=".txt,.json,.eml,.md"
                    onChange={handleFileUpload}
                    className="hidden"
                  />
                </label>
              </div>
              <textarea
                rows={10}
                value={payload}
                onChange={(e) => {
                  setSelectedSampleId("custom");
                  setPayload(e.target.value);
                }}
                className="w-full rounded-2xl border border-slate-800 bg-[#05080f] p-3 font-mono text-[11px] leading-relaxed text-slate-200 focus:border-cyan-500 focus:outline-none"
              />
            </div>

            <button
              type="button"
              onClick={() => handleScan(payload, surface)}
              disabled={!payload.trim() || scanningAi}
              className="w-full inline-flex items-center justify-center gap-2 rounded-2xl bg-gradient-to-r from-cyan-500 to-emerald-500 px-4 py-3 text-sm font-bold text-slate-950 shadow-lg shadow-cyan-500/15 hover:brightness-110 disabled:opacity-50"
            >
              <Sparkles className="h-4 w-4" />
              {scanningAi ? "Running AI Second Opinion..." : "Run Deep Threat Inspection"}
            </button>
          </div>

          {/* Scan History */}
          {history.length > 0 && (
            <div className="rounded-3xl border border-slate-800/90 bg-[#0b111e] p-4 space-y-2.5">
              <div className="flex items-center justify-between text-xs font-semibold text-slate-300">
                <span className="flex items-center gap-2">
                  <History className="h-4 w-4 text-cyan-400" />
                  Recent Scans ({history.length})
                </span>
                <button
                  type="button"
                  onClick={() => {
                    setHistory([]);
                    try {
                      window.localStorage.removeItem(HISTORY_KEY);
                    } catch {}
                  }}
                  className="text-[11px] font-normal text-slate-400 hover:text-slate-200"
                >
                  Clear
                </button>
              </div>
              <div className="space-y-1.5 max-h-40 overflow-y-auto">
                {history.map((item) => (
                  <button
                    key={item.id}
                    type="button"
                    onClick={() => {
                      setCheckedSteps({});
                      setAiError(null);
                      setReport(item);
                    }}
                    className="w-full flex items-center justify-between rounded-xl border border-slate-800 bg-[#060a13] px-3 py-2 text-left text-xs hover:border-slate-700"
                  >
                    <span className="font-mono text-[11px] text-slate-300">
                      {item.surface} · {item.findings.length} findings
                    </span>
                    <span
                      className={`font-mono text-[11px] font-bold ${
                        item.riskScore >= 55
                          ? "text-rose-400"
                          : item.riskScore >= 25
                          ? "text-amber-300"
                          : "text-emerald-400"
                      }`}
                    >
                      {item.riskScore}/100
                    </span>
                  </button>
                ))}
              </div>
            </div>
          )}
        </aside>

        {/* Right Threat Telemetry & Evidence */}
        <section className="lg:col-span-7 space-y-5">
          {/* Risk Verdict Banner */}
          <div className="rounded-3xl border border-slate-800/90 bg-gradient-to-br from-[#0d1424] to-[#080d18] p-6">
            <div className="flex flex-col sm:flex-row items-center justify-between gap-6">
              <ThreatGauge score={report.riskScore} severity={report.severity} />

              <div className="flex-1 space-y-2.5 text-center sm:text-left">
                <div className="flex flex-wrap justify-center sm:justify-start gap-1.5">
                  {report.frameworkTags.length > 0 ? (
                    report.frameworkTags.map((tag) => (
                      <span
                        key={tag}
                        className="rounded-md border border-cyan-500/30 bg-cyan-500/10 px-2 py-0.5 font-mono text-[10px] font-semibold text-cyan-300"
                      >
                        {tag}
                      </span>
                    ))
                  ) : (
                    <span className="rounded-md border border-emerald-500/30 bg-emerald-500/10 px-2 py-0.5 font-mono text-[10px] font-semibold text-emerald-300">
                      VERIFIED LOW RISK
                    </span>
                  )}
                </div>
                <h1 className="text-lg font-bold text-white">{report.verdict}</h1>
                <p className="text-xs text-slate-400">
                  Evaluated {report.findings.length} security finding(s) and safely defanged{" "}
                  {report.iocs.length} observable indicator(s).
                </p>

                {report.aiSecondOpinion && (
                  <div className="rounded-xl border border-cyan-500/30 bg-cyan-500/10 p-3 text-left text-xs text-cyan-100">
                    <strong className="text-cyan-300">Gemini Second Opinion:</strong>{" "}
                    {report.aiSecondOpinion}
                  </div>
                )}

                {aiError && (
                  <div className="rounded-xl border border-amber-500/30 bg-amber-500/10 p-2.5 text-left text-[11px] text-amber-200">
                    {aiError}
                  </div>
                )}
              </div>
            </div>
          </div>

          {/* Threat Findings List */}
          <div className="rounded-3xl border border-slate-800/90 bg-[#0b111e] p-5 space-y-3">
            <div className="flex items-center justify-between">
              <div className="flex items-center gap-2 text-sm font-semibold text-white">
                {report.findings.length > 0 ? (
                  <ShieldAlert className="h-4 w-4 text-rose-400" />
                ) : (
                  <ShieldCheck className="h-4 w-4 text-emerald-400" />
                )}
                Detected Threat Findings ({report.findings.length})
              </div>
            </div>

            {report.findings.length === 0 ? (
              <div className="rounded-2xl border border-emerald-500/30 bg-emerald-500/10 p-4 text-xs text-emerald-200 flex items-center gap-2.5">
                <CheckCircle2 className="h-4 w-4 text-emerald-400 shrink-0" />
                No lookalike domains, prompt injections, or malicious lifecycle hooks found in
                this artifact.
              </div>
            ) : (
              <div className="space-y-2.5">
                {report.findings.map((f) => (
                  <div
                    key={f.id}
                    className="rounded-2xl border border-slate-800 bg-[#070b14] p-4 space-y-2"
                  >
                    <div className="flex flex-wrap items-center justify-between gap-2">
                      <div className="flex items-center gap-2">
                        <AlertOctagon
                          className={`h-4 w-4 shrink-0 ${
                            f.severity === "critical"
                              ? "text-rose-400"
                              : f.severity === "high"
                              ? "text-orange-400"
                              : "text-amber-300"
                          }`}
                        />
                        <span className="text-xs font-semibold text-white">{f.title}</span>
                      </div>
                      <span className="rounded bg-slate-800 px-2 py-0.5 font-mono text-[10px] text-cyan-300">
                        {f.frameworkTag}
                      </span>
                    </div>

                    <div className="rounded-lg bg-[#04070d] border border-slate-800/80 px-3 py-1.5 font-mono text-[11px] text-rose-200/90 break-all">
                      {f.evidence}
                    </div>

                    <p className="text-xs text-slate-300">{f.explanation}</p>
                    <p className="text-[11px] text-emerald-300/90">
                      <strong>Mitigation:</strong> {f.remediation}
                    </p>
                  </div>
                ))}
              </div>
            )}
          </div>

          {/* Defanged IOCs + Remediation Playbook */}
          <div className="grid grid-cols-1 gap-4 md:grid-cols-2">
            <div className="rounded-3xl border border-slate-800/90 bg-[#0b111e] p-5 space-y-3">
              <div className="flex items-center justify-between">
                <span className="inline-flex items-center gap-1.5 text-xs font-semibold text-white">
                  <Link2Off className="h-4 w-4 text-cyan-400" />
                  Defanged IOCs ({report.iocs.length})
                </span>
                {report.iocs.length > 0 && (
                  <button
                    type="button"
                    onClick={copyDefangedIocs}
                    className="inline-flex items-center gap-1 rounded-lg border border-slate-700 px-2.5 py-1 text-[11px] text-slate-300 hover:bg-slate-800"
                  >
                    {copiedIocs ? (
                      <>
                        <Check className="h-3 w-3 text-emerald-400" /> Copied
                      </>
                    ) : (
                      <>
                        <Copy className="h-3 w-3" /> Copy Safe
                      </>
                    )}
                  </button>
                )}
              </div>

              {report.iocs.length === 0 ? (
                <p className="text-xs text-slate-500">No external URLs or package IOCs extracted.</p>
              ) : (
                <div className="space-y-2 max-h-56 overflow-y-auto">
                  {report.iocs.map((ioc, idx) => (
                    <div
                      key={idx}
                      className="rounded-xl border border-slate-800 bg-[#060a13] p-2.5 text-[11px]"
                    >
                      <div className="flex items-center justify-between font-mono">
                        <span className="uppercase text-slate-400">{ioc.type}</span>
                        <span
                          className={
                            ioc.risk === "critical" || ioc.risk === "high"
                              ? "text-rose-400 font-semibold"
                              : "text-emerald-400"
                          }
                        >
                          {ioc.risk}
                        </span>
                      </div>
                      <div className="mt-1 font-mono text-cyan-200 break-all">{ioc.defanged}</div>
                      <div className="mt-0.5 text-slate-400">{ioc.note}</div>
                    </div>
                  ))}
                </div>
              )}
            </div>

            <div className="rounded-3xl border border-slate-800/90 bg-[#0b111e] p-5 space-y-3">
              <div className="text-xs font-semibold text-white">
                Incident Response Checklist
              </div>
              <div className="space-y-2">
                {report.remediationChecklist.map((step, idx) => (
                  <label
                    key={idx}
                    className="flex items-start gap-2.5 rounded-xl border border-slate-800 bg-[#060a13] p-3 text-xs text-slate-300 cursor-pointer hover:border-slate-700"
                  >
                    <input
                      type="checkbox"
                      checked={Boolean(checkedSteps[idx])}
                      onChange={(e) =>
                        setCheckedSteps((prev) => ({
                          ...prev,
                          [idx]: e.target.checked
                        }))
                      }
                      className="mt-0.5 h-4 w-4 accent-cyan-400"
                    />
                    <span className={checkedSteps[idx] ? "line-through text-slate-500" : ""}>
                      {step}
                    </span>
                  </label>
                ))}
              </div>
            </div>
          </div>
        </section>
      </main>
    </div>
  );
}
