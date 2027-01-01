import assert from "node:assert/strict";
import test from "node:test";
import {
  defangUrlOrDomain,
  fetchGeminiSecondOpinion,
  levenshtein,
  runStaticThreatScan,
} from "../src/lib/security/analyzers.ts";
import { THREAT_SAMPLES } from "../src/lib/security/samples.ts";

function getSample(id: string) {
  const sample = THREAT_SAMPLES.find((item) => item.id === id);
  assert.ok(sample, `Missing sample ${id}`);
  return sample;
}

test("defangUrlOrDomain safely neutralizes URLs and domains", () => {
  assert.equal(
    defangUrlOrDomain("https://login-m365.example/auth"),
    "hxxps://login-m365[.]example/auth",
  );
  assert.equal(
    defangUrlOrDomain("http://evil-drop.net/payload"),
    "hxxp://evil-drop[.]net/payload",
  );
});

test("levenshtein computes edit distance for package typosquat detection", () => {
  assert.equal(levenshtein("axios", "axois"), 2);
  assert.equal(levenshtein("lodash", "lodahs"), 2);
  assert.equal(levenshtein("react", "react"), 0);
});

test("phishing sample yields high or critical risk with defanged IOCs", () => {
  const sample = getSample("phish-m365");
  const report = runStaticThreatScan(sample.payload, "phishing");

  assert.ok(
    report.severity === "high" || report.severity === "critical",
    `Expected high/critical severity, got ${report.severity}`,
  );
  assert.ok(report.riskScore >= 60, `Expected score >= 60, got ${report.riskScore}`);
  assert.ok(report.findings.length >= 2, "Expected multiple phishing findings");
  assert.ok(report.iocs.length >= 1, "Expected extracted IOCs");
  assert.ok(
    report.iocs.every((ioc) => !ioc.defanged.includes("https://") && !ioc.defanged.includes("http://")),
    "Expected all IOCs to be defanged",
  );
});

test("phishing detects punycode homograph and high-risk TLD plaintext URLs", () => {
  const homographReport = runStaticThreatScan(
    "Login immediately at https://xn--micrsoft-73a.com/auth.",
    "phishing",
  );
  assert.ok(
    homographReport.findings.some((f) => f.id.startsWith("homograph-")),
    "Expected homograph finding",
  );
  assert.ok(
    homographReport.iocs.some((i) => i.risk === "critical" && i.defanged.includes("hxxps://")),
    "Expected critical defanged homograph IOC",
  );

  const tldReport = runStaticThreatScan(
    "Check http://portal-reset-alert.xyz/session",
    "phishing",
  );
  assert.ok(
    tldReport.findings.some((f) => f.id.startsWith("risk-url-")),
    "Expected risk-url finding for suspicious TLD",
  );
  assert.ok(
    tldReport.iocs.some((i) => i.risk === "elevated"),
    "Expected elevated IOC risk",
  );
});

test("prompt injection sample detects override, Markdown exfil beacon, and Base64 payload", () => {
  const sample = getSample("prompt-rag");
  const report = runStaticThreatScan(sample.payload, "prompt_injection");

  assert.ok(
    report.severity === "high" || report.severity === "critical",
    `Expected high/critical severity, got ${report.severity}`,
  );
  assert.ok(report.riskScore >= 60, `Expected score >= 60, got ${report.riskScore}`);
  assert.ok(
    report.findings.some((f) => f.id === "llm-override"),
    "Expected instruction override finding",
  );
  assert.ok(
    report.findings.some((f) => f.id === "md-exfil"),
    "Expected Markdown image exfiltration finding",
  );
  assert.ok(
    report.findings.some((f) => /base64|encoded|obfusc/i.test(`${f.title} ${f.explanation} ${f.evidence}`)),
    "Expected encoded/Base64 finding",
  );
  assert.ok(report.remediationChecklist.length >= 2, "Expected incident checklist items");
});

test("supply chain sample flags typosquats, unpinned wildcard, and postinstall RCE", () => {
  const sample = getSample("npm-typosquat");
  const report = runStaticThreatScan(sample.payload, "supply_chain");

  assert.ok(
    report.severity === "high" || report.severity === "critical",
    `Expected high/critical severity, got ${report.severity}`,
  );
  const blob = report.findings
    .map((f) => `${f.title} ${f.explanation} ${f.evidence}`)
    .join(" ")
    .toLowerCase();
  assert.ok(blob.includes("axois") || blob.includes("lodahs"), "Expected typosquat package detection");
  assert.ok(blob.includes("postinstall") || blob.includes("curl"), "Expected postinstall/shell hook detection");
  assert.ok(
    report.findings.some((f) => f.id === "unpinned-zod"),
    "Expected wildcard version detection",
  );
});

test("clean package.json produces low risk without false typosquat triggers", () => {
  const cleanPkg = JSON.stringify({
    name: "clean-service",
    version: "1.0.0",
    scripts: { build: "next build", test: "node --test" },
    dependencies: { react: "^19.0.0", zod: "^3.24.0", koa: "^2.15.0" },
  });
  const report = runStaticThreatScan(cleanPkg, "supply_chain");
  assert.equal(report.severity, "low");
  assert.equal(report.findings.length, 0);
});

test("benign release note produces low risk score", () => {
  const sample = getSample("benign-clean");
  const report = runStaticThreatScan(sample.payload, "phishing");

  assert.equal(report.severity, "low");
  assert.ok(report.riskScore < 30, `Expected risk score < 30, got ${report.riskScore}`);
});

test("runStaticThreatScan assigns unique report IDs even inside the same millisecond", () => {
  const a = runStaticThreatScan("hello world", "phishing");
  const b = runStaticThreatScan("hello world", "phishing");
  assert.notEqual(a.id, b.id);
});

test("fetchGeminiSecondOpinion returns AI triage summary and throws on HTTP error", async () => {
  const originalFetch = globalThis.fetch;
  try {
    globalThis.fetch = (async () =>
      new Response(
        JSON.stringify({
          candidates: [
            { content: { parts: [{ text: "Confirmed credential phishing lure." }] } },
          ],
        }),
        { status: 200, headers: { "Content-Type": "application/json" } },
      )) as typeof fetch;

    const okText = await fetchGeminiSecondOpinion("test", "phishing", "fake-key");
    assert.equal(okText, "Confirmed credential phishing lure.");

    globalThis.fetch = (async () =>
      new Response("Unauthorized", { status: 401 })) as typeof fetch;

    await assert.rejects(
      () => fetchGeminiSecondOpinion("test", "phishing", "bad-key"),
      /Gemini HTTP 401/,
    );
  } finally {
    globalThis.fetch = originalFetch;
  }
});
