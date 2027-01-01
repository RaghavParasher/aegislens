import assert from "node:assert/strict";
import test from "node:test";
import {
  defangUrlOrDomain,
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

test("prompt injection sample detects override and Base64 payload", () => {
  const sample = getSample("prompt-rag");
  const report = runStaticThreatScan(sample.payload, "prompt_injection");

  assert.ok(
    report.severity === "high" || report.severity === "critical",
    `Expected high/critical severity, got ${report.severity}`,
  );
  assert.ok(report.riskScore >= 60, `Expected score >= 60, got ${report.riskScore}`);
  assert.ok(
    report.findings.some((f) => /base64|encoded|obfusc/i.test(`${f.title} ${f.explanation} ${f.evidence}`)),
    "Expected encoded/Base64 finding",
  );
  assert.ok(report.remediationChecklist.length >= 2, "Expected incident checklist items");
});

test("supply chain sample flags typosquats and dangerous lifecycle scripts", () => {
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
});

test("benign release note produces low risk score", () => {
  const sample = getSample("benign-clean");
  const report = runStaticThreatScan(sample.payload, "phishing");

  assert.equal(report.severity, "low");
  assert.ok(report.riskScore < 30, `Expected risk score < 30, got ${report.riskScore}`);
});
