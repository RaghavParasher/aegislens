export type ScanSurface = "phishing" | "prompt_injection" | "supply_chain";

export type ThreatSeverity = "low" | "elevated" | "high" | "critical";

export interface ThreatFinding {
  id: string;
  title: string;
  severity: ThreatSeverity;
  frameworkTag: string; // e.g., MITRE T1566.002 or OWASP LLM01
  evidence: string;
  explanation: string;
  remediation: string;
}

export interface DefangedIoc {
  type: "url" | "domain" | "package" | "payload";
  rawPreview: string;
  defanged: string;
  risk: ThreatSeverity;
  note: string;
}

export interface ScanReport {
  id: string;
  surface: ScanSurface;
  timestamp: string;
  riskScore: number; // 0..100
  severity: ThreatSeverity;
  verdict: string;
  findings: ThreatFinding[];
  iocs: DefangedIoc[];
  frameworkTags: string[];
  remediationChecklist: string[];
  aiSecondOpinion?: string;
}

export interface ThreatSample {
  id: string;
  label: string;
  surface: ScanSurface;
  badge: string;
  payload: string;
}
