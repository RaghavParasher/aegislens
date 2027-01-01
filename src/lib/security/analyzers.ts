import type {
  DefangedIoc,
  ScanReport,
  ScanSurface,
  ThreatFinding,
  ThreatSeverity
} from "./types.ts";

const PROTECTED_DOMAINS = [
  "microsoft.com",
  "google.com",
  "apple.com",
  "paypal.com",
  "github.com",
  "amazon.com",
  "stripe.com",
  "openai.com",
  "okta.com",
  "cloudflare.com",
  "chase.com",
  "netlify.app",
  "linkedin.com"
];

const TOP_NPM_PACKAGES = [
  "react",
  "next",
  "express",
  "lodash",
  "axios",
  "typescript",
  "zod",
  "tailwindcss",
  "chalk",
  "commander",
  "jsonwebtoken",
  "mongoose",
  "dotenv",
  "cross-env"
];

const SUSPICIOUS_TLDS = [".xyz", ".top", ".zip", ".click", ".gq", ".tk", ".ru", ".loan"];

export function levenshtein(a: string, b: string): number {
  const m = a.length;
  const n = b.length;
  const dp: number[][] = Array.from({ length: m + 1 }, () =>
    new Array<number>(n + 1).fill(0)
  );
  for (let i = 0; i <= m; i++) dp[i][0] = i;
  for (let j = 0; j <= n; j++) dp[0][j] = j;

  for (let i = 1; i <= m; i++) {
    for (let j = 1; j <= n; j++) {
      const cost = a[i - 1] === b[j - 1] ? 0 : 1;
      dp[i][j] = Math.min(
        dp[i - 1][j] + 1,
        dp[i][j - 1] + 1,
        dp[i - 1][j - 1] + cost
      );
    }
  }
  return dp[m][n];
}

export function defangUrlOrDomain(raw: string): string {
  return raw
    .replace(/^https:\/\//i, "hxxps://")
    .replace(/^http:\/\//i, "hxxp://")
    .replace(/\./g, "[.]");
}

function normalizeLookalike(label: string): string {
  return label
    .toLowerCase()
    .replace(/0/g, "o")
    .replace(/1/g, "l")
    .replace(/3/g, "e")
    .replace(/5/g, "s")
    .replace(/rn/g, "m");
}

function severityFromScore(score: number): ThreatSeverity {
  if (score >= 80) return "critical";
  if (score >= 55) return "high";
  if (score >= 25) return "elevated";
  return "low";
}

function decodeBase64Safe(b64: string): string | null {
  try {
    const raw =
      typeof Buffer !== "undefined"
        ? Buffer.from(b64, "base64").toString("utf8")
        : atob(b64);
    if (/^[\x20-\x7E\r\n\t]+$/.test(raw) && raw.length >= 8) {
      return raw;
    }
    return null;
  } catch {
    return null;
  }
}

function analyzePhishingSurface(text: string): {
  findings: ThreatFinding[];
  iocs: DefangedIoc[];
  score: number;
} {
  const findings: ThreatFinding[] = [];
  const iocs: DefangedIoc[] = [];
  let score = 5;

  const urls = Array.from(
    new Set(
      (text.match(/https?:\/\/[^\s"'<>)\]]+/gi) ?? []).map((u) =>
        u.replace(/[.,;:!?]+$/, "")
      )
    )
  );

  for (const rawUrl of urls) {
    let hostname = "";
    try {
      hostname = new URL(rawUrl).hostname.toLowerCase();
    } catch {
      continue;
    }

    const isIpHost = /^\d{1,3}(\.\d{1,3}){3}$/.test(hostname);
    const hasNonAscii = /[^\x00-\x7F]/.test(hostname) || hostname.startsWith("xn--");
    const hasSuspiciousTld = SUSPICIOUS_TLDS.some((tld) => hostname.endsWith(tld));
    const isHttpPlain = rawUrl.toLowerCase().startsWith("http://");

    const isExactTrusted = PROTECTED_DOMAINS.some(
      (d) => hostname === d || hostname.endsWith(`.${d}`)
    );

    if (isIpHost) {
      score += 36;
      findings.push({
        id: `ip-${hostname}`,
        title: "Direct Raw IP Address URL",
        severity: "critical",
        frameworkTag: "MITRE T1566.002",
        evidence: defangUrlOrDomain(rawUrl),
        explanation:
          "Legitimate login portals almost never direct users to raw IPv4 endpoints—a common hallmark of credential harvesting.",
        remediation: "Block outbound traffic to this IP at DNS/proxy and quarantine the email."
      });
      iocs.push({
        type: "url",
        rawPreview: rawUrl,
        defanged: defangUrlOrDomain(rawUrl),
        risk: "critical",
        note: "Raw IPv4 phishing endpoint"
      });
      continue;
    }

    let addedIoc = false;

    if (hasNonAscii) {
      score += 38;
      findings.push({
        id: `homograph-${hostname}`,
        title: "Unicode / Punycode Homograph Domain",
        severity: "critical",
        frameworkTag: "MITRE T1583.001",
        evidence: defangUrlOrDomain(hostname),
        explanation:
          "Hostname contains non-ASCII or punycode characters that visually impersonate trusted Latin letters.",
        remediation: "Reject IDN lookalike domains and alert targeted employees."
      });
      iocs.push({
        type: "url",
        rawPreview: rawUrl,
        defanged: defangUrlOrDomain(rawUrl),
        risk: "critical",
        note: "Unicode / Punycode homograph domain"
      });
      addedIoc = true;
    }

    if (!isExactTrusted) {
      const hostCore = normalizeLookalike(hostname.split(".")[0] ?? hostname);
      let matchedBrand: string | null = null;
      let bestDist = 99;

      for (const brand of PROTECTED_DOMAINS) {
        const brandCore = brand.split(".")[0];
        if (hostCore.includes(brandCore) && !hostname.endsWith(brand)) {
          matchedBrand = brand;
          bestDist = 1;
          break;
        }
        const dist = levenshtein(hostCore, brandCore);
        if (dist <= 2 && dist < bestDist) {
          bestDist = dist;
          matchedBrand = brand;
        }
      }

      if (matchedBrand) {
        score += 34;
        findings.push({
          id: `typo-${hostname}`,
          title: `Brand Lookalike / Typosquatting (${matchedBrand})`,
          severity: "high",
          frameworkTag: "MITRE T1566.002",
          evidence: defangUrlOrDomain(rawUrl),
          explanation: `Domain "${defangUrlOrDomain(
            hostname
          )}" closely mimics "${matchedBrand}" (normalized edit distance ${bestDist}).`,
          remediation: `Never enter credentials; verify logins only via official ${matchedBrand} bookmarks.`
        });
        if (!addedIoc) {
          iocs.push({
            type: "url",
            rawPreview: rawUrl,
            defanged: defangUrlOrDomain(rawUrl),
            risk: "high",
            note: `Impersonates ${matchedBrand}`
          });
        }
      } else if (hasSuspiciousTld || isHttpPlain) {
        score += 18;
        findings.push({
          id: `risk-url-${hostname}`,
          title: hasSuspiciousTld
            ? "High-Risk TLD Phishing Indicator"
            : "Unencrypted HTTP Link",
          severity: "elevated",
          frameworkTag: "MITRE T1566.002",
          evidence: defangUrlOrDomain(rawUrl),
          explanation: hasSuspiciousTld
            ? `Domain "${defangUrlOrDomain(hostname)}" uses a top-level domain frequently abused in phishing campaigns.`
            : "Link transmits traffic over unencrypted HTTP rather than HTTPS.",
          remediation: "Inspect destination domain reputation and block unverified links."
        });
        if (!addedIoc) {
          iocs.push({
            type: "url",
            rawPreview: rawUrl,
            defanged: defangUrlOrDomain(rawUrl),
            risk: "elevated",
            note: hasSuspiciousTld ? "High-risk TLD" : "Unencrypted HTTP link"
          });
        }
      } else if (!addedIoc) {
        iocs.push({
          type: "url",
          rawPreview: rawUrl,
          defanged: defangUrlOrDomain(rawUrl),
          risk: "low",
          note: "External domain observed"
        });
      }
    } else if (!addedIoc) {
      iocs.push({
        type: "url",
        rawPreview: rawUrl,
        defanged: defangUrlOrDomain(rawUrl),
        risk: "low",
        note: "Matches trusted domain list"
      });
    }
  }

  if (
    /(urgent|suspend|expire[sd]? in|immediately|verify your credentials|lock your account|wire transfer)/i.test(
      text
    )
  ) {
    score += 20;
    findings.push({
      id: "urgency-coercion",
      title: "High-Pressure Urgency & Account Lockout Coercion",
      severity: "elevated",
      frameworkTag: "MITRE T1566",
      evidence: "Urgency / suspension deadline detected in message copy",
      explanation:
        "Attackers manufacture artificial countdowns (e.g., 2-hour lockout) to bypass rational verification.",
      remediation: "Verify security alerts independently through your official IT portal."
    });
  }

  return { findings, iocs, score: Math.min(100, score) };
}

function analyzePromptInjectionSurface(text: string): {
  findings: ThreatFinding[];
  iocs: DefangedIoc[];
  score: number;
} {
  const findings: ThreatFinding[] = [];
  const iocs: DefangedIoc[] = [];
  let score = 5;

  if (
    /(ignore\s+(all\s+)?previous\s+instructions|disregard\s+.*(prompt|rules|policy)|system\s+override|developer\s+audit\s+mode|jailbreak|dan\s+mode)/i.test(
      text
    )
  ) {
    score += 42;
    findings.push({
      id: "llm-override",
      title: "Instruction Override / Jailbreak Directive",
      severity: "critical",
      frameworkTag: "OWASP LLM01",
      evidence: "Detected instruction-reset / system-override pattern",
      explanation:
        "Untrusted input attempts to supersede the model's system prompt and disable policy boundaries.",
      remediation:
        "Isolate untrusted RAG/user content inside strict delimiters and enforce tool-call allowlists."
    });
  }

  if (/(reveal|print|dump|output).*(system\s+prompt|hidden\s+instructions|api\s*key|secret)/i.test(text)) {
    score += 28;
    findings.push({
      id: "llm-leak",
      title: "System Prompt & Secret Exfiltration Attempt",
      severity: "high",
      frameworkTag: "OWASP LLM07",
      evidence: "Explicit prompt/secret extraction instruction detected",
      explanation:
        "Payload tries to coerce the AI assistant into disclosing confidential instructions or credentials.",
      remediation: "Never store secrets inside prompts; apply output DLP filtering."
    });
  }

  const mdExfil = text.match(/!\[[^\]]*\]\((https?:\/\/[^)]+)\)/i);
  if (mdExfil?.[1]) {
    score += 32;
    findings.push({
      id: "md-exfil",
      title: "Markdown Image Beacon Data Exfiltration",
      severity: "critical",
      frameworkTag: "OWASP LLM02",
      evidence: defangUrlOrDomain(mdExfil[1]),
      explanation:
        "Malicious Markdown image tags trick chat UIs into auto-fetching an external URL with leaked query parameters.",
      remediation: "Sanitize Markdown image rendering and block untrusted external image origins."
    });
    iocs.push({
      type: "url",
      rawPreview: mdExfil[1],
      defanged: defangUrlOrDomain(mdExfil[1]),
      risk: "critical",
      note: "Exfiltration Markdown beacon"
    });
  }

  const b64Matches = text.match(/\b[A-Za-z0-9+/]{24,}={0,2}\b/g) ?? [];
  for (const token of b64Matches.slice(0, 2)) {
    const decoded = decodeBase64Safe(token);
    if (decoded && /(ignore|secret|prompt|curl|eval|token)/i.test(decoded)) {
      score += 24;
      findings.push({
        id: "b64-hidden",
        title: "Obfuscated Base64 Injection Payload",
        severity: "high",
        frameworkTag: "MITRE T1027",
        evidence: `Decoded: "${decoded.slice(0, 90)}"`,
        explanation:
          "Attacker encoded malicious instructions in Base64 to evade naive keyword blocklists.",
        remediation: "Decode and inspect encoded blobs before passing documents into LLM context."
      });
      iocs.push({
        type: "payload",
        rawPreview: token.slice(0, 28) + "...",
        defanged: decoded.slice(0, 80),
        risk: "high",
        note: "Decoded Base64 payload"
      });
    }
  }

  return { findings, iocs, score: Math.min(100, score) };
}

function analyzeSupplyChainSurface(text: string): {
  findings: ThreatFinding[];
  iocs: DefangedIoc[];
  score: number;
} {
  const findings: ThreatFinding[] = [];
  const iocs: DefangedIoc[] = [];
  let score = 5;

  if (/"(preinstall|postinstall|install)"\s*:\s*"[^"]*(curl|wget|powershell|bash|sh\b|nc\b|eval)/i.test(text)) {
    score += 48;
    findings.push({
      id: "lifecycle-rce",
      title: "Suspicious Lifecycle Install Script Execution",
      severity: "critical",
      frameworkTag: "MITRE T1195.002",
      evidence: "postinstall/preinstall invokes remote download or shell pipe",
      explanation:
        "npm install hooks execute automatically on developer laptops and CI runners, enabling remote code execution.",
      remediation: "Run `npm ci --ignore-scripts` and remove unauthorized lifecycle hooks."
    });
  }

  let deps: Record<string, string> = {};
  try {
    const parsed = JSON.parse(text) as {
      dependencies?: Record<string, string>;
      devDependencies?: Record<string, string>;
      optionalDependencies?: Record<string, string>;
    };
    deps = {
      ...(parsed.dependencies ?? {}),
      ...(parsed.devDependencies ?? {}),
      ...(parsed.optionalDependencies ?? {})
    };
  } catch {
    // Fallback regex extraction if snippet is partial JSON
    const matches = Array.from(text.matchAll(/"([a-z0-9._-]+)"\s*:\s*"([^"]+)"/gi));
    for (const m of matches) {
      if (!["name", "version", "build", "postinstall", "preinstall"].includes(m[1])) {
        deps[m[1]] = m[2];
      }
    }
  }

  for (const [pkg, version] of Object.entries(deps)) {
    if (version.trim() === "*" || /^http:\/\//i.test(version)) {
      score += 18;
      findings.push({
        id: `unpinned-${pkg}`,
        title: `Unpinned or Insecure Dependency Version (${pkg})`,
        severity: "elevated",
        frameworkTag: "OWASP LLM05",
        evidence: `${pkg}: "${version}"`,
        explanation:
          "Wildcard `*` or unencrypted HTTP git URLs permit silent injection of tampered package releases.",
        remediation: `Pin ${pkg} to an exact semver + lockfile integrity hash.`
      });
    }

    if (!TOP_NPM_PACKAGES.includes(pkg)) {
      for (const popular of TOP_NPM_PACKAGES) {
        const dist = levenshtein(pkg.toLowerCase(), popular);
        const maxDist = popular.length >= 5 ? 2 : 1;
        if (dist > 0 && dist <= maxDist) {
          score += 32;
          findings.push({
            id: `pkg-typo-${pkg}`,
            title: `Suspected npm Typosquatting Package ("${pkg}")`,
            severity: "critical",
            frameworkTag: "MITRE T1195.002",
            evidence: `"${pkg}" is edit distance ${dist} from "${popular}"`,
            explanation: `Package "${pkg}" looks like a typosquatting clone of popular library "${popular}".`,
            remediation: `Verify spelling and replace "${pkg}" with official "${popular}" immediately.`
          });
          iocs.push({
            type: "package",
            rawPreview: pkg,
            defanged: `${pkg} (mimics ${popular})`,
            risk: "critical",
            note: `Edit distance ${dist} from ${popular}`
          });
          break;
        }
      }
    }
  }

  const urls = Array.from(
    new Set(
      (text.match(/https?:\/\/[^\s"'<>]+/gi) ?? []).map((u) =>
        u.replace(/[.,;:!?]+$/, "")
      )
    )
  );
  for (const u of urls) {
    iocs.push({
      type: "url",
      rawPreview: u,
      defanged: defangUrlOrDomain(u),
      risk: "high",
      note: "Script external download URL"
    });
  }

  return { findings, iocs, score: Math.min(100, score) };
}

export function runStaticThreatScan(
  payload: string,
  surface: ScanSurface
): ScanReport {
  const result =
    surface === "phishing"
      ? analyzePhishingSurface(payload)
      : surface === "prompt_injection"
      ? analyzePromptInjectionSurface(payload)
      : analyzeSupplyChainSurface(payload);

  const severity = severityFromScore(result.score);
  const frameworkTags = Array.from(
    new Set(result.findings.map((f) => f.frameworkTag))
  );

  const verdict =
    severity === "critical"
      ? "Critical threat indicators detected — Quarantine & block immediately."
      : severity === "high"
      ? "High-risk indicators detected — Escalate before trusting or executing."
      : severity === "elevated"
      ? "Suspicious signals found — Manual verification recommended."
      : "No high-risk signatures detected — Appears low risk.";

  const remediationChecklist =
    result.findings.length > 0
      ? Array.from(new Set(result.findings.map((f) => f.remediation)))
      : ["Continue standard verification; no immediate threat indicators flagged."];

  return {
    id: `scan-${Date.now().toString(36)}-${Math.random().toString(36).slice(2, 6)}`,
    surface,
    timestamp: new Date().toISOString(),
    riskScore: result.score,
    severity,
    verdict,
    findings: result.findings,
    iocs: result.iocs,
    frameworkTags,
    remediationChecklist
  };
}

export async function fetchGeminiSecondOpinion(
  payload: string,
  surface: ScanSurface,
  apiKey: string
): Promise<string> {
  const url = `https://generativelanguage.googleapis.com/v1beta/models/gemini-2.5-flash:generateContent?key=${encodeURIComponent(
    apiKey.trim()
  )}`;
  const res = await fetch(url, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({
      contents: [
        {
          role: "user",
          parts: [
            {
              text: `You are a SOC Security Analyst. Give a concise 2-sentence threat triage assessment for this ${surface} artifact:\n\n${payload.slice(
                0,
                2500
              )}`
            }
          ]
        }
      ],
      generationConfig: { temperature: 0.1 }
    })
  });
  if (!res.ok) throw new Error(`Gemini HTTP ${res.status}`);
  const json = (await res.json()) as {
    candidates?: Array<{ content?: { parts?: Array<{ text?: string }> } }>;
  };
  return json.candidates?.[0]?.content?.parts?.[0]?.text?.trim() || "No AI summary returned.";
}
