# AegisLens — Multi-Surface AI Threat & Supply-Chain SOC Analyzer

**AegisLens** is a zero-backend, privacy-first Security Operations Center (SOC) workbench that inspects suspicious emails and URLs, LLM system/RAG prompts, and `package.json` dependency manifests directly inside the browser.

> **Live App:** https://raghavparasher.github.io/aegislens/  
> **Source Repository:** https://github.com/RaghavParasher/aegislens

---

## Why AegisLens?

Modern security teams face three converging threat vectors that traditional single-purpose scanners miss:

1. **Credential Phishing & Brand Lookalikes** — spoofed Microsoft 365 / SSO notices, Unicode/punycode homograph domains, raw IPv4 URLs, urgency coercion, and high-risk TLDs.
2. **LLM Prompt Injection & Indirect RAG Poisoning** — instruction overrides (`Ignore previous instructions`), hidden Markdown image exfiltration beacons, Base64-obfuscated directives, and secret-harvesting payloads.
3. **Software Supply-Chain & Typosquatting Attacks** — Levenshtein edit-distance typosquats (`axois` vs `axios`, `lodahs` vs `lodash`), `postinstall` / `preinstall` shell downloaders (`curl | sh`), and unpinned (`*`) or unencrypted HTTP dependencies.

AegisLens unifies all three surfaces into a single deterministic, browser-local triage console with optional user-supplied Gemini AI second-opinion synthesis.

---

## Key Capabilities

- **Zero-Sign-In Deterministic Threat Engine**: Sub-millisecond multi-surface static heuristics, Base64 decoding inspection, Levenshtein typosquat distance matching, and MITRE ATT&CK / OWASP LLM Top 10 tagging.
- **Automatic IOC Defanging**: Safely converts extracted URLs and domains into defanged notation (`hxxps://domain[.]tld`) with one-click safe copy so analysts never accidentally click live malicious links.
- **Threat Gauge & Severity Classification**: Clear `0–100` risk score gauge across `low`, `elevated`, `high`, and `critical` bands.
- **Actionable Incident Response Playbooks**: Generates surface-specific remediation steps and exports complete Markdown SOC triage reports.
- **File Ingestion & Local Scan History**: Drop `.txt`, `.eml`, `.json`, or `.md` artifacts and persist recent scans in browser `localStorage` (`aegislens_history_v1`).
- **Optional BYOK Gemini Second Opinion**: Analysts can optionally attach their own Gemini API key in-browser for contextual triage synthesis without routing payloads through an intermediary backend.

---

## Tech Stack

- **Framework:** Next.js 15 (`output: "export"` static site architecture)
- **Language:** TypeScript (strict mode)
- **UI & Styling:** Tailwind CSS + `lucide-react` SOC iconography + custom SVG Threat Gauge
- **Testing:** Native Node.js TypeScript test runner (`node --experimental-strip-types --test`)
- **Deployment:** Static export (`out/`) hosted on **GitHub Pages** (`https://raghavparasher.github.io/aegislens/`) or any static CDN host

---

## Local Development & Verification

```bash
npm install
npm run typecheck
npm test
npm run build
```

The static production bundle is emitted to `out/`.

---

## Architecture Highlights

- **Privacy by Design:** All primary threat detection runs client-side with zero external telemetry or mandatory sign-in.
- **Static CDN Scalability:** Pre-rendered static export serves unlimited concurrent SOC analysts with zero server maintenance.
