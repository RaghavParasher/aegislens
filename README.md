# AegisLens — Multi-Surface AI Threat & Supply-Chain SOC Analyzer

Built for **BeyondTomorrow Summit — Chapter 02 (Cybersecurity Track)**.

**AegisLens** is a zero-backend, privacy-first Security Operations Center (SOC) workbench that inspects suspicious emails/URLs, LLM system/RAG prompts, and `package.json` dependency manifests in milliseconds directly inside the browser.

> **Live Demo:** _Deploy `out/` or connect this repository on Netlify (`netlify.toml` preconfigured with `publish = "out"`)._  
> **Source Repository:** https://github.com/RaghavParasher/aegislens

---

## Why AegisLens?

Modern security teams face three converging threat vectors that traditional single-purpose scanners miss:
1. **Credential Phishing & Brand Lookalikes** — spoofed Microsoft 365 / SSO notices, homograph/punycode domains, IP literals, urgency coercion, and malicious shorteners.
2. **LLM Prompt Injection & Indirect RAG Poisoning** — instruction overrides (`Ignore previous instructions`), hidden HTML/Markdown instructions, Base64-obfuscated exfiltration directives, and secret-harvesting payloads.
3. **Software Supply-Chain & Typosquatting Attacks** — subtle Levenshtein distance typosquats (`axois` vs `axios`, `lodahs` vs `lodash`), `postinstall` / `preinstall` shell downloaders (`curl | bash`), and unpinned/git tarball dependencies.

AegisLens unifies all three surfaces into a single deterministic, browser-local triage console with optional user-supplied Gemini AI second-opinion synthesis.

---

## Key Capabilities

- **Zero-Sign-In Deterministic Threat Engine**: Sub-millisecond multi-surface static heuristics, Base64 decoding inspection, Levenshtein typosquat distance matching, and MITRE ATT&CK / OWASP LLM Top 10 tagging.
- **Automatic IOC Defanging**: Safely converts extracted URLs/domains into defanged notation (`hxxps://domain[.]tld`) with one-click safe copy so analysts never accidentally click live malicious links.
- **Threat Gauge & Severity Classification**: Clear `0–100` risk score gauge across `low`, `elevated`, `high`, and `critical` bands.
- **Actionable Incident Response Playbooks**: Generates surface-specific remediation steps and exports complete Markdown SOC triage reports.
- **File Ingestion & Local Scan History**: Drop `.txt`, `.eml`, `.json`, or `.md` artifacts and persist recent scans in browser `localStorage` (`aegislens_history_v1`).
- **Optional BYOK Gemini Second Opinion**: Analysts can optionally attach their own Gemini API key in-browser for contextual triage synthesis without routing payloads through a third-party backend.

---

## Tech Stack

- **Framework:** Next.js 15 (`output: "export"` static site architecture)
- **Language:** TypeScript (strict mode)
- **UI & Styling:** Tailwind CSS + `lucide-react` SOC iconography + custom SVG Threat Gauge
- **Testing:** Native Node.js TypeScript test runner (`node --experimental-strip-types --test`)
- **Deployment:** Static build (`out/`) ready for Netlify / CDN hosting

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

## Competition Alignment (BeyondTomorrow Summit — Chapter 02)

- **Track:** Cybersecurity (`Threat detection, security systems, privacy, and data protection`)
- **Privacy by Architecture:** Payloads are analyzed client-side without external telemetry or mandatory accounts.
- **Scalability:** Static CDN deployment handles arbitrary concurrent SOC analysts with zero server overhead.
