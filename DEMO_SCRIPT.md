# AegisLens — Demo Video Script (2–3 Minutes)

**Competition:** BeyondTomorrow Summit — Chapter 02 (Cybersecurity Track)  
**Target Duration:** ~2 minutes 30 seconds

---

## 0:00 – 0:25 | Hook & Problem Statement
- **Visual:** Open on the AegisLens SOC Command Workbench showing the Threat Gauge and three scan surface tabs.
- **Narration:**
  > "Modern organizations don't just get attacked through phishing emails anymore. Attackers hide prompt-injection payloads inside RAG documents to hijack AI assistants, and slip typosquatted packages into `package.json` to compromise CI/CD pipelines. Security teams normally juggle three disconnected tools—and often have to paste sensitive corporate logs into third-party servers just to triage them. Meet **AegisLens**: a privacy-first, multi-surface SOC analyzer that runs 100% in your browser."

## 0:25 – 0:55 | Surface 1: Phishing & Credential Lookalike Triage
- **Visual:** Click the **Phishing** tab and load the **M365 Credential Phish** sample. Click **Run Security Scan**.
- **Narration:**
  > "Let's test a suspected Microsoft 365 credential-harvesting email. Immediately, AegisLens scores it as critical risk, flags urgency coercion and spoofed login links, maps it to MITRE ATT&CK techniques, and automatically **defangs** every extracted IOC—turning `https://` into `hxxps://` and bracketing dots—so analysts can copy and share indicators safely without risking an accidental click."

## 0:55 – 1:25 | Surface 2: Prompt Injection & Hidden Base64 Decoding
- **Visual:** Switch to **Prompt Injection**, load the **RAG Poisoning + Base64** sample, and run the scan.
- **Narration:**
  > "Next, we switch to the **Prompt Injection** surface and paste a poisoned RAG chunk. AegisLens catches instruction-override phrases, decodes suspicious Base64 blocks inline to expose hidden system-prompt exfiltration attempts, and surfaces OWASP LLM Top 10 tags alongside an incident response checklist."

## 1:25 – 1:55 | Surface 3: Software Supply-Chain & Typosquatting
- **Visual:** Switch to **Supply Chain**, load the **npm Typosquat + Postinstall** sample, and run the scan. Highlight findings (`axois`, `lodahs`, `postinstall` `curl` hook).
- **Narration:**
  > "Finally, in the **Supply Chain** tab, we drop in a developer `package.json` manifest. Using Levenshtein edit-distance analysis, AegisLens immediately flags `axois` and `lodahs` as high-confidence typosquats of `axios` and `lodash`, and alerts on a malicious `postinstall` shell script attempting remote execution."

## 1:55 – 2:30 | Reporting, Privacy & Closing
- **Visual:** Show **Export Markdown Report**, **Local History**, and the optional BYOK Gemini key bar.
- **Narration:**
  > "Analysts can upload `.eml`, `.json`, or `.md` files directly, export a clean Markdown SOC incident report in one click, and optionally plug in their own Gemini API key for an AI second opinion—without ever storing secrets or sending data to a middleman backend. Built with Next.js static export, TypeScript, and deterministic security heuristics, AegisLens scales to any team with zero server cost. Thanks for watching!"
