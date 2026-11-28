# Defensive Code Security Audit Report Template

- **Audit Date (UTC):** `<YYYY-MM-DDTHH:MM:SSZ>`
- **Target Scope:** `<files / repository / commit hash>`
- **Overall Verdict:** `PASS` | `CONDITIONAL_FAIL` | `CRITICAL_BLOCK` | `MALICIOUS_SUSPECTED`
- **Live Intelligence Refresh:**
  - Multilingual web queries run: `<EN / KO / JA / ZH / DE / FR summary>`
  - CISA KEV / OSV.dev feed timestamp: `<timestamp>`
  - VirusTotal pre-flight checks: `<count checked, any suspicious/malicious blocked>`

---

## Executive Summary (4 Mandatory Pillars)

| Audit Pillar | Critical | High | Medium | Low | Status |
|---|---:|---:|---:|---:|---|
| 1. Vulnerabilities & CVE / Patch Bypasses (12 Layers) | 0 | 0 | 0 | 0 | `PASS` |
| 2. Hidden Malware, Obfuscation & Supply-Chain Stealth | 0 | 0 | 0 | 0 | `PASS` |
| 3. Privacy Compliance & Unauthorized Egress (EU GDPR/ePrivacy/PIPA) | 0 | 0 | 0 | 0 | `PASS` |
| 4. Code Tricks & Deceptive Shortcuts ("코드 꼼수") | 0 | 0 | 0 | 0 | `PASS` |

---

## Detailed Findings

### `[FINDING-001]` `<Short Title>`
- **Severity:** `CRITICAL` | `HIGH` | `MEDIUM` | `LOW`
- **Pillar & Domain:** `<e.g., Pillar 2: Hidden Malware | Domain 6: Supply Chain>`
- **Location:** `<verified_basename>` (`<verified_absolute_path>#L<start>-L<end>`) — *replace with clickable `file:///` Markdown link verified via `read_file`*
- **Standards & Taxonomies:** `CWE-...` | `CVE-... (or Patch-Bypass Class)` | `MITRE ATT&CK T... -> D3FEND D3-...` | `EU GDPR Art. ... / ePrivacy Art. 5(3) / EU CRA Annex I / NIST SSDF / KISA / IPA / BSI`
- **Verbatim Evidence:**
  ```text
  <exact quoted lines from file>
  ```
- **Risk & Bypass Analysis (Defensive Only):** `<Explain structural root cause and why naive blacklist/regex checks fail; zero exploit payloads>`
- **Recommended Defensive Remediation:**
  ```text
  <safe canonicalized patch>
  ```
- **Verification Check:** `<unit/regression test or security_auditor.py re-scan confirmation>`
