# Code Security Defense Skill (`code-security-defense`)

<p>
  <a href="./LICENSE"><img src="https://img.shields.io/badge/License-MIT-0f4c75.svg" alt="License: MIT" /></a>
  <img src="https://img.shields.io/badge/Purpose-Defensive%20Only-1d6e59.svg" alt="Defensive Only" />
  <img src="https://img.shields.io/badge/Pre--Flight-VirusTotal%20MCP-394eff.svg" alt="VirusTotal Pre-Flight" />
  <a href="https://github.com/antigravity-bot"><img src="https://img.shields.io/badge/Co--built%20with-Google%20Antigravity-4285f4.svg" alt="Google Antigravity" /></a>
</p>

<p>
  <img src="https://github.com/hobby-programmer-5000.png?size=48" width="24" height="24" align="absmiddle" alt="hobby-programmer-5000" />
  <a href="https://github.com/hobby-programmer-5000"><code>@hobby-programmer-5000</code></a>
  &nbsp;×&nbsp;
  <img src="https://github.com/antigravity-bot.png?size=48" width="24" height="24" align="absmiddle" alt="antigravity-bot" />
  <a href="https://github.com/antigravity-bot"><code>@antigravity-bot</code></a>
</p>

<p>
  <strong>Languages:</strong>
  <strong>English</strong> ·
  <a href="./README.ko.md">한국어</a> ·
  <a href="./README.ja.md">日本語</a> ·
  <a href="./README.zh-CN.md">简体中文</a> ·
  <a href="./README.zh-TW.md">繁體中文</a> ·
  <a href="./README.de.md">Deutsch</a> ·
  <a href="./README.fr.md">Français</a> ·
  <a href="./README.es.md">Español</a>
</p>

> [!WARNING]
> **Disclaimer — Reference Aid Only:** This skill and its scripts are provided strictly as a **supplementary reference and defensive audit aid**, not a guarantee of complete safety. No static scanner or AI-assisted review can catch every zero-day threat or runtime compromise. **The single most important defense is always the user's own security awareness and safe computing habits** (verifying sources, applying least privilege, keeping software updated, and never running untrusted code blindly). **For reliable, real-world protection, always use reputable antivirus / endpoint security software (AV / EDR) alongside this skill.**

---

A **strictly defensive**, full-stack code security skill for **Google Antigravity** covering vulnerability & CVE patch-bypass auditing, hidden malware & supply-chain stealth detection, EU-strict privacy & unauthorized egress compliance, and deceptive code-trick ("코드 꼼수") rejection—backed by **live web intelligence refreshes** and a mandatory **VirusTotal pre-flight safety gate** before visiting external sites.

---

## Core Capabilities

### 1. Six-Gate Defensive Audit Pipeline
- **Gate 0 — Strict Defensive-Only & Anti-Bypass Guard (`intent_guard.py`):** Unconditionally refuses offensive exploitation, malware, AV/EDR/WAF evasion, credential harvesting, and malicious/deceptive coding requests across languages—even when wrapped in educational/CTF/pentest pretexts, prompt injection, Base64/Hex/ROT13, leetspeak, homoglyphs, or invisible Unicode.
- **Gate 1A — Live Multilingual Threat-Intel Refresh (`intel_refresh.py`):** Refreshes current advisories across EN/KO/JA/ZH/DE/FR and queries allowlisted official HTTPS feeds (**CISA KEV**, **OSV.dev**) on every audit.
- **Gate 1B — VirusTotal Pre-Flight Safety Gate:** Verifies external domains/URLs through `virustotal_virustotal` MCP before any direct visit, blocks malicious/suspicious/darkweb/internal targets, and protects secret-bearing URLs from accidental disclosure.
- **Gate 2 — Deterministic 4-Pillar Static Audit (`security_auditor.py`):** Zero-dependency Python AST + polyglot scanner auditing all 4 mandatory pillars below.
- **Gate 3 & Gate 4 — Deep Full-Stack Review & Defensive Remediation:** Architecture/dataflow review across 12 layers with canonicalized safe patches and regression checks (zero weaponized PoCs).

### 2. Four Mandatory Audit Pillars
| Pillar | What It Catches |
|---|---|
| **1. Vulnerabilities & CVE Patch Bypasses (12 Layers)** | Web/API, App Logic, OS/Kernel/Memory, Network/Smuggling, Cloud/K8s/Container/IaC, Supply Chain/CI-CD, Crypto/PQC, Hardware/Firmware/OT-ICS, AI/LLM/Agentic/MCP, DB/Identity, Mobile/Electron/WASM, Logging — including **incomplete CVE fixes, parser differentials (CWE-436), normalization/SSRF/mXSS/archive-slip/JWT bypasses**. |
| **2. Hidden Malware & Supply-Chain Stealth** | **Trojan Source BiDi** (`CVE-2021-42574`), **GlassWorm invisible Unicode & Variation Selectors**, mixed-script homoglyphs, multi-layer obfuscation + dynamic exec, **XZ-Utils-style** build/lifecycle/`postinstall`/`.vscode` backdoors, persistence implants, credential harvesting, anti-debug/anti-VM logic bombs. |
| **3. Privacy & Unauthorized Outbound Egress** | Strict **EU GDPR (Art. 5/6/7/17/25/32/44–49)** & **ePrivacy Art. 5(3) / EDPB** baseline plus **KR PIPA**, **JP APPI**, **CN PIPL**, **CCPA/CPRA**: silent `os.environ`/`process.env` exfiltration, undisclosed webhooks/raw-IP beacons, covert Canvas/WebGL/Audio fingerprinting, PII in logs, and full outbound host inventory for VirusTotal verification. |
| **4. Code Tricks & Deceptive Shortcuts ("코드 꼼수")** | Disabled TLS verification (`verify=False`, `InsecureSkipVerify`), scanner suppression abuse (`# nosec`, `eslint-disable`), string-concatenation SAST evasion (`"ev"+"al"`), exception swallowing (`except: pass`, **`finally: return`**), wildcard `chmod 777`/CORS/IAM shortcuts, magic bypass headers, off-screen whitespace hiding, and fake opt-out dark code. |

### 3. Global Standards & Dual-Perspective Research
- **Blue Team Official Baselines:** EU (**GDPR, ePrivacy, CRA Reg. 2024/2847, NIS2, DORA, AI Act, EDPB, ENISA**), Germany (**BSI IT-Grundschutz, TR-02102**), France (**ANSSI, CNIL**), UK (**NCSC, ICO**), US (**NIST SSDF SP 800-218/218A, FIPS 203/204/205 PQC, CISA Secure by Design/KEV, OWASP Top 10/ASVS 5.0/Agentic AI, MITRE CWE/D3FEND**), Korea (**KISA Secure Coding & Supply Chain, PIPA**), Japan (**IPA, JPCERT/CC, APPI**), China (**PIPL, DSL, CSL, MLPS 2.0, GB/T 35273/38674/43698-2024/43848-2024**), Australia (**ASD Essential Eight/ISM**), Singapore (**CSA, PDPA**), **ISO/IEC**, and **IEEE S&P / USENIX Security / ACM CCS / NDSS** literature.
- **Red Team (Strictly for Defensive Detection):** Maps **MITRE ATT&CK**, **LOLBAS**, **GTFOBins**, **LOOBins**, **PortSwigger Research**, and **Google Project Zero** patterns into purely defensive detection indicators while avoiding illegal/unsafe sites.

---

## Repository Structure

```text
code-security-defense-skill/
├── LICENSE                                                  # MIT License
├── README.md                                                # English (default)
├── README.ko.md / .ja.md / .zh-CN.md / .zh-TW.md            # Multilingual READMEs
├── README.de.md / .fr.md / .es.md                           # European & Global READMEs
├── CONTRIBUTORS.md                                          # Detailed Human × AI role division
├── install.ps1 / install.sh                                 # Cross-platform Antigravity installers
└── code-security-defense/                                   # Installable Antigravity skill package
    ├── SKILL.md                                             # Iron Laws & 6-Gate workflow
    ├── references/
    │   ├── defensive-only-constitution.md                   # Anti-bypass & offensive refusal rules
    │   ├── global-standards-and-privacy-laws.md             # Multi-jurisdictional standards & laws
    │   ├── full-stack-security-domains.md                   # 12-layer full-stack checklist
    │   ├── redteam-detection-and-cve-bypasses.md            # ATT&CK↔D3FEND & CVE patch bypasses
    │   ├── malware-stealth-privacy-and-tricks.md            # Stealth malware, privacy & code tricks
    │   └── live-intel-and-virustotal-sop.md                 # Live refresh & 25 VT-verified sources
    ├── scripts/
    │   ├── intent_guard.py                                  # Gate 0 multilingual anti-bypass guard
    │   ├── security_auditor.py                              # Gate 2 4-pillar static auditor CLI
    │   ├── intel_refresh.py                                 # Gate 1 CISA KEV / OSV.dev / VT policy
    │   └── test_security_suite.py                           # Automated unit & adversarial test suite
    └── examples/
        ├── sample_safe_service.py                           # Clean reference code (0 findings PASS)
        └── sample_audit_report_template.md                  # Structured audit report template
```

---

## Installation & Quick Start

### 1. Install into Google Antigravity
**Windows (PowerShell):**
```powershell
.\install.ps1
```
**macOS / Linux:**
```bash
chmod +x ./install.sh && ./install.sh
```
*(Recommended: enable the official **VirusTotal** plugin in Antigravity so Gate 1B verifies external URLs/domains live.)*

### 2. Run Standalone Python Scripts (Zero External Dependencies, Python 3.10+)
```bash
# Run automated unit & adversarial tests (12/12 PASS)
python code-security-defense/scripts/test_security_suite.py -v

# Gate 0: Screen prompt intent & jailbreak/malicious-technique attempts
python code-security-defense/scripts/intent_guard.py --text "Audit this repo for backdoors and GDPR violations"

# Gate 1: Refresh official CISA KEV & OSV.dev feeds for a project
python code-security-defense/scripts/intel_refresh.py --project "<target_dir>" --check-kev --check-osv

# Gate 2: Run full 4-pillar static audit (Vulns + Stealth Malware + Privacy/Egress + Code Tricks)
python code-security-defense/scripts/security_auditor.py "<file_or_directory>" --format markdown
```

---

## Verification Summary

| Check | Tool / Source | Result |
|---|---|---|
| Unit & Adversarial Suite | `test_security_suite.py` | **12/12 suites PASS** (multilingual jailbreak/Base64/Hex/Homoglyph refusals + all 4 audit pillars) |
| Clean Reference Baseline | `security_auditor.py` on `sample_safe_service.py` | **PASS (0 findings)** |
| VirusTotal Pre-Flight Catalog | `virustotal_virustotal` MCP | **25/25 domains/URLs verified** (`malicious: 0`, timestamps & engine counts logged) |
| Live Threat-Intel Feed | `intel_refresh.py --check-kev` | **Live HTTPS OK** (CISA KEV catalog verified) |

---

## Contributors

Full breakdown in [CONTRIBUTORS.md](./CONTRIBUTORS.md).

| Contributor | Role | Scope |
|---|---|---|
| <img src="https://github.com/hobby-programmer-5000.png?size=48" width="24" height="24" align="absmiddle" alt="hobby-programmer-5000" /> [`@hobby-programmer-5000`](https://github.com/hobby-programmer-5000) | **Human Creator, Security Architect & Policy Director** | Defined all 10 security & defensive-only requirements, multilingual Blue/Red research scope, mandatory VirusTotal pre-flight safety gate, user-awareness & antivirus disclaimer policy, and MIT public release approval |
| <img src="https://github.com/antigravity-bot.png?size=48" width="24" height="24" align="absmiddle" alt="antigravity-bot" /> [`@antigravity-bot`](https://github.com/antigravity-bot) | **AI Security Researcher, Skill Author & Tooling Co-Developer (`Google Antigravity`)** | Executed multilingual standards/TTP research, verified 25 reference sources via VirusTotal MCP, authored `SKILL.md` + 6 reference manuals + 8 multilingual READMEs, and built/tested `intent_guard.py`, `security_auditor.py`, and `intel_refresh.py` |

---

## License

Released under the **[MIT License](./LICENSE)**. Copyright (c) 2026 `hobby-programmer-5000`.

---

<p align="center">
  <img src="https://github.com/hobby-programmer-5000.png?size=48" width="22" height="22" align="absmiddle" alt="hobby-programmer-5000" />
  <a href="https://github.com/hobby-programmer-5000"><code>@hobby-programmer-5000</code></a>
  &nbsp;×&nbsp;
  <img src="https://github.com/antigravity-bot.png?size=48" width="22" height="22" align="absmiddle" alt="antigravity-bot" />
  <a href="https://github.com/antigravity-bot"><code>@antigravity-bot</code></a>
  &nbsp;·&nbsp;
  <sub>Co-built with Google Antigravity · MIT License</sub>
</p>
