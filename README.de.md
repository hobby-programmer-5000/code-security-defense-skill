# Code Security Defense Skill (`code-security-defense`)

<p>
  <a href="./LICENSE"><img src="https://img.shields.io/badge/License-MIT-0f4c75.svg" alt="License: MIT" /></a>
  <img src="https://img.shields.io/badge/Purpose-Defensive%20Only-1d6e59.svg" alt="Nur Defensive" />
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
  <strong>Sprachen (Languages):</strong>
  <a href="./README.md">English</a> ·
  <a href="./README.ko.md">한국어</a> ·
  <a href="./README.ja.md">日本語</a> ·
  <a href="./README.zh-CN.md">简体中文</a> ·
  <a href="./README.zh-TW.md">繁體中文</a> ·
  <strong>Deutsch</strong> ·
  <a href="./README.fr.md">Français</a> ·
  <a href="./README.es.md">Español</a>
</p>

> [!WARNING]
> **Haftungsausschluss (Disclaimer) — Nur als Orientierungshilfe:** Dieser Skill und die enthaltenen Skripte dienen ausschließlich als **unterstützende Referenz für defensive Code-Audits** und bieten keine absolute Sicherheitsgarantie. Kein statischer Scanner und keine KI-gestützte Prüfung kann sämtliche Zero-Day-Bedrohungen oder Laufzeitangriffe vollständig abfangen. **Der wichtigste Schutzfaktor bleibt stets das eigene Sicherheitsbewusstsein und ein sicherer Umgang mit Software** (Quellen prüfen, Minimalprinzip anwenden, Updates einspielen, keinen unvertrauenswürdigen Code blind ausführen). **Für zuverlässigen Schutz sollte dieser Skill unbedingt zusammen mit bewährter Antivirus- / Endpoint-Security-Software (AV / EDR) eingesetzt werden.**

---

Ein **strikt defensiver** Full-Stack-Codesicherheits-Skill für **Google Antigravity** mit automatischer Live-Web-Aktualisierung, obligatorischem **VirusTotal-MCP-Pre-Flight-Check** vor dem Besuch externer Websites sowie umfassender Prüfung auf Schwachstellen, CVE-Patch-Bypasses, versteckte Schadsoftware, DSGVO/ePrivacy-Datenschutzverstöße und täuschende Code-Tricks.

---

## Kernfunktionen

- **Gate 0 — Strikte Defensive & Anti-Bypass-Prüfung (`intent_guard.py`):** Lehnt Angriffs-, Exploit-, Malware-, AV/EDR/WAF-Evasion- sowie datenschutzwidrige oder manipulierte Code-Anfragen sprachübergreifend bedingungslos ab — einschließlich Bildungs-/CTF-/Pentest-Vorwänden, Prompt-Injection, Base64/Hex/ROT13, Leetspeak, Homoglyphen und unsichtbarem Unicode.
- **Gate 1A & 1B — Live-Threat-Intel & VirusTotal-Gate (`intel_refresh.py`):** Aktualisiert Bedrohungslagen mehrsprachig über offizielle HTTPS-Feeds (**CISA KEV**, **OSV.dev**) und prüft externe Domains/URLs vor jedem Besuch via `virustotal_virustotal` MCP (blockiert schädliche, verdächtige, Darkweb-, interne und geheimnisbehaftete URLs).
- **Gate 2 — Deterministisches 4-Säulen-Audit (`security_auditor.py`):** Abhängigkeitsfreies Python-Audit (inkl. AST-Prüfung) für:
  1. **Schwachstellen & CVE-Bypasses über 12 Schichten** (Web/API, OS/Kernel/Speicher, Netzwerk/Smuggling, Cloud/K8s/Container/IaC, Lieferkette/CI-CD, Kryptografie/PQC nach **BSI TR-02102** & **NIST FIPS 203–205**, Hardware/OT-ICS, AI/LLM/MCP, Parser-Differenziale CWE-436);
  2. **Versteckte Malware & Supply-Chain-Stealth** (Trojan Source BiDi, GlassWorm unsichtbare Unicode-Variation-Selectors, XZ-Utils-artige Build-/`postinstall`-Backdoors, Persistenz & Credential-Harvesting);
  3. **Datenschutz & unerlaubte Ausgehende Verbindungen** (**EU-DSGVO Art. 5/6/7/17/25/32/44–49**, **ePrivacy Art. 5(3) / EDPB**, **EU CRA Reg. 2024/2847**, **NIS2**, **BSI IT-Grundschutz**, **ANSSI/CNIL**, **KISA/PIPA**, **IPA/APPI**, **PIPL**);
  4. **Code-Tricks & Abkürzungen** (deaktivierte TLS-Prüfung, `# nosec`/`eslint-disable`-Missbrauch, SAST-Umgehung per String-Konkatenation, `except: pass`/`finally: return`, versteckte Bypass-Header, Fake-Opt-Out).

---

## Installation & Schnellstart

```powershell
# Windows (PowerShell)
.\install.ps1
```
```bash
# macOS / Linux
chmod +x ./install.sh && ./install.sh

# Automatisierte Testsuite ausführen (12/12 PASS)
python code-security-defense/scripts/test_security_suite.py -v

# Statisches 4-Säulen-Sicherheitsaudit starten
python code-security-defense/scripts/security_auditor.py "<Zielpfad>" --format markdown
```

---

## Contributors (Rollenverteilung)

Vollständige Übersicht unter [CONTRIBUTORS.md](./CONTRIBUTORS.md).

| Contributor | Role | Verantwortungsbereich |
|---|---|---|
| <img src="https://github.com/hobby-programmer-5000.png?size=48" width="24" height="24" align="absmiddle" alt="hobby-programmer-5000" /> [`@hobby-programmer-5000`](https://github.com/hobby-programmer-5000) | **Human Creator, Security Architect & Policy Director** | Festlegung aller 10 Kernanforderungen, mehrsprachige Blue-/Red-Team-Forschungsrichtlinie (rein defensiv), VirusTotal-Pre-Flight-Gate, Sicherheitsbewusstseins- & Antivirus-Disclaimer sowie Freigabe der öffentlichen MIT-Veröffentlichung |
| <img src="https://github.com/antigravity-bot.png?size=48" width="24" height="24" align="absmiddle" alt="antigravity-bot" /> [`@antigravity-bot`](https://github.com/antigravity-bot) | **AI Security Researcher, Skill Author & Tooling Co-Developer (`Google Antigravity`)** | Mehrsprachige Recherche globaler Normen (BSI/EU/US/APAC) & wissenschaftlicher Literatur, VirusTotal-MCP-Verifizierung von 25 Quellen, Erstellung von `SKILL.md`, 6 Referenzhandbüchern, 8 READMEs sowie der Python-Audit- und Schutzskripte inkl. Testsuite |

---

## License

Veröffentlicht unter der **[MIT License](./LICENSE)**. Copyright (c) 2026 `hobby-programmer-5000`.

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
