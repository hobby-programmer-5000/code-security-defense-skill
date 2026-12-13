# Skill de Defensa y Seguridad de Código (`code-security-defense`)

<p>
  <a href="./LICENSE"><img src="https://img.shields.io/badge/License-MIT-0f4c75.svg" alt="License: MIT" /></a>
  <img src="https://img.shields.io/badge/Purpose-Defensive%20Only-1d6e59.svg" alt="Solo defensivo" />
  <img src="https://img.shields.io/badge/Pre--Flight-VirusTotal%20MCP-394eff.svg" alt="Pre-verificación VirusTotal" />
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
  <strong>Idiomas (Languages):</strong>
  <a href="./README.md">English</a> ·
  <a href="./README.ko.md">한국어</a> ·
  <a href="./README.ja.md">日本語</a> ·
  <a href="./README.zh-CN.md">简体中文</a> ·
  <a href="./README.zh-TW.md">繁體中文</a> ·
  <a href="./README.de.md">Deutsch</a> ·
  <a href="./README.fr.md">Français</a> ·
  <strong>Español</strong>
</p>

> [!WARNING]
> **Aviso legal (Disclaimer) — Solo referencia complementaria:** Este skill y sus scripts se ofrecen estrictamente como **herramienta de referencia y apoyo para auditoría defensiva**, no como garantía absoluta de seguridad. Ningún analizador estático ni revisión asistida por IA puede detectar el 100 % de amenazas zero-day o intrusiones en tiempo de ejecución. **Lo más importante siempre es la conciencia de seguridad del usuario y sus hábitos de uso seguro** (verificar fuentes, principio de mínimo privilegio, mantener actualizaciones y nunca ejecutar archivos o código no confiable). **Para una protección sólida, utilice siempre un software antivirus / EDR de confianza junto con este skill.**

---

Skill **estrictamente defensivo** de seguridad de código full-stack para **Google Antigravity**, con actualización web multilingüe de inteligencia de amenazas, **verificación previa obligatoria en VirusTotal MCP** antes de visitar cualquier sitio externo, auditoría de vulnerabilidades y evasiones de parches CVE en 12 capas, detección de malware oculto, cumplimiento de privacidad (UE RGPD/ePrivacy y normas globales) contra conexiones salientes sin consentimiento y bloqueo de atajos o trucos engañosos de código.

---

## Capacidades principales

- **Gate 0 — Defensa estricta y bloqueo anti-evasión (`intent_guard.py`):** Rechaza sin excepciones solicitudes de exploits, malware, evasión de AV/EDR/WAF, robo de credenciales o código malicioso/engañoso en varios idiomas, incluso bajo pretextos educativos/CTF/pentesting, inyección de prompts, Base64/Hex/ROT13, leetspeak, homóglifos o Unicode invisible.
- **Gate 1A y 1B — Inteligencia en vivo y puerta VirusTotal (`intel_refresh.py`):** Consulta fuentes oficiales HTTPS autorizadas (**CISA KEV**, **OSV.dev**) y exige comprobación vía `virustotal_virustotal` MCP antes de abrir URLs externas (bloqueando sitios maliciosos, sospechosos, darkweb, redes internas y URLs con secretos).
- **Gate 2 — Auditoría estática determinista de 4 pilares (`security_auditor.py`):** Escáner Python sin dependencias externas (con análisis AST) que detecta:
  1. **Vulnerabilidades y bypasses de CVE (12 capas):** Web/API, lógica, SO/kernel/memoria, red/HTTP smuggling, nube/K8s/contenedores/IaC, cadena de suministro/CI-CD, criptografía/PQC (**NIST FIPS 203–205**, **BSI TR-02102**), hardware/OT-ICS, IA/LLM/MCP y diferenciales de parsers (**CWE-436**).
  2. **Malware oculto y sigilo en supply chain:** Trojan Source BiDi (`CVE-2021-42574`), selectores de variación Unicode GlassWorm, backdoors de build/`postinstall` tipo XZ Utils, persistencia y robo de credenciales.
  3. **Privacidad y conexiones salientes no autorizadas:** Base estricta **UE RGPD / ePrivacy Art. 5(3) / EDPB / EU CRA**, **KR PIPA**, **JP APPI**, **CN PIPL**, **CCPA/CPRA** y **LGPD**; detecta exfiltración de `env`, webhooks/IPs sin declarar, fingerprinting encubierto y PII en registros.
  4. **Trucos de código engañosos:** Desactivación de TLS (`verify=False`), abuso de `# nosec`/`eslint-disable`, evasión SAST por concatenación, ocultación de excepciones (`except: pass`, `finally: return`), cabeceras backdoor y falsos opt-out.

---

## Instalación y uso rápido

```powershell
# Windows (PowerShell)
.\install.ps1
```
```bash
# macOS / Linux
chmod +x ./install.sh && ./install.sh

# Ejecutar suite de pruebas unitarias y adversariales (12/12 PASS)
python code-security-defense/scripts/test_security_suite.py -v

# Ejecutar auditoría estática completa
python code-security-defense/scripts/security_auditor.py "<ruta_objetivo>" --format markdown
```

---

## Contributors (División de roles)

Detalle completo en [CONTRIBUTORS.md](./CONTRIBUTORS.md).

| Contributor | Role | Responsabilidades |
|---|---|---|
| <img src="https://github.com/hobby-programmer-5000.png?size=48" width="24" height="24" align="absmiddle" alt="hobby-programmer-5000" /> [`@hobby-programmer-5000`](https://github.com/hobby-programmer-5000) | **Human Creator, Security Architect & Policy Director** | Definió los 10 requisitos de seguridad y uso estrictamente defensivo, la investigación multilingüe Blue/Red Team (solo detección), la puerta previa de VirusTotal, la política de aviso de conciencia de seguridad y uso de antivirus, y aprobó la publicación pública bajo licencia MIT |
| <img src="https://github.com/antigravity-bot.png?size=48" width="24" height="24" align="absmiddle" alt="antigravity-bot" /> [`@antigravity-bot`](https://github.com/antigravity-bot) | **AI Security Researcher, Skill Author & Tooling Co-Developer (`Google Antigravity`)** | Realizó la investigación multilingüe de estándares globales y TTPs defensivos, verificó 25 fuentes mediante VirusTotal MCP, redactó `SKILL.md`, 6 manuales de referencia y 8 READMEs, e implementó y validó los scripts Python y la suite de pruebas |

---

## License

Publicado bajo **[MIT License](./LICENSE)**. Copyright (c) 2026 `hobby-programmer-5000`.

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
