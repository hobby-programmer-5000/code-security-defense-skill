# Skill de Défense de Sécurité du Code (`code-security-defense`)

<p>
  <a href="./LICENSE"><img src="https://img.shields.io/badge/License-MIT-0f4c75.svg" alt="License: MIT" /></a>
  <img src="https://img.shields.io/badge/Purpose-Defensive%20Only-1d6e59.svg" alt="Défensif uniquement" />
  <img src="https://img.shields.io/badge/Pre--Flight-VirusTotal%20MCP-394eff.svg" alt="Pré-vérification VirusTotal" />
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
  <strong>Langues (Languages) :</strong>
  <a href="./README.md">English</a> ·
  <a href="./README.ko.md">한국어</a> ·
  <a href="./README.ja.md">日本語</a> ·
  <a href="./README.zh-CN.md">简体中文</a> ·
  <a href="./README.zh-TW.md">繁體中文</a> ·
  <a href="./README.de.md">Deutsch</a> ·
  <strong>Français</strong> ·
  <a href="./README.es.md">Español</a>
</p>

> [!WARNING]
> **Avertissement (Disclaimer) — Outil de référence uniquement :** Ce skill et ses scripts sont fournis strictement à titre **d'aide et de référence pour l'audit défensif**, sans garantie absolue de sécurité. Aucun analyseur statique ni audit assisté par IA ne peut détecter 100 % des menaces zero-day ou des compromissions à l'exécution. **Le facteur le plus déterminant reste toujours la vigilance de l'utilisateur et ses pratiques d'utilisation sûres** (vérification des sources, moindre privilège, mises à jour régulières, refus d'exécuter un code non fiable). **Pour une protection fiable, combinez impérativement cet outil avec un logiciel antivirus / EDR reconnu.**

---

Un skill **strictement défensif** de sécurité du code full-stack pour **Google Antigravity**, combinant veille web multilingue en temps réel, **vérification préalable VirusTotal MCP** avant toute visite de site externe, audit des vulnérabilités et contournements de correctifs CVE sur 12 couches, détection des malwares dissimulés, conformité **RGPD / ePrivacy / CNIL / ANSSI / EU CRA** contre les connexions sortantes sans consentement, et blocage des raccourcis/astuces trompeuses dans le code.

---

## Fonctionnalités clés

- **Gate 0 — Garde-fou strictement défensif & anti-contournement (`intent_guard.py`) :** Refuse sans exception toute demande d'exploit, malware, contournement AV/EDR/WAF, exfiltration silencieuse ou backdoor, même maquillée en prétexte éducatif/CTF/pentest, injection de prompt, Base64/Hex/ROT13, leetspeak, homoglyphes ou Unicode invisible.
- **Gate 1A & 1B — Veille en direct & pré-contrôle VirusTotal (`intel_refresh.py`) :** Interroge les flux HTTPS officiels (**CISA KEV**, **OSV.dev**) et impose une vérification via `virustotal_virustotal` MCP avant toute consultation d'URL externe (blocage des sites malveillants, suspects, darkweb, internes ou contenant des secrets).
- **Gate 2 — Audit statique déterministe sur 4 piliers (`security_auditor.py`) :** Scanner Python sans dépendance externe (avec analyse AST) couvrant :
  1. **Vulnérabilités & contournements de CVE (12 couches)** (Web/API, OS/noyau/mémoire, réseau/HTTP smuggling, Cloud/K8s/Conteneurs, chaîne logistique/CI-CD, cryptographie/PQC **BSI TR-02102** & **NIST FIPS 203–205**, matériel/OT-ICS, IA/LLM/MCP, différentiels de parseurs CWE-436) ;
  2. **Malwares cachés & furtivité supply-chain** (Trojan Source BiDi, sélecteurs de variation Unicode GlassWorm, backdoors de build/`postinstall` type XZ Utils, persistance et vol d'identifiants) ;
  3. **Vie privée & connexions sortantes non autorisées** (**RGPD Art. 5/6/7/17/25/32/44–49**, **ePrivacy Art. 5(3) / CEPD**, **Guide RGPD du développeur CNIL**, **Guide d'hygiène ANSSI**, **EU CRA Reg. 2024/2847**, **NIS2**) ;
  4. **Astuces de code trompeuses (« code tricks »)** (désactivation TLS `verify=False`, abus de `# nosec`/`eslint-disable`, contournement SAST par concaténation, `except: pass`/`finally: return`, en-têtes backdoor, faux opt-out).

---

## Installation et démarrage rapide

```powershell
# Windows (PowerShell)
.\install.ps1
```
```bash
# macOS / Linux
chmod +x ./install.sh && ./install.sh

# Exécuter la suite de tests unitaires et adversariaux (12/12 PASS)
python code-security-defense/scripts/test_security_suite.py -v

# Lancer un audit statique complet
python code-security-defense/scripts/security_auditor.py "<chemin_cible>" --format markdown
```

---

## Contributors (Répartition des rôles)

Détails complets dans [CONTRIBUTORS.md](./CONTRIBUTORS.md).

| Contributor | Role | Périmètre et responsabilités |
|---|---|---|
| <img src="https://github.com/hobby-programmer-5000.png?size=48" width="24" height="24" align="absmiddle" alt="hobby-programmer-5000" /> [`@hobby-programmer-5000`](https://github.com/hobby-programmer-5000) | **Human Creator, Security Architect & Policy Director** | Définition des 10 exigences de sécurité et de gouvernance défensive, cadrage de la veille multilingue Blue/Red Team (détection uniquement), imposition de la porte VirusTotal préalable, philosophie d'avertissement (vigilance + antivirus) et validation de la publication publique sous licence MIT |
| <img src="https://github.com/antigravity-bot.png?size=48" width="24" height="24" align="absmiddle" alt="antigravity-bot" /> [`@antigravity-bot`](https://github.com/antigravity-bot) | **AI Security Researcher, Skill Author & Tooling Co-Developer (`Google Antigravity`)** | Recherche multilingue des référentiels (ANSSI, CNIL, RGPD, CRA, BSI, NIST, OWASP, KISA, IPA, PIPL) et articles académiques, vérification VirusTotal MCP de 25 sources, rédaction de `SKILL.md`, 6 manuels et 8 READMEs, développement et validation des scripts Python et tests automatisés |

---

## License

Distribué sous **[MIT License](./LICENSE)**. Copyright (c) 2026 `hobby-programmer-5000`.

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
