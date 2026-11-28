# Global Security Standards, Regional Regulations & Privacy Laws

This reference grounds **Requirements 3 and 9** across Europe, the United States, South Korea, Japan, China, UK, Australia, Singapore, other major jurisdictions, international ISO/IEC standards, and peer-reviewed academic venues. Always pair this baseline with **Gate 1A live web verification** to catch newly amended deadlines, annexes, or revisions.

---

## 1. European Union & European National Frameworks (Strongest Privacy & Product-Security Baseline)

### 1.1 EU-Wide Regulations & Directives
| Framework | Legal Instrument / Scope | Concrete Code-Audit Requirements |
|---|---|---|
| **EU GDPR** | Regulation (EU) 2016/679 (Personal Data Protection) | **Art. 5:** Lawfulness, fairness, transparency, purpose limitation, **data minimization**, storage limitation, integrity & confidentiality.<br>**Art. 6 & 7:** Explicit, verifiable, freely given, withdrawable consent (no pre-checked boxes, no fake opt-out).<br>**Art. 13/14:** Full disclosure of recipients, purposes, and outbound transfers.<br>**Art. 17:** Real erasure capability (not soft-delete illusions that still transmit/retain PII).<br>**Art. 25:** **Data Protection by Design and by Default** (pseudonymization, minimal scopes, privacy-preserving defaults).<br>**Art. 32:** State-of-the-art encryption at rest/in transit, resilience, regular testing.<br>**Art. 33:** 72-hour breach detection/logging readiness.<br>**Art. 44–49:** Strict safeguards required before cross-border transfer of PII outside EEA. |
| **EU ePrivacy Directive** | Directive 2002/58/EC **Art. 5(3)** + **EDPB Technical Scope Guidelines** | Strictly prohibits storing or accessing information on a user's terminal equipment (cookies, `localStorage`, `IndexedDB`, tracking pixels, SDK telemetry, **canvas/WebGL/audio/font/hardware fingerprinting**, unique device IDs, hidden URL bounce tracking) **without prior explicit informed consent**, unless strictly necessary to transmit a communication or deliver a service explicitly requested by the user. |
| **EU Cyber Resilience Act (CRA)** | Regulation (EU) 2024/2847 (Products with Digital Elements) | **Annex I Essential Cybersecurity Requirements:** Ship with **no known exploitable vulnerabilities**; **secure-by-default** configuration; protect confidentiality/integrity of stored & transmitted data; minimize attack surface & external interfaces; logging/monitoring of security events; automated secure update mechanism; **SBOM** generation & maintenance; vulnerability handling & **24-hour early warning to ENISA/CSIRT** for actively exploited vulnerabilities. |
| **EU NIS2 & DORA** | Directive (EU) 2022/2555 & Reg. (EU) 2022/2554 | Supply-chain risk management, cryptographic policies, vulnerability disclosure, secure software acquisition/development, rapid incident reporting for essential/important entities and financial institutions. |
| **EU AI Act** | Regulation (EU) 2024/1689 | Risk management, data governance, transparency, robustness against adversarial/poisoning/prompt-injection attacks, logging, and human oversight for high-risk AI systems. |
| **ENISA & EDPB Guidance** | EU Agency for Cybersecurity / European Data Protection Board | ENISA Threat Landscape, Software/Cloud/AI Security Guidelines; EDPB Guidelines on **Deceptive Design Patterns (Dark Patterns)**, Data Protection by Design (Art. 25), and Art. 5(3) ePrivacy technical scope. |

### 1.2 European National Authorities
- **Germany — BSI (Bundesamt für Sicherheit in der Informationstechnik):**
  - *IT-Grundschutz* (Kompendium — APP/SYS/NET/CON modules for Secure SDLC & hardening).
  - **BSI TR-02102** (Cryptographic Mechanisms: recommended algorithms, minimum key lengths, TLS/SSH/IPsec configs, ban on MD5/SHA-1/DES/RC4/3DES, and Post-Quantum Cryptography migration roadmap).
  - *BSI Sichere Softwareentwicklung* (secure architecture, code review, dependency governance).
- **France — ANSSI & CNIL:**
  - **ANSSI** *Guide d'hygiène informatique* (42 core hygiene controls: zero hardcoded secrets, environment isolation, dependency patching, tamper-evident logging without excessive PII), plus ANSSI Linux/C/Rust hardening guides.
  - **CNIL** *Guide RGPD du développeur* (practical French engineering checklist for GDPR compliance in code, APIs, logs, analytics, cookies, and SDKs).
- **United Kingdom — NCSC & ICO:**
  - **UK NCSC** *Secure Development and Deployment Guidance*, *Cyber Assessment Framework (CAF)*, *Supply Chain Security Guidance*, *Guidelines for Secure AI System Development* (co-authored with CISA & global partners).
  - **UK ICO** UK-GDPR & PECR technical guidance on consent, cookies, and privacy-by-design.

---

## 2. United States & North America

- **NIST:**
  - **SP 800-218 (SSDF)** — Secure Software Development Framework (`PO` Prepare, `PS` Protect Software, `PW` Produce Well-Secured Software, `RV` Respond to Vulnerabilities).
  - **SP 800-218A** — SSDF Community Profile for **Generative AI and Dual-Use Foundation Models** (data provenance, poisoning defenses, weight security, model access controls).
  - **CSF 2.0** (Govern, Identify, Protect, Detect, Respond, Recover), **SP 800-53 Rev 5**, **SP 800-63B** (Digital Identity / passkeys / phishing-resistant MFA), **SP 800-190** (Container Security), **FIPS 140-3**.
  - **Post-Quantum Cryptography Standards:** **FIPS 203** (`ML-KEM`), **FIPS 204** (`ML-DSA`), **FIPS 205** (`SLH-DSA`).
- **CISA & NSA:**
  - **CISA Secure by Design / Secure by Default** (eliminating entire vulnerability classes via memory-safe languages, parameterized queries, MFA by default, zero default passwords).
  - **CISA KEV (Known Exploited Vulnerabilities)** Catalog — priority patch mandate.
  - **NSA/CISA** Kubernetes Hardening Guide, Software Memory Safety guidance, Zero Trust Architecture.
- **OWASP & MITRE:**
  - **OWASP Top 10 (2025/2026)**, **OWASP ASVS 5.0** (L1/L2/L3 verification criteria), **OWASP API Security Top 10**, **OWASP MASVS** (Mobile), **OWASP Top 10 for LLM Applications & Agentic Applications**, **OWASP SAMM**, **OWASP CycloneDX**, **OWASP Cheat Sheet Series**.
  - **MITRE CWE Top 25 (latest)**, **CVE**, **ATT&CK** (Enterprise / Mobile / ICS), **D3FEND** (defensive countermeasures), **CAPEC**, **ATLAS** (Adversarial Threat Landscape for AI Systems).
- **US Privacy & Sectoral:** **CCPA/CPRA** (California consumer opt-out, GPC signal honoring, data minimization), **HIPAA** (PHI technical safeguards), **PCI DSS 4.0.1** (payment data, client-side script integrity Requirements 6.4.3 & 11.6.1), **FedRAMP**, **SOC 2**.
- **Canada:** **CCCS (ITSG-33)**, **PIPEDA**.

---

## 3. Asia-Pacific & Global Regional Frameworks

### 3.1 South Korea (대한민국)
- **KISA / 행정안전부 — 소프트웨어 개발보안 가이드 (Secure Coding):** 7대 영역 49개+ 보안약점 (입력데이터 검증 및 표현, 보안기능, 시간 및 상태, 에러처리, 코드오류, 캡슐화, API 오용), **SW 공급망 보안 가이드라인** (SBOM 생성·검증·개발환경 보호), **주요정보통신기반시설 기술적 취약점 분석·평가 방법 상세가이드**, **KrCERT/CC** 보안공지.
- **개인정보보호위원회 (PIPC) — 개인정보 보호법 (PIPA):**
  - **필수 암호화 저장 대상:** 고유식별정보(주민등록번호·여권·운전면허·외국인등록번호), 비밀번호(복호화 불가 단방향 해시+솔트), 바이오정보.
  - **전송 구간 암호화:** TLS 등 안전한 암호화 통신 필수. 권장 알고리즘: ARIA, SEED, AES-256, SHA-256 이상.
  - **국외이전 적법 요건 (제28조의8):** 별도 동의 / 법률·조약 / 계약 이행 불가피 위탁·보관 / 국외이전 인증 / 적정성 인정 중 필수 충족 + 처리방침 상세 고지.
  - **접근통제 및 접속기록 보관** (위변조 방지, 개인정보 취급 이력).
- **ISMS-P**, **국정원 국가사이버안보센터(NCSC KR)**, **금융보안원(FSI)** 전자금융기반시설 기준.

### 3.2 Japan (日本)
- **IPA (情報処理推進機構):**
  - *安全なウェブサイトの作り方* (How to Secure Your Web Site, 改訂第7版) — 根本的解決策 (root fixes) vs 保険的対策 (defense-in-depth).
  - *安全なSQLの呼び出し方*, *情報セキュリティ10大脅威*, 経済産業省/IPA **SBOM導入手引**.
- **JPCERT/CC:** Secure Coding Standards (C/C++, Java, Android, Perl), JVN (Japan Vulnerability Notes), malware & APT analysis advisories.
- **個人情報保護委員会 (PPC) — 個人情報保護法 (APPI):** 安全管理措置 (technical security controls), cross-border transfer disclosure & consent, breach reporting.

### 3.3 China (中国)
- **Top-Level Laws:** 《中华人民共和国网络安全法》(CSL), 《中华人民共和国数据安全法》(DSL — data classification & grading), 《中华人民共和国个人信息保护法》(PIPL — "notice-and-consent", sensitive PII separation, cross-border security assessment), plus **2025《网络数据安全管理条例》** (Network Data Security Management Regulation).
- **Technical National Standards (GB/T):**
  - **GB/T 22239-2019 (等级保护 2.0 / MLPS 2.0):** Security audit, malicious code prevention, source code auditing in custom/outsourced software development.
  - **GB/T 35273:** Personal Information Security Specification (SDK governance, minimal collection, account deletion, profiling opt-out).
  - **GB/T 38674-2020:** Application Software Secure Coding Guide.
  - **GB/T 43698-2024:** Software Supply Chain Security Requirements (软件供应链安全要求).
  - **GB/T 43848-2024:** Security Evaluation Methods for Open-Source Code in Software Products (软件产品开源代码安全评价方法).

### 3.4 Other Key Jurisdictions
- **Australia — ASD / ACSC:** *Essential Eight* maturity model & *Information Security Manual (ISM)* (application control, patching, macro/script hardening, MFA, least privilege).
- **Singapore — CSA & PDPC:** Cyber Essentials/Trust, Cloud/OT/AI Guidelines, **PDPA** (Personal Data Protection Act).
- **India:** **CERT-In** cybersecurity directives (logging, 6-hour incident reporting), **DPDP Act** (Digital Personal Data Protection Act).
- **Brazil:** **LGPD** (Lei Geral de Proteção de Dados — GDPR-aligned lawful basis, minimization, DPO/erasure).

---

## 4. International Standards & Peer-Reviewed Academic Foundations

- **ISO/IEC & Sectoral:** **ISO/IEC 27001 / 27002** (ISMS controls), **ISO/IEC 27034** (Application Security), **ISO/IEC 27701** (Privacy Information Management), **ISO/IEC 29147 & 30111** (Vulnerability Disclosure & Handling), **IEC 62443** (Industrial Control Systems / OT), **ISO/SAE 21434** (Automotive Cybersecurity), **SLSA** (Supply-chain Levels for Software Artifacts), **OpenSSF Scorecard & Best Practices**.
- **Top-Tier Academic Security Research Venues (Check via live search for latest papers):**
  - **Big Four Conferences:** IEEE Symposium on Security and Privacy (**IEEE S&P**), **USENIX Security**, **ACM CCS**, **NDSS** — plus **EuroS&P**, **ACSAC**, **RAID**, **DIMVA**, and **arXiv `cs.CR`**.
  - **Landmark Defensive Themes (2024–2026):** Trojan Source & invisible Unicode/compiler-level deception, Name-Prediction-Based Code Cohesion anomaly detection for injected backdoors, cross-ecosystem semantic malicious-package detection (*PyGuard*), least-privilege GitHub Actions static analysis (*Cosseter*), upstream vulnerability propagation fuzzing (*ChainFuzz*), and formal verification / memory-safe migration.
