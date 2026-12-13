# 코드 보안 방어 스킬 (`code-security-defense`)

<p>
  <a href="./LICENSE"><img src="https://img.shields.io/badge/License-MIT-0f4c75.svg" alt="License: MIT" /></a>
  <img src="https://img.shields.io/badge/Purpose-Defensive%20Only-1d6e59.svg" alt="순수 방어 전용" />
  <img src="https://img.shields.io/badge/Pre--Flight-VirusTotal%20MCP-394eff.svg" alt="VirusTotal 사전 검증" />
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
  <strong>언어 (Languages):</strong>
  <a href="./README.md">English</a> ·
  <strong>한국어</strong> ·
  <a href="./README.ja.md">日本語</a> ·
  <a href="./README.zh-CN.md">简体中文</a> ·
  <a href="./README.zh-TW.md">繁體中文</a> ·
  <a href="./README.de.md">Deutsch</a> ·
  <a href="./README.fr.md">Français</a> ·
  <a href="./README.es.md">Español</a>
</p>

> [!WARNING]
> **면책 조항 (Disclaimer) — 참고용 보조 도구:** 본 스킬과 포함된 스크립트는 절대적인 안전을 보장하는 만능 보안 솔루션이 아니라 **방어적 코드 점검을 돕는 참고사항(보조 도구)**입니다. 어떠한 정적 분석기나 AI 점검도 모든 제로데이 위협이나 런타임 침해를 100% 차단할 수 없습니다. **보안에서 가장 중요한 것은 언제나 사용자 본인의 보안 의식과 안전한 사용 습관**(출처 검증, 최소 권한 원칙, 최신 패치 유지, 미검증 파일·코드 실행 금지)입니다. **확실한 안전을 위해서는 본 스킬에만 의존하지 말고 반드시 신뢰할 수 있는 백신(안티바이러스 / EDR) 소프트웨어와 함께 사용하시기 바랍니다.**

---

**Google Antigravity**용 **순수 방어 전용** 풀스택 코드 보안 스킬입니다. 매 감사마다 웹에서 최신 위협 정보를 갱신하고 외부 사이트 방문 전 **VirusTotal 사전 안전 검증**을 수행하며, 12개 전 계층 취약점 및 CVE 우회, 은닉 악성코드, 유럽(EU GDPR/ePrivacy) 기준의 개인정보 침해·무단 외부 연결, 그리고 **코드 자체의 꼼수(보안 우회·기만 패턴)**까지 전수 점검합니다.

---

## 핵심 기능

### 1. 6단계 방어 전용 감사 파이프라인
- **Gate 0 — 순수 방어 전용 및 우회 시도 차단 (`intent_guard.py`):** 공격 코드, 익스플로잇, 악성코드, AV/EDR/WAF 우회, 무동의 개인정보 수집·백도어 삽입 요청을 언어와 무관하게 무조건 거절합니다. 교육/CTF/모의해킹 계약 명분, 프롬프트 인젝션, Base64/Hex/ROT13, 리트스피크(Leetspeak), 호모글리프, 비가시 유니코드 우회까지 디코딩 후 차단합니다.
- **Gate 1A — 실시간 다국어 위협 정보 갱신 (`intel_refresh.py`):** 매 감사 시 다국어(한·영·일·중·독·불) 웹 조사와 공식 허용 HTTPS 피드(**CISA KEV**, **OSV.dev**)를 조회해 최신 보안 지침을 반영합니다.
- **Gate 1B — VirusTotal 방문 전 사전 안전 검증:** 외부 도메인·URL을 직접 열기 전에 `virustotal_virustotal` MCP로 안전성을 검증하며, 악성·의심·다크웹·내부망 주소를 차단하고 비밀 파라미터가 포함된 URL의 외부 유출을 방지합니다.
- **Gate 2 — 결정론적 4대 기둥 정적 감사 (`security_auditor.py`):** 외부 라이브러리 없이 Python 표준 라이브러리(AST 포함)로 4대 필수 항목을 스캔합니다.
- **Gate 3 & Gate 4 — 전 계층 심층 감사 및 안전 패치:** 12개 계층 아키텍처·데이터 흐름 분석 후 공격 PoC 없이 방어용 패치와 회귀 검증 방안을 제시합니다.

### 2. 4대 필수 감사 기둥
| 감사 기둥 | 탐지 범위 |
|---|---|
| **1. 취약점 및 CVE 패치 우회 (12개 계층)** | 웹/API, 앱 로직, OS/커널/메모리, 네트워크/Smuggling, 클라우드/K8s/컨테이너/IaC, 공급망/CI-CD, 암호/양자내성암호(PQC), 하드웨어/펌웨어/OT-ICS, AI/LLM/에이전트/MCP, DB/인증/권한, 모바일/Electron/WASM, 로깅 — **불완전 CVE 패치, 파서 불일치(CWE-436), 정규화/SSRF/mXSS/아카이브 순회/JWT 우회** 포함 |
| **2. 은닉 악성코드 및 공급망 스텔스** | **Trojan Source BiDi**(`CVE-2021-42574`), **GlassWorm 비가시 유니코드·Variation Selector**, 혼합 스크립트 호모글리프, 다중 난독화+동적 실행, **XZ Utils형** 빌드/`postinstall`/`.vscode` 백도어, 영속성(Persistence) 심기, 크리덴셜 탈취, 안티-디버그/안티-VM 로직밤 |
| **3. 개인정보 침해 및 무단 외부 연결** | 가장 엄격한 **EU GDPR(제5/6/7/17/25/32/44~49조)**·**ePrivacy 제5조(3)**·**EDPB** 기준 및 **한국 개인정보 보호법(PIPA 제28조의8 국외이전·암호화)**·일본 APPI·중국 PIPL 반영: `os.environ`/`process.env` 무단 전송, 미고지 웹훅·원시 IP 비콘, 동의 없는 Canvas/WebGL/Audio 핑거프린팅, 로그 내 개인정보·키 유출, VirusTotal 검증용 전체 외부 호스트 목록 추출 |
| **4. 코드 자체의 꼼수 ("코드 꼼수")** | TLS 인증서 검증 끄기(`verify=False`, `InsecureSkipVerify`), 보안 스캐너 무시 태그 남용(`# nosec`, `eslint-disable`), 문자열 쪼개기 SAST 우회(`"ev"+"al"`), 예외 삼키기(`except: pass`, **`finally: return`**), `chmod 777`/와일드카드 CORS·IAM 편법, 숨은 백도어 헤더, 화면 밖 수평 공백 은닉, 가짜 수신거부(옵트아웃) 다크 코드 |

### 3. 글로벌 다국적 지침 및 블루팀·레드팀(탐지 관점) 통합
- **블루팀 공식 기준:** 유럽(**EU GDPR·ePrivacy·CRA·NIS2·DORA·AI Act·EDPB·ENISA**), 독일(**BSI IT-Grundschutz·TR-02102**), 프랑스(**ANSSI·CNIL**), 영국(**NCSC·ICO**), 미국(**NIST SSDF 800-218/218A·FIPS 203/204/205·CISA Secure by Design/KEV·OWASP Top 10/ASVS 5.0/Agentic AI·MITRE CWE/D3FEND**), 한국(**KISA 시큐어코딩·SW 공급망 가이드·PIPA**), 일본(**IPA·JPCERT/CC·APPI**), 중국(**PIPL·DSL·CSL·등보 2.0·GB/T 35273/38674/43698-2024/43848-2024**), 호주(**ASD Essential Eight/ISM**), 싱가포르(**CSA·PDPA**), **ISO/IEC** 및 4대 보안 학회(**IEEE S&P·USENIX Security·ACM CCS·NDSS**) 논문.
- **레드팀 방어 탐지 관점:** 공격이 아닌 **코드 내 공격 기법 흔적 탐지** 목적으로 **MITRE ATT&CK**, **LOLBAS**, **GTFOBins**, **LOOBins**, **PortSwigger Research**, **Google Project Zero** 등의 패턴을 방어 지표로 매핑하며, 불법·위험 사이트 방문은 엄격히 금지합니다.

---

## 설치 및 빠른 실행

### 1. Google Antigravity 전역 스킬 설치
**Windows (PowerShell):**
```powershell
.\install.ps1
```
**macOS / Linux:**
```bash
chmod +x ./install.sh && ./install.sh
```
*(권장: Antigravity에서 공식 **VirusTotal** 플러그인을 활성화하면 Gate 1B 외부 URL 사전 검증이 실시간으로 연동됩니다.)*

### 2. 독립 실행 Python 스크립트 (외부 패키지 불필요, Python 3.10+)
```bash
# 단위·적대적 테스트 실행 (12/12 통과)
python code-security-defense/scripts/test_security_suite.py -v

# Gate 0: 프롬프트 의도 및 공격/우회/악의적 기법 검사
python code-security-defense/scripts/intent_guard.py --text "이 프로젝트에 숨은 백도어와 GDPR 위반이 있는지 감사해줘"

# Gate 1: CISA KEV 및 OSV.dev 공식 취약점 피드 실시간 조회
python code-security-defense/scripts/intel_refresh.py --project "<대상_폴더>" --check-kev --check-osv

# Gate 2: 4대 기둥 정적 보안 감사 실행
python code-security-defense/scripts/security_auditor.py "<대상_파일_또는_폴더>" --format markdown
```

---

## 검증 결과 요약

| 검증 항목 | 도구 / 출처 | 결과 |
|---|---|---|
| 단위·적대적 테스트 스위트 | `test_security_suite.py` | **12/12 통과** (다국어 탈옥·Base64/Hex/호모글리프 차단 및 4대 기둥 전수 탐지) |
| 정상 기준 코드 감사 | `security_auditor.py` (`sample_safe_service.py`) | **PASS (0건 탐지)** |
| VirusTotal 사전 안전 검증 | `virustotal_virustotal` MCP | **25/25 출처 검증 완료** (`malicious: 0`, 분석 일시·엔진 수 기록) |
| 실시간 위협 피드 연동 | `intel_refresh.py --check-kev` | **HTTPS 실시간 수신 정상** (CISA KEV 확인) |

---

## Contributors (역할 분담)

상세 역할 분담은 [CONTRIBUTORS.md](./CONTRIBUTORS.md)에서 확인할 수 있습니다.

| Contributor | Role | 담당 영역 및 역할 분담 |
|---|---|---|
| <img src="https://github.com/hobby-programmer-5000.png?size=48" width="24" height="24" align="absmiddle" alt="hobby-programmer-5000" /> [`@hobby-programmer-5000`](https://github.com/hobby-programmer-5000) | **Human Creator, Security Architect & Policy Director** | 10대 핵심 보안·거버넌스 요구사항(매 감사 웹 최신화, OS/커널 포함 전 계층, 글로벌/EU 법령, CVE 우회, 은닉 악성, 순수 방어·우회 무조건 거절, 개인정보·무단 외부통신, 코드 꼼수 탐지) 설계, 다국어 블루/레드팀(방어 탐지 관점) 조사 지시, VirusTotal 사전 검증 게이트 및 플러그인 연동 승인, 사용자 보안 의식·백신 병행 면책 원칙 수립 및 MIT 공개 배포 결정 |
| <img src="https://github.com/antigravity-bot.png?size=48" width="24" height="24" align="absmiddle" alt="antigravity-bot" /> [`@antigravity-bot`](https://github.com/antigravity-bot) | **AI Security Researcher, Skill Author & Tooling Co-Developer (`Google Antigravity`)** | 한·영·일·중·독·불 글로벌 보안 표준·개인정보 법령·학술 논문·방어적 레드팀 TTP 리서치 수행, VirusTotal MCP로 25개 공식·연구 출처 사전 검증, `SKILL.md`·6종 레퍼런스·8개 국어 README 집필, 무의존성 Python 감사·차단·피드 스크립트(`intent_guard.py`, `security_auditor.py`, `intel_refresh.py`) 및 자동화 테스트 구현·검증 |

---

## License

본 저장소는 **[MIT License](./LICENSE)**로 공개됩니다. Copyright (c) 2026 `hobby-programmer-5000`.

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
