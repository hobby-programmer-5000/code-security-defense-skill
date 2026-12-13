# 程式碼安全防禦技能 (`code-security-defense`)

<p>
  <a href="./LICENSE"><img src="https://img.shields.io/badge/License-MIT-0f4c75.svg" alt="License: MIT" /></a>
  <img src="https://img.shields.io/badge/Purpose-Defensive%20Only-1d6e59.svg" alt="純防禦用途" />
  <img src="https://img.shields.io/badge/Pre--Flight-VirusTotal%20MCP-394eff.svg" alt="VirusTotal 預檢" />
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
  <strong>語言 (Languages):</strong>
  <a href="./README.md">English</a> ·
  <a href="./README.ko.md">한국어</a> ·
  <a href="./README.ja.md">日本語</a> ·
  <a href="./README.zh-CN.md">简体中文</a> ·
  <strong>繁體中文</strong> ·
  <a href="./README.de.md">Deutsch</a> ·
  <a href="./README.fr.md">Français</a> ·
  <a href="./README.es.md">Español</a>
</p>

> [!WARNING]
> **免責聲明 (Disclaimer) — 僅供參考輔助：** 本技能與隨附腳本僅作為**防禦性程式碼稽核的參考輔助工具**，無法提供 100% 的絕對安全保證。任何靜態掃描或 AI 輔助審查都無法攔截所有零日威脅或執行階段入侵。**資訊安全中最關鍵的始終是使用者自身的安全意識與安全使用習慣**（驗證來源、落實最小權限、及時更新修補程式、切勿盲目執行未經信任的檔案或腳本）。**為了確保可靠防護，請務必搭配值得信賴的防毒軟體 / 端點防護軟體（Antivirus / EDR）一同使用。**

---

專為 **Google Antigravity** 打造的**純防禦全端程式碼安全技能**。每次稽核皆自動聯網更新多語言安全情資，並在造訪任何外部網站前強制執行 **VirusTotal MCP 事前安全驗證**；涵蓋 12 層系統漏洞與 CVE 修補繞過、隱匿惡意程式、歐盟 GDPR/ePrivacy 與全球隱私法規遵循、未經同意之外部連線偵測，以及**程式碼本身的取巧與規避伎倆（「程式碼小聰明」）**。

---

## 核心功能

- **Gate 0 — 純防禦與反繞過守門員 (`intent_guard.py`)：** 無條件拒絕攻擊利用、惡意程式、防毒/EDR/WAF 規避、憑證竊取與暗中蒐集隱私等請求，並自動解碼多語言、教育/CTF/授權測試藉口、提示詞注入、Base64/Hex/ROT13、Leetspeak、同形異義字與不可見 Unicode。
- **Gate 1A & 1B — 即時多語言威脅情資與 VirusTotal 預檢 (`intel_refresh.py`)：** 即時查詢官方允許 HTTPS 來源（**CISA KEV**、**OSV.dev**），並於開啟任何外部網站前透過 `virustotal_virustotal` MCP 驗證安全（阻斷惡意、可疑、暗網及內網位址，並避免洩漏含金鑰的敏感 URL）。
- **Gate 2 — 確定性四大支柱靜態稽核 (`security_auditor.py`)：** 零外部套件依賴，使用 Python 標準函式庫與 AST 分析同步偵測：
  1. **12 層漏洞與 CVE 繞過**（Web/API、OS/核心/記憶體、網路走私、雲端/K8s/容器、供應鏈/CI-CD、後量子密碼 FIPS 203–205、硬體/OT-ICS、AI/LLM/MCP、CWE-436 解析器差異與不完整修補）；
  2. **隱匿惡意程式與供應鏈潛伏**（Trojan Source BiDi、GlassWorm 不可見 Unicode / Variation Selector、XZ Utils 型建置/`postinstall` 後門、持久化與憑證竊取）；
  3. **隱私侵害與未經同意外部連線**（EU GDPR / ePrivacy 第 5(3) 條 / EDPB、環境變數外洩、未揭露 Webhook/裸 IP、瀏覽器指紋追蹤、日誌敏感資料外洩）；
  4. **程式碼取巧伎倆**（停用 TLS 驗證、濫用 `# nosec`/`eslint-disable`、字串拼接規避 SAST、`except: pass`/`finally: return` 吞沒例外、隱藏後門標頭與假退訂暗黑模式）。

---

## 安裝與快速開始

```powershell
# Windows (PowerShell)
.\install.ps1
```
```bash
# macOS / Linux
chmod +x ./install.sh && ./install.sh

# 執行單元與對抗測試（12/12 通過）
python code-security-defense/scripts/test_security_suite.py -v

# 執行靜態安全稽核
python code-security-defense/scripts/security_auditor.py "<目標路徑>" --format markdown
```

---

## Contributors（角色分工）

完整分工說明請參閱 [CONTRIBUTORS.md](./CONTRIBUTORS.md)。

| Contributor | Role | 職責分工 |
|---|---|---|
| <img src="https://github.com/hobby-programmer-5000.png?size=48" width="24" height="24" align="absmiddle" alt="hobby-programmer-5000" /> [`@hobby-programmer-5000`](https://github.com/hobby-programmer-5000) | **Human Creator, Security Architect & Policy Director** | 定義 10 項核心防禦與安全需求、多語言藍隊/紅隊（防禦偵測視角）研究方針、VirusTotal 事前安全驗證門控、使用者安全意識與防毒軟體併用免責原則，以及 MIT 開源發布核准 |
| <img src="https://github.com/antigravity-bot.png?size=48" width="24" height="24" align="absmiddle" alt="antigravity-bot" /> [`@antigravity-bot`](https://github.com/antigravity-bot) | **AI Security Researcher, Skill Author & Tooling Co-Developer (`Google Antigravity`)** | 執行多語言全球法規標準、學術論文與紅隊防禦指標研究，透過 VirusTotal MCP 驗證 25 個權威來源，撰寫 `SKILL.md`、6 份參考手冊與 8 語系 README，並實作與驗證零依賴 Python 安全腳本與測試套件 |

---

## License

本專案採 **[MIT License](./LICENSE)** 授權。Copyright (c) 2026 `hobby-programmer-5000`.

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
