# 代码安全防御技能 (`code-security-defense`)

<p>
  <a href="./LICENSE"><img src="https://img.shields.io/badge/License-MIT-0f4c75.svg" alt="License: MIT" /></a>
  <img src="https://img.shields.io/badge/Purpose-Defensive%20Only-1d6e59.svg" alt="纯防御用途" />
  <img src="https://img.shields.io/badge/Pre--Flight-VirusTotal%20MCP-394eff.svg" alt="VirusTotal 预检" />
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
  <strong>语言 (Languages):</strong>
  <a href="./README.md">English</a> ·
  <a href="./README.ko.md">한국어</a> ·
  <a href="./README.ja.md">日本語</a> ·
  <strong>简体中文</strong> ·
  <a href="./README.zh-TW.md">繁體中文</a> ·
  <a href="./README.de.md">Deutsch</a> ·
  <a href="./README.fr.md">Français</a> ·
  <a href="./README.es.md">Español</a>
</p>

> [!WARNING]
> **免责声明 (Disclaimer) — 仅供参考辅助：** 本技能及配套脚本仅作为**防御性代码安全审计的参考工具**，无法提供 100% 的绝对安全保障。任何静态扫描或 AI 辅助审查都无法拦截全部零日威胁或运行时入侵。**安全防线中最核心的始终是用户自身的安全意识与安全使用习惯**（核实来源、遵循最小权限、及时更新补丁、切勿盲目运行不受信任的文件或脚本）。**为获得可靠保护，请务必配合正规杀毒软件 / 终端安全防护（Antivirus / EDR）共同使用。**

---

面向 **Google Antigravity** 的**纯防御全栈代码安全技能**。每次审计自动联网更新多语言安全情报，访问任何外部站点前强制执行 **VirusTotal MCP 预检**；覆盖 12 层系统架构漏洞与 CVE 补丁绕过、隐蔽恶意代码与供应链投毒、欧盟 GDPR/ePrivacy 与中国《个人信息保护法》(PIPL)/等保 2.0/GB/T 合规审查、未经同意的外联外发检测，以及**代码本身的投机取巧与规避手段（“代码小聪明”）**。

---

## 核心能力

### 1. 六道防御审计闸门
- **Gate 0 — 纯防御意图与反绕过拦截 (`intent_guard.py`)：** 无条件拒绝攻击利用、恶意软件、杀软/EDR/WAF 免杀、凭证窃取及暗中收集隐私等恶意编码请求；自动识别并解码多语言伪装、教育/CTF/授权测试借口、提示词注入、Base64/Hex/ROT13、火星文（Leetspeak）、同形异义字符与不可见 Unicode。
- **Gate 1A — 实时多语言威胁情报刷新 (`intel_refresh.py`)：** 每次审计结合多语言 Web 检索与受控官方 HTTPS 数据源（**CISA KEV**、**OSV.dev**）获取最新漏洞与供应链通告。
- **Gate 1B — VirusTotal 访问前安全门控：** 访问外部链接前通过 `virustotal_virustotal` MCP 核查信誉，阻断恶意、可疑、暗网及内网地址，并禁止向外部提交含密钥/Token 的敏感 URL。
- **Gate 2 — 确定性四大支柱静态审计 (`security_auditor.py`)：** 零外部依赖 Python 标准库（含 AST 分析）扫描漏洞、隐蔽恶意代码、隐私外联与代码取巧行为。
- **Gate 3 & Gate 4 — 全栈人工深度审查与防御修复：** 结合 12 层安全清单输出规范化修复补丁与防御回归建议（绝不生成攻击性 PoC）。

### 2. 四大必检支柱
1. **漏洞与 CVE 补丁绕过（12 层全栈）：** Web/API、业务逻辑、OS/内核/内存安全、网络/HTTP 请求走私、云/K8s/容器/IaC、供应链/CI-CD、密码学/后量子密码（NIST FIPS 203–205）、硬件/固件/OT-ICS、AI/LLM/Agent/MCP、身份与数据库、移动端/Electron/WASM、日志审计 — 重点覆盖**不完整补丁、解析器差异（CWE-436）、路径/归档穿越、SSRF、mXSS、JWT 绕过**。
2. **隐蔽恶意代码与供应链潜伏：** **Trojan Source BiDi**（`CVE-2021-42574`）、**GlassWorm 不可见 Unicode / 变体选择器**、混合脚本同形字、多层混淆+动态执行、**XZ Utils 类**构建/`postinstall`/`.vscode` 后门、持久化驻留、凭证窃取、反调试/反沙箱逻辑炸弹。
3. **隐私侵害与未经授权外联：** 遵循 **EU GDPR / ePrivacy 第 5(3) 条 / EDPB**、**中国 PIPL / 数据安全法 / 网络安全法 / 等保 2.0 / GB/T 35273 / GB/T 43698-2024 / GB/T 43848-2024**、韩国 PIPA、日本 APPI：检测环境变量/密钥外发、隐藏 Webhook/裸 IP 通信、未经同意的浏览器指纹采集、日志泄露敏感信息，并列出全部外联主机供 VirusTotal 核查。
4. **代码投机取巧（“代码小聪明”）：** 禁用 TLS 证书校验（`verify=False` 等）、滥用 `# nosec`/`eslint-disable` 屏蔽真实漏洞、字符串拼接逃避 SAST、异常吞没（`except: pass`、`finally: return`）、`chmod 777`/通配符权限、隐藏后门 Header、超长横向空白藏匿代码、伪造退订/假注销暗黑模式。

---

## 安装与使用

```powershell
# Windows (PowerShell)
.\install.ps1
```
```bash
# macOS / Linux
chmod +x ./install.sh && ./install.sh

# 运行自动化单元测试与对抗测试（12/12 通过）
python code-security-defense/scripts/test_security_suite.py -v

# 运行四大支柱静态代码审计
python code-security-defense/scripts/security_auditor.py "<目标路径>" --format markdown
```

---

## Contributors（角色分工）

详细分工见 [CONTRIBUTORS.md](./CONTRIBUTORS.md)。

| Contributor | Role | 职责分工 |
|---|---|---|
| <img src="https://github.com/hobby-programmer-5000.png?size=48" width="24" height="24" align="absmiddle" alt="hobby-programmer-5000" /> [`@hobby-programmer-5000`](https://github.com/hobby-programmer-5000) | **Human Creator, Security Architect & Policy Director** | 制定 10 项核心安全与纯防御需求、多语言蓝队/红队（防御检测视角）研究规范、VirusTotal 访问前预检门控与插件集成、用户安全意识与杀软协同免责原则，以及 MIT 开源发布审批 |
| <img src="https://github.com/antigravity-bot.png?size=48" width="24" height="24" align="absmiddle" alt="antigravity-bot" /> [`@antigravity-bot`](https://github.com/antigravity-bot) | **AI Security Researcher, Skill Author & Tooling Co-Developer (`Google Antigravity`)** | 完成多语言全球法规标准与学术论文/红队防御指标调研、通过 VirusTotal MCP 实时验证 25 个权威来源、编写 `SKILL.md`/6 份参考手册/8 语言 README，并实现与测试零依赖 Python 审计与防护脚本群 |

---

## License

本项目采用 **[MIT License](./LICENSE)** 开源。Copyright (c) 2026 `hobby-programmer-5000`.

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
