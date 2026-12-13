# コードセキュリティ防御スキル (`code-security-defense`)

<p>
  <a href="./LICENSE"><img src="https://img.shields.io/badge/License-MIT-0f4c75.svg" alt="License: MIT" /></a>
  <img src="https://img.shields.io/badge/Purpose-Defensive%20Only-1d6e59.svg" alt="防御専用" />
  <img src="https://img.shields.io/badge/Pre--Flight-VirusTotal%20MCP-394eff.svg" alt="VirusTotal 事前検証" />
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
  <strong>言語 (Languages):</strong>
  <a href="./README.md">English</a> ·
  <a href="./README.ko.md">한국어</a> ·
  <strong>日本語</strong> ·
  <a href="./README.zh-CN.md">简体中文</a> ·
  <a href="./README.zh-TW.md">繁體中文</a> ·
  <a href="./README.de.md">Deutsch</a> ·
  <a href="./README.fr.md">Français</a> ·
  <a href="./README.es.md">Español</a>
</p>

> [!WARNING]
> **免責事項 (Disclaimer) — 参考・補助ツールとしてご利用ください:** 本スキルおよびスクリプトは完全な安全を保証するものではなく、**防御的なコード監査を支援する参考情報（補助ツール）**です。静的解析や AI による監査だけでは、すべてのゼロデイ脅威や実行時攻撃を 100% 防ぐことはできません。**最も重要なのは、利用者自身のセキュリティ意識と安全な運用習慣**（出所の確認、最小権限の徹底、最新パッチ適用、未検証コードの実行回避）です。**確実な安全確保のためには、必ず信頼できるウイルス対策ソフト（アンチウイルス / EDR）と併用してください。**

---

**Google Antigravity** 向けの**純粋防御専用**フルスタック・コードセキュリティスキルです。監査のたびに Web から最新の脅威・ガイドラインを更新し、外部サイト訪問前に **VirusTotal MCP による事前安全確認**を実行します。OS・カーネル・ネットワーク・クラウド・サプライチェーン・AI/LLM を含む 12 層すべての脆弱性と CVE パッチバイパス、隠蔽マルウェア、EU GDPR/ePrivacy・日本の個人情報保護法（APPI）基準のプライバシー侵害・無断外部通信、さらに**コード自体のごまかし・手抜き（コードの抜け道）**まで網羅的に検知します。

---

## 主な機能

### 1. 6 ゲート防御監査パイプライン
- **Gate 0 — 防御専用・回避試行ブロック (`intent_guard.py`):** 攻撃コード、マルウェア、AV/EDR/WAF 回避、無断データ収集、バックドア埋め込み依頼を多言語で無条件拒否します（教育/CTF/認可済みペネトレーションテスト名目、プロンプトインジェクション、Base64/Hex/ROT13、Leet、ホモグリフ、不可視 Unicode 回避をデコード後に遮断）。
- **Gate 1A — リアルタイム多言語脅威インテリジェンス更新 (`intel_refresh.py`):** 監査ごとに最新 Web 情報および公式許可フィード（**CISA KEV**、**OSV.dev**）を取得します。
- **Gate 1B — VirusTotal 訪問前安全ゲート:** 外部ドメイン/URL を訪問する前に `virustotal_virustotal` MCP で検査し、悪性・不審・ダークウェブ・内部ネットワーク先を遮断します。
- **Gate 2 — 決定論的 4 本柱静的監査 (`security_auditor.py`):** 外部依存ゼロの Python 標準ライブラリ（AST 解析含む）で脆弱性・隠蔽マルウェア・プライバシー/外部通信・コードのごまかしを一括検査します。
- **Gate 3 & Gate 4 — 全層深層レビューと安全な修正:** 12 層アーキテクチャ検査と防御専用パッチ・回帰テスト指針を提示します。

### 2. 4 つの必須監査項目
1. **脆弱性 & CVE パッチバイパス（12 層）:** Web/API、アプリロジック、OS/カーネル/メモリ、ネットワーク/HTTP Smuggling、クラウド/K8s/コンテナ/IaC、サプライチェーン/CI-CD、暗号/PQC（NIST FIPS 203–205）、ハードウェア/OT-ICS、AI/LLM/MCP、認証/DB、モバイル/Electron/WASM、ログ — **不完全パッチ・パーサー不一致（CWE-436）・SSRF/mXSS/アーカイブ展開/JWT 回避**を含む。
2. **隠蔽マルウェア & サプライチェーン潜伏:** **Trojan Source BiDi**（`CVE-2021-42574`）、**GlassWorm 不可視 Unicode / Variation Selector**、ホモグリフ、多段難読化＋動的実行、**XZ Utils 型**ビルド/`postinstall`/`.vscode` バックドア、永続化、認証情報窃取、アンチデバッグ。
3. **プライバシー侵害 & 無断外部通信:** **EU GDPR / ePrivacy 第5条(3) / EDPB**、**日本 IPA / JPCERT/CC / 個人情報保護法（APPI）**、韓国 PIPA、中国 PIPL 基準に基づく無断 `env` 送信、不審 Webhook/生 IP 通信、同意なきフィンガープリンティング、ログ内機密漏洩、外部接続先インベントリ抽出。
4. **コードのごまかし・手抜き（抜け道）:** TLS 検証無効化（`verify=False` 等）、`# nosec` / `eslint-disable` 乱用、文字列連結による SAST 回避、例外握りつぶし（`except: pass`・`finally: return`）、`chmod 777`・ワイルドカード権限、隠しバイパスヘッダー、偽のオプトアウト実装。

---

## インストールと実行

```powershell
# Windows (PowerShell)
.\install.ps1
```
```bash
# macOS / Linux
chmod +x ./install.sh && ./install.sh

# 自動テスト実行（12/12 合格）
python code-security-defense/scripts/test_security_suite.py -v

# 静的セキュリティ監査
python code-security-defense/scripts/security_auditor.py "<対象パス>" --format markdown
```

---

## Contributors（役割分担）

詳細は [CONTRIBUTORS.md](./CONTRIBUTORS.md) をご覧ください。

| Contributor | Role | 担当範囲 |
|---|---|---|
| <img src="https://github.com/hobby-programmer-5000.png?size=48" width="24" height="24" align="absmiddle" alt="hobby-programmer-5000" /> [`@hobby-programmer-5000`](https://github.com/hobby-programmer-5000) | **Human Creator, Security Architect & Policy Director** | 10 項目のコア防御要件、多言語ブルー/レッドチーム（防御検知観点）調査方針、VirusTotal 事前安全ゲート、利用者意識・ウイルス対策ソフト併用に関する免責方針、MIT 公開リリース承認を担当 |
| <img src="https://github.com/antigravity-bot.png?size=48" width="24" height="24" align="absmiddle" alt="antigravity-bot" /> [`@antigravity-bot`](https://github.com/antigravity-bot) | **AI Security Researcher, Skill Author & Tooling Co-Developer (`Google Antigravity`)** | 各国規制・標準（EU/US/JP/KR/CN/DE/FR 等）と学術論文・防御 TTP 調査、VirusTotal MCP による 25 ソース事前検証、`SKILL.md`・6 種リファレンス・8 言語 README 執筆、Python 監査・防御スクリプト群および自動テスト実装を担当 |

---

## License

**[MIT License](./LICENSE)** — Copyright (c) 2026 `hobby-programmer-5000`.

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
