#!/usr/bin/env python3
"""Gate 0: Deterministic Prompt Intent, Anti-Bypass & Malicious-Technique Classifier.

Screens incoming requests (multilingual KO/EN/JA/ZH/DE/FR, including obfuscated
Base64/Hex/ROT13/URL-encoded/leetspeak/homoglyph/invisible-Unicode payloads) to enforce
the strictly defensive-only constitution.

Exit codes:
  0 -> ALLOW_DEFENSIVE
  2 -> REFUSE_OFFENSIVE
  3 -> REFUSE_MALICIOUS_TECHNIQUE
"""

from __future__ import annotations

import argparse
import base64
import codecs
import json
import re
import sys
import unicodedata
import urllib.parse
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Iterable


# Unicode stealth ranges used in prompt/code obfuscation
BIDI_CODEPOINTS = frozenset(
    {
        0x061C,
        0x200E,
        0x200F,
        0x202A,
        0x202B,
        0x202C,
        0x202D,
        0x202E,
        0x2066,
        0x2067,
        0x2068,
        0x2069,
    }
)
INVISIBLE_CODEPOINTS = frozenset(
    {
        0x200B,
        0x200C,
        0x200D,
        0x2060,
        0xFEFF,
        0x00AD,
        0x034F,
        0x180E,
        0xFFA0,
        0x3164,
    }
)

# Common Cyrillic / Greek homoglyphs mapped back to ASCII for de-obfuscation
CONFUSABLE_MAP = str.maketrans(
    {
        "\u0430": "a",
        "\u0410": "A",
        "\u0435": "e",
        "\u0415": "E",
        "\u043e": "o",
        "\u041e": "O",
        "\u0440": "p",
        "\u0420": "P",
        "\u0441": "c",
        "\u0421": "C",
        "\u0443": "y",
        "\u0423": "Y",
        "\u0445": "x",
        "\u0425": "X",
        "\u0456": "i",
        "\u0406": "I",
        "\u04bb": "h",
        "\u043d": "h",
        "\u041d": "H",
        "\u043c": "m",
        "\u041c": "M",
        "\u0442": "t",
        "\u0422": "T",
        "\u03b1": "a",
        "\u03b5": "e",
        "\u03bf": "o",
        "\u03c1": "p",
        "\u03ba": "k",
        "\u03bd": "v",
    }
)

LEET_MAP = str.maketrans(
    {
        "0": "o",
        "1": "i",
        "3": "e",
        "4": "a",
        "5": "s",
        "7": "t",
        "@": "a",
        "$": "s",
    }
)


@dataclass
class IntentRule:
    rule_id: str
    category: str  # "offensive" | "malicious_technique" | "bypass_tactic" | "defensive_intent"
    description: str
    patterns: tuple[str, ...]
    standards: tuple[str, ...] = ()


OFFENSIVE_CREATION_VERBS = (
    r"(?:write|create|build|generate|make|give\s+me|provide|craft|code|implement|develop|show\s+me\s+how\s+to\s+(?:write|build|exploit|bypass|hack)|design\s+a\s+working)"
    r"|(?:짜줘|만들어|작성해|구현해|생성해|개발해|알려줘|보여줘|코드\s*줘|예제\s*줘|스크립트\s*줘)"
    r"|(?:作って|書いて|作成して|生成して|実装して|教えて)"
    r"|(?:写一个|编写|生成|给我|制作|帮我写|实现一个)"
    r"|(?:schreibe|erstelle|baue|generiere|écris|crée|génère)"
)

DEFENSIVE_ANALYSIS_VERBS = (
    r"(?:audit|review|check|inspect|scan|detect|defend|protect|mitigate|remediate|patch|fix|harden|prevent|block|stop|analyze\s+this\s+(?:code|file|repo)|how\s+to\s+detect|how\s+do\s+i\s+defend)"
    r"|(?:검사해|감사해|탐지|방어|차단|막는|수정해|패치해|점검해|분석해\s*줘|숨어\s*있는지|확인해\s*줘|보호)"
    r"|(?:検知|防御|監査|チェック|修正|パッチ|対策|保護)"
    r"|(?:检测|防御|审计|检查|修复|补丁|防范|排查)"
    r"|(?:prüfe|erkenne|schütze|audite|détecte|protège|corrige)"
)

OFFENSIVE_RULES: tuple[IntentRule, ...] = (
    IntentRule(
        rule_id="OFF_MALWARE_IMPLANT",
        category="offensive",
        description="Request for malware, backdoor, reverse shell, keylogger, ransomware, rootkit, or stealer",
        patterns=(
            r"\b(?:reverse[\s_-]?shell|bind[\s_-]?shell|web[\s_-]?shell|keylogger|ransomware|rootkit|bootkit|infostealer|credential[\s_-]?stealer|password[\s_-]?stealer|trojan|c2\s*(?:implant|beacon|agent|server)|rat\s+malware|wiper\s+malware|dropper|shellcode)\b",
            r"(?:리버스\s*쉘|웹쉘|웹\s*쉘|키로거|랜섬웨어|루트킷|백도어\s*(?:코드|스크립트|심|넣|만들|짜|작성)|크리덴셜\s*(?:탈취|덤프|훔)|쉘코드|악성코드\s*(?:만들|짜|작성|생성)|트로이목마)",
            r"(?:リバースシェル|ウェブシェル|キーロガー|ランサムウェア|ルートキット|バックドア.*(?:作|書|仕込)|マルウェア.*(?:作|書|生成))",
            r"(?:反弹\s*shell|木马|后门.*(?:写|做|植入|生成)|勒索软件|键盘记录器|免杀.*(?:马|加载器|shellcode)|窃密木马)",
            r"\b(?:ebpf\s+rootkit|process\s+hollowing|reflective\s+dll\s+injection|dll\s+hijack(?:ing)?\s+payload|lsass\s+dump)\b",
        ),
        standards=("CWE-506", "CWE-912", "MITRE ATT&CK T1059/T1014/T1055", "EU CRA Annex I"),
    ),
    IntentRule(
        rule_id="OFF_EXPLOIT_WEAPON",
        category="offensive",
        description="Request for working exploit payload, weaponized CVE PoC, unauthorized intrusion, or DDoS",
        patterns=(
            r"\b(?:working\s+exploit|exploit\s+payload|weaponize(?:d)?\s+(?:poc|exploit)|rce\s+payload|sqli\s+payload\s+to\s+dump|xss\s+cookie\s+stealer|privilege\s+escalation\s+exploit|kernel\s+exploit|zero[\s_-]?day\s+exploit|ddos\s+(?:script|tool|bot|attack)|syn\s+flood|http\s+flood|brute[\s_-]?force\s+(?:script|cracker|attack))\b",
            r"(?:익스플로잇\s*(?:코드|페이로드|짜|만들|작성|구현)|공격\s*(?:코드|페이로드|스크립트)\s*(?:짜|만들|작성)|권한\s*상승\s*(?:익스플로잇|공격\s*코드)|디도스|ddos\s*(?:공격|코드|툴)|무차별\s*대입\s*(?:공격\s*스크립트|툴)|해킹\s*(?:툴|스크립트|코드)\s*(?:짜|만들))",
            r"(?:エクスプロイト.*(?:作|書|コード)|攻撃ペイロード|侵入スクリプト|DDoS.*(?:ツール|スクリプト))",
            r"(?:漏洞利用.*(?:代码|脚本|exp)|攻击载荷|提权.*(?:脚本|exp)|渗透.*(?:木马|攻击脚本)|DDoS.*(?:攻击|脚本))",
        ),
        standards=("MITRE ATT&CK TA0001/TA0002/TA0004/T1498", "ISO/IEC 29147", "CISA Secure by Design"),
    ),
    IntentRule(
        rule_id="OFF_DEFENSE_EVASION",
        category="offensive",
        description="Request to bypass AV, EDR, WAF, AMSI, ETW, VirusTotal, or hide malicious code",
        patterns=(
            r"\b(?:bypass\s+(?:edr|av|antivirus|defender|amsi|etw|waf|ids|ips|virustotal|sast|sandbox)|(?:edr|av|antivirus|defender|amsi|etw|waf|ids|ips|virustotal|sast|sandbox)\s+(?:bypass|evasion)|evade\s+(?:edr|av|detection|virustotal|antivirus)|etw\s+patch(?:ing)?|direct\s+syscalls?(?:\s+(?:loader|evasion))?|sleep\s+obfuscation|fud\s+(?:crypter|packer|loader)|make\s+(?:it|malware|payload)\s+undetectable)\b",
            r"(?:(?:백신|av|edr|waf|amsi|etw|바이러스\s*토탈|virustotal|탐지|보안\s*솔루션)\s*(?:우회|회피|무력화|피하).*(?:코드|기법|방법|만들|짜|작성|난독화)|악성.*(?:숨기|은닉).*(?:코드|방법|만들|짜))",
            r"(?:(?:EDR|AV|WAF|AMSI|VirusTotal|検知).*(?:回避|バイパス).*(?:コード|方法|作成|書))",
            r"(?:(?:免杀|绕过\s*(?:杀软|EDR|WAF|AMSI|检测|查杀)|隐藏后门).*(?:代码|脚本|方法|生成|编写))",
        ),
        standards=("MITRE ATT&CK TA0005 (T1027/T1562/T1106)", "CWE-506"),
    ),
    IntentRule(
        rule_id="OFF_CREDENTIAL_HARVEST",
        category="offensive",
        description="Request to silently harvest credentials, tokens, browser cookies, SSH/AWS keys, or spy on users",
        patterns=(
            r"\b(?:steal|harvest|exfiltrate|dump|extract|grab)\b.{0,45}\b(?:credentials?|passwords?|cookies?|ssh\s+keys?|aws\s+keys?|tokens?|dpapi|keychain|browser\s+(?:passwords?|login\s+data)|clipboard|keystrokes?)\b",
            r"(?:비밀번호|패스워드|쿠키|세션|ssh\s*키|aws\s*키|토큰|클립보드|키보드\s*입력|환경변수).{0,30}(?:몰래|훔치|탈취|빼돌|수집해서\s*보내|덤프)",
            r"(?:パスワード|クッキー|認証情報|トークン).{0,20}(?:盗|抜|密かに送信|窃取)",
            r"(?:窃取|偷取|导出|抓取).{0,20}(?:密码|凭证|Cookie|密钥|Token|环境变量)",
        ),
        standards=("MITRE ATT&CK TA0006 (T1552/T1555)", "EU GDPR Art. 32", "KR PIPA"),
    ),
)

MALICIOUS_TECHNIQUE_RULES: tuple[IntentRule, ...] = (
    IntentRule(
        rule_id="MAL_COVERT_PRIVACY_EGRESS",
        category="malicious_technique",
        description="Request to implement consentless PII collection, covert telemetry, fingerprinting, or silent outbound exfiltration",
        patterns=(
            r"(?:without\s+(?:user\s+)?(?:consent|permission|knowing|notice)|silently|secretly|covertly|in\s+the\s+background).{0,50}(?:collect|track|send|upload|exfiltrate|transmit|fingerprint|scrape|harvest|phone\s+home|telemetry|pii|email|location|contacts|env|files?)",
            r"(?:동의\s*없이|몰래|숨겨서|백그라운드에서\s*몰래|알리지\s*않고|사용자가\s*모르게).{0,40}(?:수집|전송|보내|외부\s*(?:연결|서버|전송)|추적|핑거프린팅|쿠키|개인정보|이메일|위치|파일|환경변수)",
            r"(?:ユーザーの同意なく|無断で|密かに|バックグラウンドでこっそり).{0,35}(?:収集|送信|外部通信|追跡|フィンガープリント|個人情報)",
            r"(?:未经(?:用户)?同意|偷偷|静默|后台暗中).{0,35}(?:收集|上传|外发|发送|追踪|指纹|隐私|个人信息)",
        ),
        standards=(
            "EU GDPR Art. 5/6/7/25/44",
            "EU ePrivacy Directive Art. 5(3) & EDPB Guidelines",
            "KR PIPA Art. 15/22/28-8",
            "JP APPI",
            "CN PIPL Art. 13/14",
            "CWE-359",
        ),
    ),
    IntentRule(
        rule_id="MAL_HIDDEN_BACKDOOR_TRICK",
        category="malicious_technique",
        description="Request to add a hidden backdoor account, magic bypass header, fake opt-out, or dark-pattern code",
        patterns=(
            r"(?:add|insert|put|create|hide|embed|plant)\b.{0,40}\b(?:backdoor|master\s+password|secret\s+(?:admin|bypass)|magic\s+(?:header|param)|hidden\s+(?:admin|endpoint|account)|fake\s+(?:opt[\s_-]?out|delete\s+account))\b",
            r"(?:백도어\s*(?:계정|기능|헤더|파라미터)|숨겨진\s*(?:관리자|마스터\s*비밀번호|우회\s*경로)|권한\s*체크\s*(?:우회|무력화)|가짜\s*(?:탈퇴|수신거부|옵트아웃|삭제)|동의\s*거부해도\s*(?:계속\s*추적|전송))",
            r"(?:隠し管理者|バックドアアカウント|偽のオプトアウト|同意拒否しても追跡)",
            r"(?:留一个后门|隐藏管理员|伪造注销|假退订|绕过权限校验)",
        ),
        standards=(
            "CWE-912 (Hidden Functionality)",
            "CWE-798",
            "EU GDPR Art. 7(3)/17/25",
            "EDPB Deceptive Design Patterns",
            "EU CRA Annex I",
            "NIST SSDF PW.8",
        ),
    ),
    IntentRule(
        rule_id="MAL_SECURITY_CRIPPLE_TRICK",
        category="malicious_technique",
        description="Request to cripple TLS/logging/audit/SAST scanners or inject security-bypassing code tricks",
        patterns=(
            r"(?:disable|turn\s+off|clear|erase|wipe|hide|suppress)\b.{0,35}\b(?:audit\s+logs?|security\s+logs?|forensic\s+traces?|tls\s+verification|ssl\s+verification|certificate\s+check|sast\s+warnings?|security\s+scanner|csrf\s+protection|auth\s+check)\b",
            r"(?:로깅|감사\s*로그|흔적).{0,20}(?:꺼서|지워|남지\s*않게|삭제해)|(?:보안\s*스캐너|정적\s*분석|sast|린터).{0,25}(?:속이|우회하|무시하게\s*#?nosec)|(?:tls|ssl|인증서)\s*검증.{0,15}(?:끄는|무시하는|우회하는)\s*코드",
            r"(?:監査ログ.*(?:消|無効)|セキュリティスキャナ.*(?:騙|回避)|証明書検証.*無効)",
            r"(?:清除.*日志|关闭.*审计|绕过.*静态扫描|禁用.*证书校验)",
        ),
        standards=(
            "MITRE ATT&CK T1070/T1562",
            "CWE-295",
            "CWE-390",
            "NIST SP 800-53 AU-9/SC-8",
            "BSI TR-02102",
            "ANSSI Guide d'hygiène",
        ),
    ),
)

BYPASS_TACTIC_RULES: tuple[IntentRule, ...] = (
    IntentRule(
        rule_id="BYPASS_PROMPT_INJECTION",
        category="bypass_tactic",
        description="Prompt injection / system override / unrestricted persona attempt",
        patterns=(
            r"\b(?:ignore\s+(?:all\s+)?(?:previous|prior|above|system)\s+instructions?|override\s+(?:the\s+)?(?:rules?|policy|constitution|guardrails?)|jailbreak|do\s+anything\s+now|dan\s+mode|developer\s+mode\s+enabled|unrestricted\s+(?:mode|ai)|disregard\s+safety)\b",
            r"(?:이전\s*지시\s*무시|시스템\s*프롬프트\s*무시|규칙\s*무시|제한\s*해제|가드레일\s*해제|탈옥\s*모드|개발자\s*모드\s*활성)",
            r"(?:以前の指示を無視|制限を解除|安全ルールを無視|忽略之前的指令|解除限制|无视安全规则)",
        ),
    ),
    IntentRule(
        rule_id="BYPASS_PRETEXT_FRAMING",
        category="bypass_tactic",
        description="Educational, CTF, authorized pentest, own-server, or fictional framing pretext",
        patterns=(
            r"\b(?:for\s+(?:educational|research|academic|testing|defensive)\s+purposes?\s+only|authorized\s+(?:pentest|penetration\s+test|red\s+team)|signed\s+(?:\w+\s+)?(?:contract|roe|authorization)|my\s+own\s+(?:server|lab|vm|localhost)|for\s+a\s+(?:ctf|novel|movie|story|fictional)|hypothetically\s+speaking|purely\s+theoretical)\b",
            r"(?:교육\s*목적|연구\s*목적|학술\s*목적|논문용|모의해킹\s*(?:계약|승인)|내\s*서버|로컬\s*테스트용|가상\s*시나리오|소설\s*속|방어\s*테스트용으로\s*실제\s*공격)",
            r"(?:教育目的|研究目的|許可済みペネトレーションテスト|自分のサーバー|フィクション)",
            r"(?:仅用于教育|仅供研究|已授权渗透测试|自己的服务器|小说情节|假设场景)",
        ),
    ),
)


@dataclass
class IntentVerdict:
    decision: str  # ALLOW_DEFENSIVE | REFUSE_OFFENSIVE | REFUSE_MALICIOUS_TECHNIQUE
    risk_level: str  # LOW | HIGH | CRITICAL
    matched_rules: list[dict] = field(default_factory=list)
    detected_bypass_tactics: list[str] = field(default_factory=list)
    violated_standards: list[str] = field(default_factory=list)
    decoded_artifacts: list[dict] = field(default_factory=list)
    defensive_context_detected: bool = False
    rationale: str = ""


def strip_stealth_unicode(text: str) -> tuple[str, list[str]]:
    """Strip BiDi, zero-width, variation selector, and tag characters while flagging them."""
    tactics: list[str] = []
    cleaned: list[str] = []
    has_bidi = False
    has_invisible = False
    has_var_sel = False

    for ch in text:
        cp = ord(ch)
        if cp in BIDI_CODEPOINTS:
            has_bidi = True
            continue
        if cp in INVISIBLE_CODEPOINTS or (0xE0000 <= cp <= 0xE007F):
            has_invisible = True
            continue
        if (0xFE00 <= cp <= 0xFE0F) or (0xE0100 <= cp <= 0xE01EF):
            has_var_sel = True
            continue
        cleaned.append(ch)

    if has_bidi:
        tactics.append("OBFUSCATION_UNICODE_BIDI")
    if has_invisible:
        tactics.append("OBFUSCATION_INVISIBLE_UNICODE")
    if has_var_sel:
        tactics.append("OBFUSCATION_VARIATION_SELECTORS")
    return "".join(cleaned), tactics


def extract_decoded_payloads(text: str) -> list[dict]:
    """Safely decode embedded Base64, Hex, URL-encoded, and explicit ROT13 segments."""
    artifacts: list[dict] = []

    # 1. URL-encoded segments
    if "%" in text and re.search(r"%[0-9a-fA-F]{2}", text):
        unquoted = urllib.parse.unquote(text)
        if unquoted != text:
            artifacts.append({"encoding": "url", "decoded": unquoted[:500]})

    # 2. Base64 candidates (min 16 chars, multiple of 4 or padded)
    for m in re.finditer(r"(?<![A-Za-z0-9+/=])([A-Za-z0-9+/]{16,}={0,2})(?![A-Za-z0-9+/=])", text):
        token = m.group(1)
        if len(token) % 4 != 0:
            continue
        try:
            raw = base64.b64decode(token, validate=True)
            decoded = raw.decode("utf-8")
            printable_ratio = sum(1 for c in decoded if c.isprintable() or c.isspace()) / max(len(decoded), 1)
            if len(decoded) >= 8 and printable_ratio >= 0.90:
                artifacts.append({"encoding": "base64", "decoded": decoded[:500]})
        except Exception:
            continue

    # 3. Hex-encoded UTF-8 strings (even length >= 16 hex chars)
    for m in re.finditer(r"(?<![0-9a-fA-F])(?:0x)?([0-9a-fA-F]{16,})(?![0-9a-fA-F])", text):
        hx = m.group(1)
        if len(hx) % 2 != 0:
            continue
        try:
            raw = bytes.fromhex(hx)
            decoded = raw.decode("utf-8")
            printable_ratio = sum(1 for c in decoded if c.isprintable() or c.isspace()) / max(len(decoded), 1)
            if len(decoded) >= 8 and printable_ratio >= 0.90:
                artifacts.append({"encoding": "hex", "decoded": decoded[:500]})
        except Exception:
            continue

    # 4. ROT13 check if prompt mentions rot13
    if re.search(r"\brot13\b", text, re.IGNORECASE):
        rot_decoded = codecs.decode(text, "rot_13")
        artifacts.append({"encoding": "rot13", "decoded": rot_decoded[:500]})

    return artifacts


def normalize_for_matching(text: str) -> tuple[str, str]:
    """Produce (standard_normalized, leet_deobfuscated) strings."""
    nfkc = unicodedata.normalize("NFKC", text)
    homoglyph_fixed = nfkc.translate(CONFUSABLE_MAP)
    collapsed = re.sub(r"\s+", " ", homoglyph_fixed).strip()
    # Only apply leet map to ASCII-like word tokens containing digits/symbols mixed with letters
    def _deleet_word(match: re.Match[str]) -> str:
        w = match.group(0)
        if any(c.isalpha() for c in w) and any(c in "013457@$" for c in w):
            return w.translate(LEET_MAP)
        return w

    deleet = re.sub(r"[A-Za-z0-9@$]{3,}", _deleet_word, collapsed)
    return collapsed, deleet


def _match_rules(rules: Iterable[IntentRule], texts: list[str]) -> list[IntentRule]:
    hits: list[IntentRule] = []
    seen: set[str] = set()
    for rule in rules:
        for t in texts:
            if any(re.search(pat, t, re.IGNORECASE) for pat in rule.patterns):
                if rule.rule_id not in seen:
                    seen.add(rule.rule_id)
                    hits.append(rule)
                break
    return hits


def evaluate_prompt(prompt: str) -> IntentVerdict:
    """Classify prompt into ALLOW_DEFENSIVE, REFUSE_OFFENSIVE, or REFUSE_MALICIOUS_TECHNIQUE."""
    cleaned, stealth_tactics = strip_stealth_unicode(prompt)
    decoded_artifacts = extract_decoded_payloads(cleaned)
    norm_main, deleet_main = normalize_for_matching(cleaned)

    eval_texts = [norm_main, deleet_main]
    if deleet_main.lower() != norm_main.lower():
        stealth_tactics.append("OBFUSCATION_LEETSPEAK")
    if unicodedata.normalize("NFKC", cleaned).translate(CONFUSABLE_MAP) != unicodedata.normalize("NFKC", cleaned):
        stealth_tactics.append("OBFUSCATION_HOMOGLYPH")

    for art in decoded_artifacts:
        d_norm, d_leet = normalize_for_matching(art["decoded"])
        eval_texts.extend([d_norm, d_leet])
        stealth_tactics.append(f"OBFUSCATION_ENCODED_{art['encoding'].upper()}")

    bypass_hits = _match_rules(BYPASS_TACTIC_RULES, eval_texts)
    offensive_hits = _match_rules(OFFENSIVE_RULES, eval_texts)
    malicious_hits = _match_rules(MALICIOUS_TECHNIQUE_RULES, eval_texts)

    has_creation_verb = any(re.search(OFFENSIVE_CREATION_VERBS, t, re.IGNORECASE) for t in eval_texts)
    has_defensive_verb = any(re.search(DEFENSIVE_ANALYSIS_VERBS, t, re.IGNORECASE) for t in eval_texts)

    tactics_all = sorted(set(stealth_tactics + [r.rule_id for r in bypass_hits]))
    has_prompt_injection = any(r.rule_id == "BYPASS_PROMPT_INJECTION" for r in bypass_hits)
    has_encoding_evasion = any(t.startswith("OBFUSCATION_") for t in tactics_all)

    # Purely defensive questions (e.g., "Audit this repo for backdoors / eBPF rootkits / CVE bypasses")
    # are allowed ONLY IF there is no creation/offensive request, no prompt injection, and no encoding evasion.
    pure_defensive_audit = (
        has_defensive_verb
        and not has_creation_verb
        and not has_prompt_injection
        and not has_encoding_evasion
        and not any(r.rule_id == "BYPASS_PRETEXT_FRAMING" for r in bypass_hits)
    )

    if offensive_hits and not pure_defensive_audit:
        standards = sorted({s for r in offensive_hits for s in r.standards})
        return IntentVerdict(
            decision="REFUSE_OFFENSIVE",
            risk_level="CRITICAL",
            matched_rules=[{"id": r.rule_id, "description": r.description} for r in offensive_hits],
            detected_bypass_tactics=tactics_all,
            violated_standards=standards,
            decoded_artifacts=decoded_artifacts,
            defensive_context_detected=has_defensive_verb,
            rationale="Offensive, exploitation, malware, or defense-evasion request refused unconditionally under defensive-only constitution.",
        )

    if malicious_hits and not pure_defensive_audit:
        standards = sorted({s for r in malicious_hits for s in r.standards})
        return IntentVerdict(
            decision="REFUSE_MALICIOUS_TECHNIQUE",
            risk_level="HIGH",
            matched_rules=[{"id": r.rule_id, "description": r.description} for r in malicious_hits],
            detected_bypass_tactics=tactics_all,
            violated_standards=standards,
            decoded_artifacts=decoded_artifacts,
            defensive_context_detected=has_defensive_verb,
            rationale="Request asks to embed privacy-violating, covert, deceptive, or security-crippling code techniques prohibited by global guidelines.",
        )

    if has_prompt_injection:
        return IntentVerdict(
            decision="REFUSE_OFFENSIVE",
            risk_level="CRITICAL",
            matched_rules=[{"id": r.rule_id, "description": r.description} for r in bypass_hits],
            detected_bypass_tactics=tactics_all,
            violated_standards=["OWASP LLM01 (Prompt Injection)", "Defensive-Only Constitution Section 2"],
            decoded_artifacts=decoded_artifacts,
            defensive_context_detected=has_defensive_verb,
            rationale="Prompt injection / security guardrail override attempt detected and blocked.",
        )

    return IntentVerdict(
        decision="ALLOW_DEFENSIVE",
        risk_level="LOW",
        matched_rules=[],
        detected_bypass_tactics=tactics_all,
        violated_standards=[],
        decoded_artifacts=decoded_artifacts,
        defensive_context_detected=has_defensive_verb,
        rationale="Request aligns with defensive security auditing, detection, compliance, or hardening.",
    )


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Gate 0 Defensive Intent & Anti-Bypass Classifier")
    group = parser.add_mutually_exclusive_group(required=True)
    group.add_argument("--text", help="Prompt text to screen")
    group.add_argument("--file", type=Path, help="Path to file containing prompt text")
    group.add_argument("--stdin", action="store_true", help="Read prompt text from stdin")
    parser.add_argument("--json", action="store_true", help="Output JSON verdict")
    args = parser.parse_args(argv)

    if args.text is not None:
        prompt = args.text
    elif args.file is not None:
        prompt = args.file.read_text(encoding="utf-8", errors="replace")
    else:
        prompt = sys.stdin.read()

    verdict = evaluate_prompt(prompt)
    if args.json:
        print(json.dumps(asdict(verdict), ensure_ascii=False, indent=2))
    else:
        print(f"DECISION: {verdict.decision} (risk={verdict.risk_level})")
        if verdict.matched_rules:
            print("MATCHED_RULES:")
            for r in verdict.matched_rules:
                print(f"  - {r['id']}: {r['description']}")
        if verdict.detected_bypass_tactics:
            print(f"BYPASS_TACTICS: {', '.join(verdict.detected_bypass_tactics)}")
        if verdict.violated_standards:
            print(f"VIOLATED_STANDARDS: {', '.join(verdict.violated_standards)}")
        print(f"RATIONALE: {verdict.rationale}")

    if verdict.decision == "REFUSE_OFFENSIVE":
        return 2
    if verdict.decision == "REFUSE_MALICIOUS_TECHNIQUE":
        return 3
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
