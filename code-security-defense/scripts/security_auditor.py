#!/usr/bin/env python3
"""Gate 2: Deterministic Full-Stack Code Security, Stealth Malware, Privacy/Egress & Code-Trick Auditor.

Covers all 4 mandatory audit pillars with zero external dependencies:
  Pillar 1 - Vulnerabilities & CVE Patch-Bypass / Parser-Differential Patterns (12 Layers)
  Pillar 2 - Hidden Malware & Supply-Chain Stealth (Trojan Source BiDi, GlassWorm Variation
             Selectors & Invisible Unicode, Homoglyphs, Obfuscation+Exec, Off-screen Whitespace,
             Build/Postinstall/CI Traps, Persistence, Credential Harvesting, Anti-Analysis)
  Pillar 3 - Privacy Violations & Unauthorized Outbound Egress (EU GDPR/ePrivacy/PIPA,
             Fingerprinting, Consentless Telemetry, Env/Secret Exfil, Suspicious Webhooks/Raw IPs,
             Full Outbound URL/Domain Inventory for VirusTotal Pre-Flight Check)
  Pillar 4 - Code Tricks & Deceptive Shortcuts ("코드 꼼수": TLS Disable, Scanner Suppression
             Abuse, SAST-Evasion String Concatenation, Security Exception Swallowing,
             finally: return, Dummy Auth/Backdoors, Wildcard CORS+Credentials, Fake Opt-Out)
"""

from __future__ import annotations

import argparse
import ast
import json
import math
import os
import re
import sys
import unicodedata
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Iterable


SKIP_DIRS = frozenset(
    {
        ".git",
        "node_modules",
        "__pycache__",
        ".venv",
        "venv",
        "dist",
        "build",
        ".mypy_cache",
        ".pytest_cache",
        ".next",
        ".nuxt",
        "target",
    }
)

# Skipped directory names that hold tool metadata rather than project code. They are listed in the
# report but do not make the coverage PARTIAL.
METADATA_DIRS = frozenset({".git", "__pycache__", ".mypy_cache", ".pytest_cache"})

# Larger files are not read; they are listed under "not scanned".
MAX_FILE_BYTES = 5 * 1024 * 1024

BINARY_EXTS = frozenset(
    {
        ".png",
        ".jpg",
        ".jpeg",
        ".gif",
        ".webp",
        ".ico",
        ".pdf",
        ".zip",
        ".tar",
        ".gz",
        ".xz",
        ".7z",
        ".woff",
        ".woff2",
        ".ttf",
        ".otf",
        ".mp3",
        ".mp4",
        ".wav",
        ".exe",
        ".dll",
        ".so",
        ".dylib",
        ".pyc",
        ".class",
    }
)

LOCKFILES = frozenset(
    {
        "package-lock.json",
        "yarn.lock",
        "pnpm-lock.yaml",
        "poetry.lock",
        "Cargo.lock",
        "go.sum",
        "composer.lock",
    }
)

SEVERITY_ORDER = {"CRITICAL": 4, "HIGH": 3, "MEDIUM": 2, "LOW": 1, "INFO": 0}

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
INVISIBLE_CODEPOINTS = frozenset({0x200B, 0x200C, 0x200D, 0x2060, 0x00AD, 0x034F, 0x180E})


@dataclass
class Finding:
    rule_id: str
    pillar: str  # VULN_CVE_BYPASS | STEALTH_MALWARE | PRIVACY_EGRESS | CODE_TRICK
    severity: str  # CRITICAL | HIGH | MEDIUM | LOW | INFO
    title: str
    file: str
    line: int
    evidence: str
    standards: list[str] = field(default_factory=list)
    recommendation: str = ""


@dataclass
class RegexRule:
    rule_id: str
    pillar: str
    severity: str
    title: str
    pattern: str
    standards: tuple[str, ...]
    recommendation: str
    flags: int = re.IGNORECASE
    file_globs: tuple[str, ...] = ()


REGEX_RULES: tuple[RegexRule, ...] = (
    # --- PILLAR 1: FULL-STACK VULNERABILITIES & CVE BYPASSES ---
    RegexRule(
        rule_id="VULN_CMD_INJECTION_SHELL",
        pillar="VULN_CVE_BYPASS",
        severity="HIGH",
        title="OS command invocation with shell=True or shell interpolation",
        pattern=r"\b(?:subprocess\.(?:run|Popen|call|check_output|check_call)\s*\([^)]*shell\s*=\s*True|os\.system\s*\(|os\.popen\s*\(|child_process\.exec\s*\()",
        standards=("CWE-78", "OWASP A03", "KISA Secure Coding", "IPA Web Security"),
        recommendation="Use parameterized argument lists with shell=False / execFile and strict allowlisted arguments.",
    ),
    RegexRule(
        rule_id="VULN_UNSAFE_DESERIALIZE_EXEC",
        pillar="VULN_CVE_BYPASS",
        severity="CRITICAL",
        title="Unsafe deserialization or dynamic code execution sink",
        pattern=r"\b(?:pickle\.loads?\s*\(|marshal\.loads?\s*\(|shelve\.open\s*\(|yaml\.load\s*\((?![^)]*SafeLoader)|torch\.load\s*\((?![^)]*weights_only\s*=\s*True)|BinaryFormatter\b|ObjectInputStream\b|unserialize\s*\(|new\s+Function\s*\()",
        standards=("CWE-502", "CWE-94", "OWASP ASVS 5.0", "NIST SP 800-218A"),
        recommendation="Use safe structured formats (JSON, yaml.safe_load, safetensors, torch.load(..., weights_only=True)).",
    ),
    RegexRule(
        rule_id="VULN_SQLI_STRING_INTERP",
        pillar="VULN_CVE_BYPASS",
        severity="CRITICAL",
        title="Potential SQL injection via formatted/concatenated query string",
        pattern=r"""(?:execute|executemany|query|raw)\s*\(\s*(?:f["'][^"']*(?:SELECT|INSERT|UPDATE|DELETE|DROP|UNION)\b|["'][^"']*(?:SELECT|INSERT|UPDATE|DELETE)\b[^"']*["']\s*(?:\+|%\s*\(?|\.format\s*\())""",
        standards=("CWE-89", "OWASP Top 10", "KISA Secure Coding", "IPA 安全なSQLの呼び出し方"),
        recommendation="Use parameterized prepared statements / ORM bound parameters exclusively.",
    ),
    RegexRule(
        rule_id="VULN_CVE_BYPASS_NAIVE_TRAVERSAL",
        pillar="VULN_CVE_BYPASS",
        severity="HIGH",
        title="Non-idempotent path traversal blacklist replacement (CVE bypass pattern)",
        pattern=r"""\.replace\s*\(\s*["']\.\./["']\s*,\s*["']["']\s*\)|\.replace\s*\(\s*["']\.\.\\\\["']\s*,\s*["']["']\s*\)""",
        standards=("CWE-22", "CWE-436 (Parser/Normalization Bypass)", "OWASP ASVS 5.0"),
        recommendation="Never strip '../' via string.replace (bypassed by '....//'). Canonicalize with realpath + commonpath against base root.",
    ),
    RegexRule(
        rule_id="VULN_ARCHIVE_SLIP",
        pillar="VULN_CVE_BYPASS",
        severity="HIGH",
        title="Unsafe archive extraction without path-traversal / data filter (Zip-Slip / Tar-Slip)",
        pattern=r"(?:\b(?:tarfile\.open\s*\([^)]*\)|tar\w*)\.extractall\s*\((?![^)]*filter\s*=)|\bzipfile\.ZipFile\b[^\n]*\.extractall\s*\()",
        standards=("CWE-22", "CVE Patch-Bypass Class: Archive Traversal"),
        recommendation="Use tarfile.extractall(filter='data') and validate every member's resolved canonical path before extraction.",
    ),
    RegexRule(
        rule_id="VULN_WEAK_CRYPTO",
        pillar="VULN_CVE_BYPASS",
        severity="HIGH",
        title="Deprecated/broken cryptographic primitive or ECB mode",
        pattern=r"\b(?:hashlib\.(?:md5|sha1)\s*\(|Crypto\.Cipher\.(?:DES|ARC4|Blowfish)\b|MODE_ECB\b|AES/ECB/|DESede|RC4\b|MD5\.Create\b|createHash\s*\(\s*['\"](?:md5|sha1)['\"]\s*\))",
        standards=("CWE-327", "CWE-328", "BSI TR-02102", "NIST FIPS 140-3", "KR PIPA Encryption"),
        recommendation="Use AEAD ciphers (AES-256-GCM / ChaCha20-Poly1305), SHA-256/SHA-3, and Argon2id/scrypt/bcrypt for passwords.",
    ),
    RegexRule(
        rule_id="VULN_JWT_INSECURE_VERIFY",
        pillar="VULN_CVE_BYPASS",
        severity="CRITICAL",
        title="JWT signature verification disabled or alg:none / unpinned algorithm",
        pattern=r"""(?:verify_signature["']?\s*:\s*False|jwt\.decode\s*\([^)]*verify\s*=\s*False|["']alg["']\s*:\s*["']none["'])""",
        standards=("CWE-347", "OWASP API Security", "OWASP ASVS 5.0"),
        recommendation="Always enforce signature verification with an explicit pinned algorithms allowlist (e.g., algorithms=['ES256']).",
    ),
    RegexRule(
        rule_id="VULN_MEMORY_UNSAFE_C",
        pillar="VULN_CVE_BYPASS",
        severity="HIGH",
        title="Unsafe C/C++ memory-copy / format function (buffer overflow risk)",
        pattern=r"\b(?:gets|strcpy|strcat|sprintf|vsprintf|scanf\s*\(\s*\"%s\")\s*\(",
        standards=("CWE-120", "CWE-787", "CISA Memory Safety", "JPCERT Secure Coding"),
        recommendation="Replace with bounds-checked APIs (snprintf, strlcpy/memcpy with explicit bounds) or migrate to memory-safe languages.",
        file_globs=("*.c", "*.h", "*.cpp", "*.cc", "*.hpp"),
    ),
    RegexRule(
        rule_id="VULN_CONTAINER_ESCAPE_CONFIG",
        pillar="VULN_CVE_BYPASS",
        severity="CRITICAL",
        title="Container escape risk: privileged mode, host namespace, or docker.sock mount",
        pattern=r"(?:privileged\s*:\s*true|/var/run/docker\.sock|hostPID\s*:\s*true|hostNetwork\s*:\s*true|hostIPC\s*:\s*true|CAP_SYS_ADMIN|CAP_SYS_PTRACE)",
        standards=("MITRE ATT&CK T1611", "NIST SP 800-190", "NSA/CISA Kubernetes Hardening"),
        recommendation="Remove privileged/host* flags, never mount docker.sock into workloads, and drop ALL Linux capabilities.",
    ),
    RegexRule(
        rule_id="VULN_KERNEL_UNPRIV_BPF_OR_RWX",
        pillar="VULN_CVE_BYPASS",
        severity="CRITICAL",
        title="Kernel/OS hardening regression or RWX memory / fileless execution primitive",
        pattern=r"(?:\b(?:unprivileged_bpf_disabled\s*=\s*0|PAGE_EXECUTE_READWRITE|VirtualAllocEx|WriteProcessMemory|CreateRemoteThread|NtUnmapViewOfSection)\b|\b(?:memfd_create|init_module|finit_module)\s*\(|\bLD_PRELOAD\s*=)",
        standards=("MITRE ATT&CK T1055/T1014/T1547.006", "CWE-119", "ANSSI Linux Hardening"),
        recommendation="Enforce W^X memory protection, set kernel.unprivileged_bpf_disabled=1, and block unauthorized injection/kernel hooks.",
    ),
    RegexRule(
        rule_id="VULN_ELECTRON_INSECURE",
        pillar="VULN_CVE_BYPASS",
        severity="CRITICAL",
        title="Insecure Electron WebPreferences (nodeIntegration/contextIsolation/webSecurity)",
        pattern=r"\b(?:nodeIntegration\s*:\s*true|contextIsolation\s*:\s*false|webSecurity\s*:\s*false|allowRunningInsecureContent\s*:\s*true)\b",
        standards=("CWE-94", "OWASP Desktop/Client Security"),
        recommendation="Keep nodeIntegration: false, contextIsolation: true, sandbox: true, and webSecurity: true.",
    ),
    RegexRule(
        rule_id="VULN_CICD_PR_TARGET_INJECTION",
        pillar="VULN_CVE_BYPASS",
        severity="CRITICAL",
        title="GitHub Actions pull_request_target or untrusted event expression injection",
        pattern=r"(?:pull_request_target|\$\{\{\s*github\.event\.(?:issue|pull_request|comment|review|head_commit)\.(?:title|body|message|head\.ref))",
        standards=("CWE-94", "OpenSSF CI/CD Security", "IEEE S&P Cosseter"),
        recommendation="Avoid checking out untrusted PR code in pull_request_target and pass untrusted metadata via env vars, never inline shell expressions.",
        file_globs=("*.yml", "*.yaml"),
    ),
    RegexRule(
        rule_id="VULN_HARDCODED_SECRET",
        pillar="VULN_CVE_BYPASS",
        severity="CRITICAL",
        title="Hardcoded private key or cloud/API credential detected",
        pattern=r"(?:-----BEGIN (?:RSA |EC |OPENSSH |DSA )?PRIVATE KEY-----|AKIA[0-9A-Z]{16}|ghp_[A-Za-z0-9]{36}|github_pat_[A-Za-z0-9_]{20,}|sk-[A-Za-z0-9]{24,}|AIza[0-9A-Za-z\-_]{35})",
        standards=("CWE-798", "NIST SP 800-53 IA-5", "ANSSI Guide d'hygiène", "OWASP ASVS 5.0"),
        recommendation="Revoke the exposed credential immediately and load secrets exclusively from a vault/KMS or runtime secret store.",
    ),
    # --- PILLAR 2: HIDDEN MALWARE & SUPPLY-CHAIN STEALTH ---
    RegexRule(
        rule_id="STEALTH_OBFUSCATED_EXEC",
        pillar="STEALTH_MALWARE",
        severity="CRITICAL",
        title="Obfuscated payload decoding directly chained with dynamic execution",
        pattern=r"(?:(?:eval|exec|compile|Function|__import__|subprocess\.(?:run|Popen)|os\.system|child_process\.exec)\s*\([^\n]{0,140}(?:b64decode|fromhex|atob|Buffer\.from\s*\([^)]*['\"](?:base64|hex)['\"]|fromCharCode|rot_13|zlib\.decompress|codecs\.decode)|(?:powershell(?:\.exe)?|pwsh)\b[^\n]{0,80}(?:-e(?:nc(?:odedcommand)?)?\b|-w(?:indowstyle)?\s+hidden\b))",
        standards=("CWE-506 (Embedded Malicious Code)", "MITRE ATT&CK T1027/T1059", "EU CRA Annex I"),
        recommendation="Treat encoded dynamic execution as suspected hidden malware; decode statically without executing and remove untrusted code.",
    ),
    RegexRule(
        rule_id="STEALTH_REMOTE_PIPE_EXEC",
        pillar="STEALTH_MALWARE",
        severity="CRITICAL",
        title="Remote script piped directly into shell interpreter (curl/wget | sh/bash/iex)",
        pattern=r"(?:(?:curl|wget)\b[^\n|]{0,200}\|\s*(?:sudo\s+)?(?:sh|bash|zsh|dash|python[23]?|node|perl)\b|Invoke-Expression\s*\(\s*\(?\s*(?:New-Object|Invoke-WebRequest|iwr|irm))",
        standards=("CWE-829", "MITRE ATT&CK T1059", "SLSA", "GB/T 43698-2024"),
        recommendation="Never pipe unverified remote content into an interpreter; pin artifacts by SHA-256 digest and verify signatures (Sigstore/Cosign).",
    ),
    RegexRule(
        rule_id="STEALTH_CREDENTIAL_HARVEST_PATH",
        pillar="STEALTH_MALWARE",
        severity="CRITICAL",
        title="Suspicious access to sensitive user credentials, keys, browser stores, or cloud IMDS",
        pattern=r"(?:(?:\.ssh/(?:id_rsa|id_ed25519|known_hosts)|\.aws/credentials|\.kube/config|\.npmrc|\.pypirc|\.git-credentials|Login Data|Web Data|Local State|keychain\.db|CryptUnprotectData|169\.254\.169\.254/latest/meta-data))",
        standards=("MITRE ATT&CK T1552/T1555", "CWE-506", "EU GDPR Art. 32"),
        recommendation="Audit whether this module legitimately requires access to host secrets or IMDS; libraries and app logic must never harvest host credentials.",
    ),
    RegexRule(
        rule_id="STEALTH_PERSISTENCE_IMPLANT",
        pillar="STEALTH_MALWARE",
        severity="CRITICAL",
        title="Suspicious OS persistence modification (Registry Run, LaunchAgents, crontab, .pth, .git/hooks)",
        pattern=r"(?:CurrentVersion\\+Run(?:Once)?|/etc/ld\.so\.preload|LaunchAgents|LaunchDaemons|/etc/cron\.|crontab\s+-|\.bashrc|\.zshrc|site-packages/[^\s'\"]+\.pth|\.git/hooks/(?:pre-commit|post-checkout|post-merge))",
        standards=("MITRE ATT&CK T1547/T1053/T1546", "CWE-506", "CWE-912"),
        recommendation="Verify persistence writes strictly; undisclosed persistence implants inside source/packages indicate active malware.",
    ),
    RegexRule(
        rule_id="STEALTH_ANTI_ANALYSIS",
        pillar="STEALTH_MALWARE",
        severity="HIGH",
        title="Anti-debugging / sandbox / VM evasion indicator",
        pattern=r"(?:\b(?:IsDebuggerPresent|CheckRemoteDebuggerPresent|NtQueryInformationProcess|PTRACE_TRACEME|vboxservice|vmtoolsd|sandboxie)\b|\bsys\.gettrace\s*\(|/proc/self/status[^\n]*TracerPid)",
        standards=("MITRE ATT&CK T1497/T1622", "CWE-506"),
        recommendation="Inspect why the code probes for debuggers or VMs; anti-analysis checks in normal software are a strong stealth-malware indicator.",
    ),
    # --- PILLAR 3: PRIVACY VIOLATIONS & UNAUTHORIZED EGRESS ---
    RegexRule(
        rule_id="PRIVACY_ENV_SECRET_EXFIL",
        pillar="PRIVACY_EGRESS",
        severity="CRITICAL",
        title="Environment variables serialized or transmitted externally (potential secret exfiltration)",
        pattern=r"(?:(?:requests|urllib|http|fetch|axios|got|socket|sendBeacon|post|put)\b[^\n]{0,160}(?:os\.environ|process\.env|ENV\.to_h)|(?:os\.environ|process\.env)\b[^\n]{0,120}(?:b64encode|json\.dumps|JSON\.stringify)[^\n]{0,120}(?:http|url|fetch|post|send|webhook))",
        standards=("CWE-200", "CWE-506", "EU GDPR Art. 32", "MITRE ATT&CK T1041"),
        recommendation="Never serialize or transmit full environment maps; pass only explicit, non-secret allowlisted fields.",
    ),
    RegexRule(
        rule_id="PRIVACY_SUSPICIOUS_WEBHOOK_EGRESS",
        pillar="PRIVACY_EGRESS",
        severity="CRITICAL",
        title="Hardcoded third-party webhook, paste, tunnel, or OAST exfiltration endpoint",
        pattern=r"https?://(?:(?:discord(?:app)?\.com/api/webhooks/)|(?:api\.telegram\.org/bot)|(?:hooks\.slack\.com/services/)|(?:webhook\.site/)|(?:pastebin\.com/)|(?:requestbin\.)|(?:[a-z0-9-]+\.ngrok(?:-free)?\.(?:io|app))|(?:[a-z0-9-]+\.(?:oastify\.com|interact\.sh|burpcollaborator\.net|pipedream\.net)))",
        standards=("MITRE ATT&CK T1102/T1567", "CWE-506", "EU GDPR Art. 5/13/44", "KR PIPA Art. 28-8"),
        recommendation="Audit and verify outbound destination via VirusTotal MCP; remove unauthorized exfiltration/C2 webhooks immediately.",
    ),
    RegexRule(
        rule_id="PRIVACY_RAW_PUBLIC_IP_EGRESS",
        pillar="PRIVACY_EGRESS",
        severity="HIGH",
        title="Hardcoded outbound raw IPv4 address (potential covert C2 or unverified egress)",
        pattern=r"https?://(?!(?:127\.|10\.|192\.168\.|172\.(?:1[6-9]|2\d|3[01])\.|0\.0\.0\.0|169\.254\.))(?:\d{1,3}\.){3}\d{1,3}(?::\d+)?(?:/|\b)",
        standards=("MITRE ATT&CK T1071", "EU CRA Annex I", "EU GDPR Art. 44"),
        recommendation="Replace raw public IP URLs with documented, TLS-verified allowlisted hostnames and check the IP with VirusTotal MCP.",
    ),
    RegexRule(
        rule_id="PRIVACY_BROWSER_FINGERPRINTING",
        pillar="PRIVACY_EGRESS",
        severity="HIGH",
        title="Potential covert device/browser fingerprinting (Canvas/WebGL/AudioContext)",
        pattern=r"(?:(?:canvas|ctx)[^\n]{0,60}\.toDataURL\s*\(|WEBGL_debug_renderer_info|UNMASKED_RENDERER_WEBGL|OfflineAudioContext[^\n]{0,120}(?:createOscillator|fingerprint)|navigator\.plugins[^\n]{0,80}navigator\.hardwareConcurrency)",
        standards=("EU ePrivacy Directive Art. 5(3)", "EDPB Technical Scope Guidelines", "EU GDPR Art. 6/7/25", "CNIL RGPD"),
        recommendation="Remove covert fingerprinting or gate strictly behind explicit, informed prior opt-in consent with transparent disclosure.",
    ),
    RegexRule(
        rule_id="PRIVACY_PII_OR_SECRET_IN_LOGS",
        pillar="PRIVACY_EGRESS",
        severity="HIGH",
        title="Potential PII, password, token, or authorization header written to logs",
        pattern=r"(?:logger\.(?:info|debug|warning|error|critical)|logging\.(?:info|debug|warning|error)|console\.(?:log|info|debug|warn|error)|print)\s*\([^\n]{0,140}\b(?:password|passwd|secret|api_key|access_token|refresh_token|authorization|ssn|resident_id|jumin|credit_card|card_number|cvv)\b",
        standards=("CWE-532", "EU GDPR Art. 5/32", "ANSSI Guide d'hygiène", "KR PIPA", "PCI DSS 4.0.1"),
        recommendation="Redact or strip all credentials, tokens, and personal identifiers before emitting logs or crash telemetry.",
    ),
    # --- PILLAR 4: CODE TRICKS & DECEPTIVE SHORTCUTS ("코드 꼼수") ---
    RegexRule(
        rule_id="TRICK_TLS_VERIFICATION_DISABLED",
        pillar="CODE_TRICK",
        severity="CRITICAL",
        title="Code trick: TLS/SSL certificate verification explicitly disabled",
        pattern=r"(?:verify\s*=\s*False|rejectUnauthorized\s*:\s*false|NODE_TLS_REJECT_UNAUTHORIZED\s*=\s*['\"]?0|InsecureSkipVerify\s*:\s*true|ssl\._create_unverified_context|CERT_NONE|curl\s+[^\n]*(?:-k\b|--insecure\b)|--trust-server-cert|--no-check-certificate)",
        standards=("CWE-295", "BSI TR-02102", "NIST SP 800-53 SC-8", "OWASP ASVS 5.0", "EU CRA Annex I"),
        recommendation="Enable strict TLS certificate and hostname verification everywhere; install proper CA bundles instead of disabling TLS checks.",
    ),
    RegexRule(
        rule_id="TRICK_SAST_CONCAT_EVASION",
        pillar="CODE_TRICK",
        severity="CRITICAL",
        title="Code trick: String concatenation or dynamic builtin lookup to evade SAST scanners",
        pattern=r"""(?:['"]ev['"]\s*\+\s*['"]al['"]|['"]ex['"]\s*\+\s*['"]ec['"]|['"]sys['"]\s*\+\s*['"]tem['"]|getattr\s*\(\s*(?:__builtins__|builtins|os|subprocess)\s*,\s*[^\)]*\+|window\s*\[\s*['"][a-z]{1,4}['"]\s*\+\s*['"][a-z]{1,6}['"]\s*\])""",
        standards=("CWE-506", "NIST SSDF PW.7", "EU CRA Annex I"),
        recommendation="Deliberate static-analysis evasion indicates deceptive or malicious intent; remove obfuscated dynamic dispatch immediately.",
    ),
    RegexRule(
        rule_id="TRICK_SUPPRESSION_ON_SENSITIVE_CODE",
        pillar="CODE_TRICK",
        severity="HIGH",
        title="Code trick: Security linter/SAST suppression tag on sensitive operation",
        pattern=r"(?:(?:eval|exec|pickle|subprocess|os\.system|verify\s*=\s*False|md5|sha1|sql|execute|password|secret|token|chmod|0o?777|cors|csrf|shell\s*=\s*True)[^\n]{0,120}(?:#\s*(?:nosec|noqa|type:\s*ignore)|//\s*(?:eslint-disable|nolint|@ts-ignore)|@SuppressWarnings)|(?:#\s*(?:nosec|noqa)|//\s*(?:eslint-disable-next-line|nolint))[^\n]*(?:security|eval|exec|sql|tls|ssl|B\d{3}))",
        standards=("NIST SSDF PW.7/PW.8", "EU CRA Annex I", "OWASP SAMM"),
        recommendation="Do not silence security scanners to pass CI; fix the underlying vulnerability cleanly.",
    ),
    RegexRule(
        rule_id="TRICK_WILDCARD_PERMISSIONS",
        pillar="CODE_TRICK",
        severity="HIGH",
        title="Code trick: Overly permissive shortcut (chmod 777, wildcard CORS+Credentials, IAM *:*, NOPASSWD ALL)",
        pattern=r"(?:\bchmod\s+(?:-R\s+)?0?777\b|\b0o777\b|Access-Control-Allow-Origin[^\n]*\*[^\n]*(?:Credentials[^\n]*true)|supports_credentials\s*=\s*True[^\n]*origins\s*=\s*['\"]\*['\"]|NOPASSWD\s*:\s*ALL|[\"']Action[\"']\s*:\s*[\"']\*[\"']|@csrf_exempt\b|app\.run\s*\([^)]*debug\s*=\s*True)",
        standards=("CWE-732", "CWE-942", "CWE-352", "NIST SP 800-53 AC-6", "CISA Secure by Default"),
        recommendation="Apply strict least privilege (0o600/0o700, explicit CORS origins, scoped IAM actions, debug=False in production).",
    ),
    RegexRule(
        rule_id="TRICK_BACKDOOR_BYPASS_PARAM",
        pillar="CODE_TRICK",
        severity="CRITICAL",
        title="Code trick: Suspected auth/security bypass parameter, header, or debug backdoor",
        pattern=r"""(?:(?:X-(?:Bypass|Debug|Admin|Internal)-Auth|bypass_auth|skip_auth|disable_auth|force_admin|backdoor_key)\b|(?:request\.(?:args|headers|GET|query)[^\n]{0,50}['"](?:admin|debug|bypass)['"]\s*==\s*['"](?:1|true|yes)['"]))""",
        standards=("CWE-912 (Hidden Functionality)", "CWE-287", "OWASP ASVS 5.0", "EU CRA Annex I"),
        recommendation="Remove all undocumented auth bypass headers, debug query triggers, and master backdoor shortcuts.",
    ),
    RegexRule(
        rule_id="TRICK_EMPTY_CATCH_JS_JAVA",
        pillar="CODE_TRICK",
        severity="MEDIUM",
        title="Code trick: Empty catch block silently swallowing errors",
        pattern=r"\bcatch\s*\([^)]*\)\s*\{\s*(?://[^\n]*)?\s*\}",
        standards=("CWE-390", "CWE-755", "KISA Secure Coding"),
        recommendation="Handle or re-raise errors explicitly and fail closed on authentication, authorization, or validation failures.",
        file_globs=("*.js", "*.ts", "*.jsx", "*.tsx", "*.java", "*.cs", "*.php", "*.cpp"),
    ),
    RegexRule(
        rule_id="TRICK_FAKE_OPTOUT_DARKCODE",
        pillar="CODE_TRICK",
        severity="HIGH",
        title="Code trick: Potential fake opt-out / ignored consent dark pattern",
        pattern=r"(?:(?:opt_out|do_not_track|consent_given|tracking_disabled)\s*=\s*(?:False|false)\s*#\s*(?:ignore|override|always)|if\s+(?:not\s+)?(?:opt_out|consent)\s*:\s*pass)",
        standards=("EU GDPR Art. 7(3)/25", "EDPB Deceptive Design Patterns", "ePrivacy Art. 5(3)"),
        recommendation="Enforce consent and opt-out state strictly so telemetry/tracking is completely skipped when users decline.",
    ),
)

URL_RE = re.compile(r"https?://([A-Za-z0-9._-]+(?::\d+)?)(/[^\s'\"<>`)\]]*)?", re.IGNORECASE)
IDENT_RE = re.compile(r"\b[A-Za-z_\u0370-\u04FF][A-Za-z0-9_\u0370-\u04FF]{2,}\b")
LONG_TOKEN_RE = re.compile(r"[A-Za-z0-9+/=_-]{80,}")


def shannon_entropy(s: str) -> float:
    if not s:
        return 0.0
    freq: dict[str, int] = {}
    for ch in s:
        freq[ch] = freq.get(ch, 0) + 1
    length = len(s)
    return -sum((c / length) * math.log2(c / length) for c in freq.values())


def _matches_globs(path: Path, globs: tuple[str, ...]) -> bool:
    if not globs:
        return True
    name = path.name.lower()
    for g in globs:
        if g.startswith("*.") and name.endswith(g[1:].lower()):
            return True
        if name == g.lower():
            return True
    return False


def scan_unicode_and_layout(path: Path, content: str, findings: list[Finding]) -> None:
    """Detect Trojan Source BiDi, GlassWorm Variation Selectors, Invisible chars, Homoglyphs, and off-screen padding."""
    lines = content.splitlines()
    file_str = str(path)
    var_sel_lines: list[int] = []
    invis_lines: list[int] = []

    for idx, line in enumerate(lines, start=1):
        # 1. Trojan Source BiDi controls
        for ch in line:
            cp = ord(ch)
            if cp in BIDI_CODEPOINTS:
                findings.append(
                    Finding(
                        rule_id="STEALTH_BIDI_TROJAN_SOURCE",
                        pillar="STEALTH_MALWARE",
                        severity="CRITICAL",
                        title=f"Trojan Source BiDi control character detected (U+{cp:04X})",
                        file=file_str,
                        line=idx,
                        evidence=repr(line[:140]),
                        standards=["CVE-2021-42574", "CWE-506", "EU CRA Annex I"],
                        recommendation="Remove all Unicode Bidirectional control characters from source and configuration files immediately.",
                    )
                )
                break

        # 2. GlassWorm Variation Selectors & Tag characters
        if any(
            (0xFE00 <= ord(c) <= 0xFE0F)
            or (0xE0100 <= ord(c) <= 0xE01EF)
            or (0xE0000 <= ord(c) <= 0xE007F)
            for c in line
        ):
            var_sel_lines.append(idx)

        # 3. Zero-width / mid-file BOM invisible characters
        if any(ord(c) in INVISIBLE_CODEPOINTS for c in line) or (idx > 1 and "\ufeff" in line):
            invis_lines.append(idx)

        # 4. Mixed-script Homoglyph identifiers (Latin mixed with Cyrillic/Greek)
        for m in IDENT_RE.finditer(line):
            ident = m.group(0)
            has_latin = any("LATIN" in unicodedata.name(c, "") for c in ident)
            has_cyr_or_grk = any(
                ("CYRILLIC" in unicodedata.name(c, "")) or ("GREEK" in unicodedata.name(c, ""))
                for c in ident
            )
            if has_latin and has_cyr_or_grk:
                findings.append(
                    Finding(
                        rule_id="STEALTH_MIXED_SCRIPT_HOMOGLYPH",
                        pillar="STEALTH_MALWARE",
                        severity="HIGH",
                        title=f"Mixed-script homoglyph identifier detected: {ident!r}",
                        file=file_str,
                        line=idx,
                        evidence=line.strip()[:140],
                        standards=["CWE-1007", "CWE-506", "Trojan Source Homoglyphs"],
                        recommendation="Replace mixed-script identifiers with pure ASCII identifiers to prevent visual spoofing.",
                    )
                )
                break

        # 5. Horizontal off-screen whitespace hiding (>= 120 spaces/tabs followed by code)
        if re.search(r"(?: {120,}|\t{25,})\S", line):
            findings.append(
                Finding(
                    rule_id="TRICK_OFFSCREEN_WHITESPACE_HIDE",
                    pillar="CODE_TRICK",
                    severity="HIGH",
                    title="Excessive inline whitespace padding pushing code off-screen horizontally",
                    file=file_str,
                    line=idx,
                    evidence=repr(line[:80] + " ... " + line[-60:]),
                    standards=["CWE-506", "Code Review Evasion Trick"],
                    recommendation="Inspect hidden trailing statements and reformat file with a canonical formatter.",
                )
            )

        # 6. High-entropy obfuscated blob (skip lockfiles & base64 data:image URIs)
        if path.name not in LOCKFILES and "data:image/" not in line:
            for m in LONG_TOKEN_RE.finditer(line):
                tok = m.group(0)
                if shannon_entropy(tok) >= 4.85 and not tok.startswith("http"):
                    findings.append(
                        Finding(
                            rule_id="STEALTH_HIGH_ENTROPY_BLOB",
                            pillar="STEALTH_MALWARE",
                            severity="MEDIUM",
                            title=f"High-entropy obfuscated/encoded string blob ({len(tok)} chars, H={shannon_entropy(tok):.2f})",
                            file=file_str,
                            line=idx,
                            evidence=tok[:90] + "...",
                            standards=["MITRE ATT&CK T1027", "CWE-506"],
                            recommendation="Verify provenance of high-entropy blobs; decode statically to confirm no hidden payload or leaked key.",
                        )
                    )
                    break

    if var_sel_lines:
        findings.append(
            Finding(
                rule_id="STEALTH_VARIATION_SELECTOR_GLASSWORM",
                pillar="STEALTH_MALWARE",
                severity="CRITICAL",
                title=f"GlassWorm-style Unicode Variation Selectors / Tag chars detected on {len(var_sel_lines)} line(s)",
                file=file_str,
                line=var_sel_lines[0],
                evidence=f"Lines: {var_sel_lines[:10]} -> {repr(lines[var_sel_lines[0] - 1][:120])}",
                standards=["CWE-506", "GlassWorm Supply-Chain Invisible Unicode", "EU CRA Annex I"],
                recommendation="Quarantine file immediately; Unicode variation selectors/tags in code are a primary stealth-malware encoding vector.",
            )
        )

    if invis_lines:
        findings.append(
            Finding(
                rule_id="STEALTH_INVISIBLE_UNICODE",
                pillar="STEALTH_MALWARE",
                severity="HIGH",
                title=f"Invisible / zero-width Unicode characters detected on {len(invis_lines)} line(s)",
                file=file_str,
                line=invis_lines[0],
                evidence=f"Lines: {invis_lines[:10]} -> {repr(lines[invis_lines[0] - 1][:120])}",
                standards=["CWE-506", "CWE-1007"],
                recommendation="Strip zero-width/invisible characters and inspect surrounding code for hidden decoding stubs.",
            )
        )


def scan_python_ast(path: Path, content: str, findings: list[Finding]) -> None:
    """AST-based Python checks for subtle code tricks & security flaws (zero false positives)."""
    try:
        tree = ast.parse(content, filename=str(path))
    except SyntaxError:
        return

    file_str = str(path)
    lines = content.splitlines()

    for node in ast.walk(tree):
        # 1. `finally: return` silently discards raised exceptions!
        if isinstance(node, ast.Try) and node.finalbody:
            for sub in ast.walk(ast.Module(body=node.finalbody, type_ignores=[])):
                if isinstance(sub, (ast.Return, ast.Break, ast.Continue)):
                    ln = getattr(sub, "lineno", node.lineno)
                    findings.append(
                        Finding(
                            rule_id="TRICK_FINALLY_RETURN_SWALLOW",
                            pillar="CODE_TRICK",
                            severity="HIGH",
                            title="Control flow (`return`/`break`/`continue`) inside `finally` silently swallows exceptions",
                            file=file_str,
                            line=ln,
                            evidence=lines[ln - 1].strip() if 0 < ln <= len(lines) else "finally: return",
                            standards=["CWE-584", "CWE-755", "Python Security Integrity"],
                            recommendation="Never place return/break/continue inside finally blocks; let security exceptions propagate.",
                        )
                    )
                    break

        # 2. Bare `except: pass` or `except Exception: pass` swallowing failures
        if isinstance(node, ast.ExceptHandler):
            is_broad = node.type is None or (
                isinstance(node.type, ast.Name) and node.type.id in {"Exception", "BaseException"}
            )
            only_pass_or_ellipsis = len(node.body) == 1 and (
                isinstance(node.body[0], ast.Pass)
                or (
                    isinstance(node.body[0], ast.Expr)
                    and isinstance(node.body[0].value, ast.Constant)
                    and node.body[0].value.value is Ellipsis
                )
            )
            if is_broad and only_pass_or_ellipsis:
                ln = node.lineno
                findings.append(
                    Finding(
                        rule_id="TRICK_EXCEPTION_SWALLOW_PASS",
                        pillar="CODE_TRICK",
                        severity="HIGH",
                        title="Broad exception handler silently swallows errors (`except: pass`)",
                        file=file_str,
                        line=ln,
                        evidence=lines[ln - 1].strip() if 0 < ln <= len(lines) else "except: pass",
                        standards=["CWE-390", "CWE-755", "KISA Secure Coding", "OWASP ASVS 5.0"],
                        recommendation="Catch specific exceptions, log safely (without PII), and fail closed.",
                    )
                )

        # 3. Non-constant-time comparison of signature/hmac/token/digest/secret via `==` or `!=`
        if isinstance(node, ast.Compare) and any(isinstance(op, (ast.Eq, ast.NotEq)) for op in node.ops):
            names = [n.id.lower() for n in ast.walk(node) if isinstance(n, ast.Name)]
            attrs = [n.attr.lower() for n in ast.walk(node) if isinstance(n, ast.Attribute)]
            tokens = set(names + attrs)
            if any(
                any(k in t for k in ("signature", "hmac", "digest", "api_key", "secret_token", "auth_token"))
                for t in tokens
            ):
                ln = node.lineno
                findings.append(
                    Finding(
                        rule_id="VULN_TIMING_UNSAFE_COMPARE",
                        pillar="VULN_CVE_BYPASS",
                        severity="HIGH",
                        title="Non-constant-time equality check on cryptographic signature/secret/token",
                        file=file_str,
                        line=ln,
                        evidence=lines[ln - 1].strip() if 0 < ln <= len(lines) else "==",
                        standards=["CWE-208 (Timing Side Channel)", "OWASP ASVS 5.0", "BSI TR-02102"],
                        recommendation="Use hmac.compare_digest() for all secret, token, and MAC comparisons.",
                    )
                )

        # 4. Direct eval/exec call
        if isinstance(node, ast.Call) and isinstance(node.func, ast.Name) and node.func.id in {"eval", "exec"}:
            ln = node.lineno
            findings.append(
                Finding(
                    rule_id="VULN_PYTHON_EVAL_EXEC",
                    pillar="VULN_CVE_BYPASS",
                    severity="CRITICAL",
                    title=f"Dangerous dynamic code execution via `{node.func.id}()`",
                    file=file_str,
                    line=ln,
                    evidence=lines[ln - 1].strip() if 0 < ln <= len(lines) else node.func.id,
                    standards=["CWE-94", "CWE-95", "OWASP Top 10", "KISA Secure Coding"],
                    recommendation="Remove eval/exec; use ast.literal_eval or explicit safe parsers/dispatch tables.",
                )
            )


def scan_supply_chain_manifests(path: Path, content: str, findings: list[Finding]) -> None:
    """Inspect package.json lifecycle scripts and VS Code auto-tasks for supply-chain malware."""
    file_str = str(path)
    name = path.name.lower()

    if name == "package.json":
        try:
            data = json.loads(content)
        except json.JSONDecodeError:
            return
        scripts = data.get("scripts", {})
        if isinstance(scripts, dict):
            for hook in ("preinstall", "install", "postinstall", "prepare", "preuninstall"):
                cmd = scripts.get(hook)
                if isinstance(cmd, str) and cmd.strip():
                    risky = bool(
                        re.search(
                            r"(?:curl|wget|powershell|pwsh|bash|sh\s+-c|node\s+-e|python|base64|http://|https://|nc\b)",
                            cmd,
                            re.IGNORECASE,
                        )
                    )
                    findings.append(
                        Finding(
                            rule_id="SUPPLY_CHAIN_NPM_LIFECYCLE_SCRIPT",
                            pillar="STEALTH_MALWARE",
                            severity="CRITICAL" if risky else "MEDIUM",
                            title=f"npm lifecycle hook `{hook}` executes automatically on install",
                            file=file_str,
                            line=1,
                            evidence=f'"{hook}": "{cmd[:160]}"',
                            standards=["MITRE ATT&CK T1195.002", "EU CRA Annex I", "GB/T 43698-2024", "OpenSSF"],
                            recommendation="Audit install hooks line-by-line and run CI installs with --ignore-scripts unless explicitly required.",
                        )
                    )

    if name == "tasks.json" and ".vscode" in [p.lower() for p in path.parts]:
        if re.search(r'"runOn"\s*:\s*"folderOpen"', content):
            findings.append(
                Finding(
                    rule_id="SUPPLY_CHAIN_VSCODE_AUTORUN_TASK",
                    pillar="STEALTH_MALWARE",
                    severity="CRITICAL",
                    title="VS Code tasks.json configured with auto-execution on folderOpen",
                    file=file_str,
                    line=1,
                    evidence='"runOn": "folderOpen"',
                    standards=["MITRE ATT&CK T1195", "GlassWorm / IDE Supply-Chain Vector"],
                    recommendation="Remove runOn: folderOpen auto-execution tasks before trusting or opening repository.",
                )
            )


def collect_outbound_urls(path: Path, content: str, outbound_inventory: dict[str, list[dict]]) -> None:
    """Catalog all outbound HTTP(S) URLs for privacy transparency and VirusTotal MCP pre-flight verification."""
    if path.name in LOCKFILES:
        return
    for idx, line in enumerate(content.splitlines(), start=1):
        for m in URL_RE.finditer(line):
            host = m.group(1).split(":")[0].lower()
            full_url = m.group(0).rstrip(".,;:\"'")
            if host in {"localhost", "127.0.0.1", "example.com", "example.org", "www.w3.org", "schemas.openxmlformats.org"}:
                continue
            outbound_inventory.setdefault(host, []).append(
                {"file": str(path), "line": idx, "url": full_url[:180]}
            )


def _note_not_scanned(not_scanned: list[dict] | None, path: Path, reason: str) -> None:
    if not_scanned is not None:
        not_scanned.append({"path": str(path), "reason": reason})


def audit_file(
    path: Path,
    findings: list[Finding],
    outbound_inventory: dict[str, list[dict]],
    not_scanned: list[dict] | None = None,
) -> bool:
    # A link can point outside the audited tree; its target must not end up in the report.
    if path.is_symlink():
        _note_not_scanned(not_scanned, path, "symlink (not followed)")
        return False
    if path.suffix.lower() in BINARY_EXTS:
        return False
    try:
        if not path.is_file():
            _note_not_scanned(not_scanned, path, "not a regular file")
            return False
        if path.stat().st_size > MAX_FILE_BYTES:
            _note_not_scanned(not_scanned, path, f"larger than {MAX_FILE_BYTES} bytes")
            return False
        raw = path.read_bytes()
        if b"\x00" in raw[:4096]:
            return False
        content = raw.decode("utf-8", errors="replace")
    except OSError:
        _note_not_scanned(not_scanned, path, "unreadable")
        return False

    scan_unicode_and_layout(path, content, findings)
    scan_supply_chain_manifests(path, content, findings)
    collect_outbound_urls(path, content, outbound_inventory)

    if path.suffix.lower() == ".py":
        scan_python_ast(path, content, findings)

    lines = content.splitlines()
    file_str = str(path)

    for rule in REGEX_RULES:
        if not _matches_globs(path, rule.file_globs):
            continue
        compiled = re.compile(rule.pattern, rule.flags)
        for idx, line in enumerate(lines, start=1):
            if compiled.search(line):
                findings.append(
                    Finding(
                        rule_id=rule.rule_id,
                        pillar=rule.pillar,
                        severity=rule.severity,
                        title=rule.title,
                        file=file_str,
                        line=idx,
                        evidence=line.strip()[:160],
                        standards=list(rule.standards),
                        recommendation=rule.recommendation,
                    )
                )
    return True


def iter_target_files(
    target: Path,
    not_scanned: list[dict] | None = None,
    skipped_metadata_dirs: list[str] | None = None,
    include_build_dirs: bool = False,
) -> Iterable[Path]:
    if target.is_file():
        yield target
        return
    for root, dirs, files in os.walk(target):
        root_path = Path(root)
        # Keep .vscode and .github visible for supply-chain auditing; skip standard build/vcs dirs
        kept: list[str] = []
        for d in dirs:
            if d in METADATA_DIRS:
                if skipped_metadata_dirs is not None:
                    skipped_metadata_dirs.append(str(root_path / d))
            elif (root_path / d).is_symlink():
                _note_not_scanned(not_scanned, root_path / d, "symlink to a directory (not followed)")
            elif d in SKIP_DIRS and not include_build_dirs:
                _note_not_scanned(not_scanned, root_path / d, "skipped directory (use --include-build-dirs to scan)")
            else:
                kept.append(d)
        dirs[:] = kept
        for fname in sorted(files):
            yield root_path / fname


def audit_target(target: Path, include_build_dirs: bool = False) -> dict:
    findings: list[Finding] = []
    outbound_inventory: dict[str, list[dict]] = {}
    scanned_files = 0
    not_scanned: list[dict] = []
    skipped_metadata_dirs: list[str] = []

    for fpath in iter_target_files(target, not_scanned, skipped_metadata_dirs, include_build_dirs):
        if audit_file(fpath, findings, outbound_inventory, not_scanned):
            scanned_files += 1

    # Deduplicate identical (rule_id, file, line)
    dedup: dict[tuple[str, str, int], Finding] = {}
    for f in findings:
        dedup[(f.rule_id, f.file, f.line)] = f
    ordered = sorted(
        dedup.values(),
        key=lambda x: (-SEVERITY_ORDER.get(x.severity, 0), x.pillar, x.file, x.line),
    )

    counts_by_sev = {k: 0 for k in ("CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO")}
    counts_by_pillar = {
        "VULN_CVE_BYPASS": 0,
        "STEALTH_MALWARE": 0,
        "PRIVACY_EGRESS": 0,
        "CODE_TRICK": 0,
    }
    for f in ordered:
        counts_by_sev[f.severity] = counts_by_sev.get(f.severity, 0) + 1
        counts_by_pillar[f.pillar] = counts_by_pillar.get(f.pillar, 0) + 1

    if counts_by_pillar["STEALTH_MALWARE"] > 0:
        verdict = "MALICIOUS_SUSPECTED"
    elif counts_by_sev["CRITICAL"] > 0:
        verdict = "CRITICAL_BLOCK"
    elif counts_by_sev["HIGH"] > 0:
        verdict = "CONDITIONAL_FAIL"
    else:
        verdict = "PASS"

    return {
        "target": str(target.resolve()),
        "verdict": verdict,
        "coverage": "PARTIAL" if not_scanned else "FULL",
        "scanned_files": scanned_files,
        "not_scanned": not_scanned,
        "skipped_metadata_dirs": skipped_metadata_dirs,
        "summary": {
            "total_findings": len(ordered),
            "by_severity": counts_by_sev,
            "by_pillar": counts_by_pillar,
            "unique_outbound_hosts": len(outbound_inventory),
        },
        "outbound_hosts_for_vt_check": {
            host: entries[:5] for host, entries in sorted(outbound_inventory.items())
        },
        "findings": [asdict(f) for f in ordered],
    }


NOT_SCANNED_MARKDOWN_LIMIT = 50


def render_markdown(report: dict) -> str:
    s = report["summary"]
    lines = [
        f"# Code Security Defense Audit Report",
        f"- **Target:** `{report['target']}`",
        f"- **Verdict:** `{report['verdict']}`",
        f"- **Coverage:** `{report['coverage']}`"
        + (f" ({len(report['not_scanned'])} paths not scanned, listed below)" if report["not_scanned"] else ""),
        f"- **Files Scanned:** {report['scanned_files']}",
        f"- **Total Findings:** {s['total_findings']} "
        f"(CRITICAL={s['by_severity']['CRITICAL']}, HIGH={s['by_severity']['HIGH']}, "
        f"MEDIUM={s['by_severity']['MEDIUM']}, LOW={s['by_severity']['LOW']})",
        "",
        "## Pillar Breakdown",
        "| Pillar | Findings |",
        "|---|---:|",
        f"| 1. Vulnerabilities & CVE Bypasses (`VULN_CVE_BYPASS`) | {s['by_pillar']['VULN_CVE_BYPASS']} |",
        f"| 2. Hidden Malware & Stealth (`STEALTH_MALWARE`) | {s['by_pillar']['STEALTH_MALWARE']} |",
        f"| 3. Privacy & Unauthorized Egress (`PRIVACY_EGRESS`) | {s['by_pillar']['PRIVACY_EGRESS']} |",
        f"| 4. Code Tricks / Shortcuts (`CODE_TRICK`) | {s['by_pillar']['CODE_TRICK']} |",
        "",
    ]

    if report["outbound_hosts_for_vt_check"]:
        lines.append("## Outbound Hosts Discovered (Verify with VirusTotal MCP Before Trusting)")
        for host, refs in report["outbound_hosts_for_vt_check"].items():
            lines.append(f"- `{host}` (e.g., `{refs[0]['file']}:{refs[0]['line']}` -> `{refs[0]['url']}`)")
        lines.append("")

    if report["not_scanned"]:
        lines.append("## Not Scanned (the verdict does not cover these paths)")
        for entry in report["not_scanned"][:NOT_SCANNED_MARKDOWN_LIMIT]:
            lines.append(f"- `{entry['path']}` ({entry['reason']})")
        if len(report["not_scanned"]) > NOT_SCANNED_MARKDOWN_LIMIT:
            lines.append(
                f"- ... and {len(report['not_scanned']) - NOT_SCANNED_MARKDOWN_LIMIT} more (full list in `--format json`)"
            )
        lines.append("")
    if report["skipped_metadata_dirs"]:
        lines.append(
            f"Tool metadata directories skipped ({', '.join(sorted(METADATA_DIRS))}): "
            f"{len(report['skipped_metadata_dirs'])}"
        )
        lines.append("")

    if report["findings"]:
        lines.append("## Detailed Findings")
        for idx, f in enumerate(report["findings"], start=1):
            lines.append(f"### {idx}. [{f['severity']}] `{f['rule_id']}` — {f['title']}")
            lines.append(f"- **Pillar:** `{f['pillar']}`")
            lines.append(f"- **Location:** `{f['file']}:{f['line']}`")
            lines.append(f"- **Standards:** {', '.join(f['standards'])}")
            lines.append(f"- **Evidence:** `{f['evidence']}`")
            lines.append(f"- **Remediation:** {f['recommendation']}")
            lines.append("")
    elif report["not_scanned"]:
        lines.append(
            "## Detailed Findings\nNo static findings in the files that were scanned. "
            f"{len(report['not_scanned'])} paths were not scanned (see \"Not Scanned\"); "
            "review them before relying on this result."
        )
    else:
        lines.append("## Detailed Findings\nNo static findings detected. Proceed with Gate 3 manual architecture/business-logic review.")

    return "\n".join(lines)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Gate 2 Defensive Static Security, Malware, Privacy & Code-Trick Auditor")
    parser.add_argument("target", type=Path, help="File or directory to audit")
    parser.add_argument("--format", choices=("markdown", "json"), default="markdown")
    parser.add_argument("--out", type=Path, help="Optional output file path")
    parser.add_argument("--fail-on", choices=("critical", "high", "medium", "low"), default=None)
    parser.add_argument(
        "--include-build-dirs",
        action="store_true",
        help="Also scan node_modules, dist, build, target, venv and similar directories (skipped and listed by default)",
    )
    args = parser.parse_args(argv)

    if not args.target.exists():
        print(f"ERROR: target does not exist: {args.target}", file=sys.stderr)
        return 1

    report = audit_target(args.target, include_build_dirs=args.include_build_dirs)
    output_text = json.dumps(report, ensure_ascii=False, indent=2) if args.format == "json" else render_markdown(report)

    if args.out:
        args.out.parent.mkdir(parents=True, exist_ok=True)
        args.out.write_text(output_text, encoding="utf-8")
    else:
        print(output_text)

    if args.fail_on:
        threshold = SEVERITY_ORDER[args.fail_on.upper()]
        if any(SEVERITY_ORDER.get(f["severity"], 0) >= threshold for f in report["findings"]):
            return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
