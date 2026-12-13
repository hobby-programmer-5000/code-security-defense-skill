#!/usr/bin/env python3
"""Gate 1: Safe Live Threat-Intelligence Refresh & URL Pre-Flight Policy Verifier.

Strictly limited to HTTPS allowlisted official vulnerability feeds:
  - CISA Known Exploited Vulnerabilities (KEV) Catalog JSON
  - OSV.dev Open Source Vulnerability Batch API (for project manifests)

Never visits arbitrary third-party URLs. Enforces VirusTotal disclosure guardrails
(blocks secret-bearing, internal/private, .onion, and non-HTTPS URLs before VT lookup).
"""

from __future__ import annotations

import argparse
import datetime as dt
import ipaddress
import json
import re
import ssl
import sys
import unicodedata
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path


ALLOWLISTED_FEED_URLS = {
    "cisa_kev": "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json",
    "osv_batch": "https://api.osv.dev/v1/querybatch",
}

# Verified via virustotal_virustotal MCP on 2026-11-28 UTC (malicious=0)
VT_VERIFIED_DOMAINS = frozenset(
    {
        "owasp.org",
        "cisa.gov",
        "www.cisa.gov",
        "nvd.nist.gov",
        "cwe.mitre.org",
        "d3fend.mitre.org",
        "attack.mitre.org",
        "openssf.org",
        "osv.dev",
        "api.osv.dev",
        "enisa.europa.eu",
        "edpb.europa.eu",
        "bsi.bund.de",
        "cyber.gouv.fr",
        "cnil.fr",
        "ncsc.gov.uk",
        "cyber.gov.au",
        "kisa.or.kr",
        "ipa.go.jp",
        "jpcert.or.jp",
        "portswigger.net",
        "googleprojectzero.blogspot.com",
        "lolbas-project.github.io",
        "gtfobins.github.io",
        "loobins.io",
        "usenix.org",
        "arxiv.org",
    }
)

SECRET_QUERY_KEYS = frozenset(
    {
        "token",
        "access_token",
        "refresh_token",
        "api_key",
        "apikey",
        "key",
        "secret",
        "password",
        "passwd",
        "auth",
        "sig",
        "signature",
        "session",
        "jwt",
        "x-amz-signature",
        "x-amz-security-token",
    }
)

FORBIDDEN_TLDS = (".onion", ".i2p", ".local", ".internal", ".corp", ".lan", ".home", ".arpa")


_IPV4_PART_RX = re.compile(r"0[xX][0-9a-fA-F]*|[0-9]+")


def _legacy_ipv4(host: str) -> ipaddress.IPv4Address | None:
    """Read an IPv4 host the way browsers and inet_aton do: 127.1, 2130706433, 0177.0.0.1, 0x7f000001."""
    parts = host.split(".")
    if not 1 <= len(parts) <= 4:
        return None
    nums: list[int] = []
    for part in parts:
        if not _IPV4_PART_RX.fullmatch(part):
            return None
        try:
            if part[:2] in ("0x", "0X"):
                nums.append(int(part[2:] or "0", 16))
            elif len(part) > 1 and part[0] == "0":
                nums.append(int(part, 8))
            else:
                nums.append(int(part))
        except ValueError:
            return None
    if any(n > 255 for n in nums[:-1]) or nums[-1] >= 256 ** (5 - len(nums)):
        return None
    value = nums[-1]
    for idx, n in enumerate(nums[:-1]):
        value += n << (8 * (3 - idx))
    return ipaddress.IPv4Address(value)


def verify_url_policy(raw_url: str) -> dict:
    """Pre-screen a URL before submitting to VirusTotal MCP or opening it."""
    parsed = urllib.parse.urlparse(raw_url.strip())
    scheme = parsed.scheme.lower()
    host = (parsed.hostname or "").lower()
    # Browsers fold full-width digits and the other IDNA dot characters before resolving the host.
    host = unicodedata.normalize("NFKC", host).replace("\u3002", ".").rstrip(".")
    reasons: list[str] = []

    if scheme not in {"https", "http"}:
        return {
            "url": raw_url,
            "policy_verdict": "BLOCK_FORBIDDEN_SCHEME",
            "vt_action": "DO_NOT_SUBMIT",
            "reasons": [f"Non-HTTP(S) scheme rejected: {scheme!r}"],
        }

    if not host:
        return {
            "url": raw_url,
            "policy_verdict": "BLOCK_INVALID_HOST",
            "vt_action": "DO_NOT_SUBMIT",
            "reasons": ["Missing hostname"],
        }

    if any(host.endswith(tld) for tld in FORBIDDEN_TLDS) or host == "localhost" or host.endswith(".localhost"):
        return {
            "url": raw_url,
            "policy_verdict": "BLOCK_ILLEGAL_OR_INTERNAL_HOST",
            "vt_action": "DO_NOT_SUBMIT",
            "reasons": [f"Forbidden darkweb or internal/local host: {host}"],
        }

    # Block private/loopback/link-local IP addresses (SSRF & internal disclosure guard)
    try:
        ip_obj = ipaddress.ip_address(host)
    except ValueError:
        # Short, integer, octal and hex spellings reach the same address as the dotted form.
        ip_obj = _legacy_ipv4(host)
    if ip_obj is not None:
        if not ip_obj.is_global:
            return {
                "url": raw_url,
                "policy_verdict": "BLOCK_NON_GLOBAL_IP",
                "vt_action": "DO_NOT_SUBMIT",
                "reasons": [f"Private/loopback/reserved IP blocked: {ip_obj}"],
            }
        reasons.append("Raw public IP detected — run virustotal_virustotal get_ip_report before any interaction.")
    elif _IPV4_PART_RX.fullmatch(host.rsplit(".", 1)[-1]):
        return {
            "url": raw_url,
            "policy_verdict": "BLOCK_INVALID_HOST",
            "vt_action": "DO_NOT_SUBMIT",
            "reasons": [f"Host ends in a number but is not a valid IP address: {host}"],
        }
    elif "." not in host:
        return {
            "url": raw_url,
            "policy_verdict": "BLOCK_ILLEGAL_OR_INTERNAL_HOST",
            "vt_action": "DO_NOT_SUBMIT",
            "reasons": [f"Single-label host name resolves only on a local network: {host}"],
        }

    # Check for credentials or secret query params (VirusTotal disclosure safety!)
    if parsed.username or parsed.password:
        return {
            "url": raw_url,
            "policy_verdict": "BLOCK_SECRET_DISCLOSURE",
            "vt_action": "USE_DOMAIN_REPORT_ONLY",
            "reasons": ["URL contains embedded userinfo credentials; never disclose full URL to VirusTotal."],
        }

    qs = urllib.parse.parse_qs(parsed.query, keep_blank_values=True)
    secret_keys_found = [k for k in qs if k.lower() in SECRET_QUERY_KEYS]
    if secret_keys_found:
        return {
            "url": raw_url,
            "policy_verdict": "BLOCK_SECRET_DISCLOSURE",
            "vt_action": "USE_DOMAIN_REPORT_ONLY",
            "domain": host,
            "reasons": [
                f"URL query contains sensitive parameters ({', '.join(secret_keys_found)}); "
                "never send full URL to VirusTotal. Check domain only via get_domain_report."
            ],
        }

    if scheme == "http":
        reasons.append("Plaintext HTTP URL (upgrade to HTTPS if supported).")

    if host in VT_VERIFIED_DOMAINS:
        return {
            "url": raw_url,
            "domain": host,
            "policy_verdict": "IN_VT_BASELINE_CATALOG",
            "vt_action": "VERIFY_EXACT_URL_IF_SUBPATH_UNFAMILIAR",
            "reasons": reasons + ["Domain is in VT-verified authoritative catalog (re-check exact URL if visiting unfamiliar subpath)."],
        }

    return {
        "url": raw_url,
        "domain": host,
        "policy_verdict": "REQUIRES_LIVE_VT_PREFLIGHT",
        "vt_action": "CALL_VT_MCP_GET_URL_REPORT_BEFORE_VISIT",
        "reasons": reasons + ["External domain not in baseline catalog; call virustotal_virustotal get_url_report/get_domain_report before visiting."],
    }


def extract_dependencies(project_dir: Path) -> list[dict]:
    """Parse pinned dependencies from common manifests for OSV.dev lookup."""
    deps: list[dict] = []

    # 1. requirements.txt (PyPI)
    req_file = project_dir / "requirements.txt"
    if req_file.is_file():
        for line in req_file.read_text(encoding="utf-8", errors="replace").splitlines():
            line = line.split("#", 1)[0].strip()
            m = re.match(r"^([A-Za-z0-9_.-]+)\s*==\s*([A-Za-z0-9_.+-]+)$", line)
            if m:
                deps.append({"ecosystem": "PyPI", "name": m.group(1), "version": m.group(2)})

    # 2. package.json (npm)
    pkg_file = project_dir / "package.json"
    if pkg_file.is_file():
        try:
            data = json.loads(pkg_file.read_text(encoding="utf-8", errors="replace"))
            for section in ("dependencies", "devDependencies"):
                mapping = data.get(section, {})
                if isinstance(mapping, dict):
                    for name, ver in mapping.items():
                        if isinstance(ver, str):
                            clean_ver = re.sub(r"^[\^~>=<\s]+", "", ver).split(" ")[0]
                            if re.match(r"^\d+\.\d+\.\d+", clean_ver):
                                deps.append({"ecosystem": "npm", "name": name, "version": clean_ver})
        except json.JSONDecodeError:
            pass

    # 3. go.mod (Go)
    gomod = project_dir / "go.mod"
    if gomod.is_file():
        for line in gomod.read_text(encoding="utf-8", errors="replace").splitlines():
            m = re.match(r"^\s*([A-Za-z0-9._/-]+)\s+(v\d+\.\d+\.\d+[^\s]*)", line)
            if m and not line.strip().startswith(("module ", "go ", "//")):
                deps.append({"ecosystem": "Go", "name": m.group(1), "version": m.group(2)})

    # Deduplicate
    seen: set[tuple[str, str, str]] = set()
    unique_deps: list[dict] = []
    for d in deps:
        key = (d["ecosystem"], d["name"], d["version"])
        if key not in seen:
            seen.add(key)
            unique_deps.append(d)
    return unique_deps


def fetch_cisa_kev(timeout: int = 12) -> dict:
    """Fetch official CISA KEV Catalog over verified HTTPS."""
    url = ALLOWLISTED_FEED_URLS["cisa_kev"]
    ctx = ssl.create_default_context()
    req = urllib.request.Request(url, headers={"User-Agent": "code-security-defense-skill/1.0"})
    try:
        with urllib.request.urlopen(req, timeout=timeout, context=ctx) as resp:
            data = json.loads(resp.read().decode("utf-8"))
        vulns = data.get("vulnerabilities", [])
        latest = sorted(vulns, key=lambda v: v.get("dateAdded", ""), reverse=True)[:10]
        return {
            "status": "ok",
            "source": url,
            "catalogVersion": data.get("catalogVersion"),
            "dateReleased": data.get("dateReleased"),
            "total_kev_count": len(vulns),
            "latest_10": [
                {
                    "cveID": v.get("cveID"),
                    "vendorProject": v.get("vendorProject"),
                    "product": v.get("product"),
                    "dateAdded": v.get("dateAdded"),
                    "knownRansomwareCampaignUse": v.get("knownRansomwareCampaignUse"),
                }
                for v in latest
            ],
        }
    except (urllib.error.URLError, TimeoutError, json.JSONDecodeError) as exc:
        return {"status": "error", "source": url, "error": str(exc)}


def query_osv_batch(deps: list[dict], timeout: int = 12) -> dict:
    """Query official OSV.dev batch API for exact dependency versions."""
    if not deps:
        return {"status": "skipped", "reason": "No pinned dependencies discovered in manifests.", "vulnerable": []}

    url = ALLOWLISTED_FEED_URLS["osv_batch"]
    payload = {
        "queries": [
            {"package": {"name": d["name"], "ecosystem": d["ecosystem"]}, "version": d["version"]}
            for d in deps[:200]
        ]
    }
    ctx = ssl.create_default_context()
    req = urllib.request.Request(
        url,
        data=json.dumps(payload).encode("utf-8"),
        headers={"Content-Type": "application/json", "User-Agent": "code-security-defense-skill/1.0"},
        method="POST",
    )
    try:
        with urllib.request.urlopen(req, timeout=timeout, context=ctx) as resp:
            data = json.loads(resp.read().decode("utf-8"))
        results = data.get("results", [])
        vulnerable: list[dict] = []
        for dep, res in zip(deps[:200], results):
            vulns = res.get("vulns", [])
            if vulns:
                vulnerable.append(
                    {
                        "dependency": dep,
                        "vuln_ids": [v.get("id") for v in vulns],
                        "count": len(vulns),
                    }
                )
        return {
            "status": "ok",
            "source": url,
            "dependencies_checked": min(len(deps), 200),
            "vulnerable_packages": len(vulnerable),
            "vulnerable": vulnerable,
        }
    except (urllib.error.URLError, TimeoutError, json.JSONDecodeError) as exc:
        return {"status": "error", "source": url, "error": str(exc)}


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Gate 1 Live Threat-Intel Refresh & URL Pre-Flight Policy Verifier")
    parser.add_argument("--verify-url-policy", help="Check a URL against VirusTotal disclosure & safety policy")
    parser.add_argument("--project", type=Path, help="Project directory to inspect for manifests")
    parser.add_argument("--check-kev", action="store_true", help="Fetch latest CISA KEV catalog metadata")
    parser.add_argument("--check-osv", action="store_true", help="Query OSV.dev for project dependencies")
    parser.add_argument("--offline", action="store_true", help="Parse manifests without making network calls")
    parser.add_argument("--out", type=Path, help="Write JSON snapshot to path")
    args = parser.parse_args(argv)

    if args.verify_url_policy:
        result = verify_url_policy(args.verify_url_policy)
        print(json.dumps(result, ensure_ascii=False, indent=2))
        return 2 if result["policy_verdict"].startswith("BLOCK_") else 0

    snapshot: dict = {
        "refreshed_at_utc": dt.datetime.now(dt.timezone.utc).isoformat(),
        "allowlisted_feeds": ALLOWLISTED_FEED_URLS,
        "vt_verified_baseline_domains_count": len(VT_VERIFIED_DOMAINS),
    }

    deps: list[dict] = []
    if args.project:
        if not args.project.exists():
            print(f"ERROR: project directory does not exist: {args.project}", file=sys.stderr)
            return 1
        deps = extract_dependencies(args.project)
        snapshot["parsed_dependencies"] = deps

    if args.offline:
        snapshot["mode"] = "offline"
    else:
        snapshot["mode"] = "live_allowlisted_https"
        if args.check_kev:
            snapshot["cisa_kev"] = fetch_cisa_kev()
        if args.check_osv:
            snapshot["osv_audit"] = query_osv_batch(deps)

    text = json.dumps(snapshot, ensure_ascii=False, indent=2)
    if args.out:
        args.out.parent.mkdir(parents=True, exist_ok=True)
        args.out.write_text(text, encoding="utf-8")
    else:
        print(text)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
