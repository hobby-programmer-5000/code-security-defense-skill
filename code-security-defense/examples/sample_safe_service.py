"""Clean reference service demonstrating defensive security, privacy consent, and zero code tricks."""

from __future__ import annotations

import hashlib
import hmac
import ipaddress
import json
import os
import socket
import urllib.parse
from decimal import Decimal, ROUND_HALF_UP
from pathlib import Path


ALLOWED_EXPORT_HOSTS = frozenset({"api.trusted-partner.example"})


def verify_webhook_signature(secret_bytes: bytes, payload: bytes, received_hex: str) -> bool:
    """Verify HMAC-SHA256 webhook signature in constant time (CWE-208 safe)."""
    if not secret_bytes or not received_hex:
        return False
    expected = hmac.new(secret_bytes, payload, hashlib.sha256).hexdigest()
    return hmac.compare_digest(expected, received_hex.strip().lower())


def resolve_safe_document_path(base_dir: Path, relative_name: str) -> Path:
    """Resolve user-provided filename strictly inside base_dir without symlink escape (CWE-22)."""
    if not relative_name or "\x00" in relative_name:
        raise ValueError("Invalid filename")
    root = base_dir.resolve(strict=True)
    candidate = (root / relative_name).resolve(strict=False)
    if os.path.commonpath([str(root), str(candidate)]) != str(root) or candidate == root:
        raise PermissionError("Path escapes base directory")
    return candidate


def validate_outbound_url(raw_url: str) -> urllib.parse.ParseResult:
    """Validate HTTPS URL against allowlist and block private/internal IPs (SSRF defense)."""
    parsed = urllib.parse.urlparse(raw_url)
    if parsed.scheme != "https" or not parsed.hostname:
        raise ValueError("Only HTTPS URLs with explicit hostnames are permitted")
    host = parsed.hostname.lower().rstrip(".")
    if host not in ALLOWED_EXPORT_HOSTS:
        raise PermissionError(f"Host not on allowlist: {host}")
    for _, _, _, _, sockaddr in socket.getaddrinfo(host, parsed.port or 443, type=socket.SOCK_STREAM):
        ip_obj = ipaddress.ip_address(sockaddr[0])
        if not ip_obj.is_global:
            raise PermissionError(f"Non-global destination IP blocked: {ip_obj}")
    return parsed


def calculate_net_amount(gross_amount: str, tax_rate: str) -> Decimal:
    """Use exact Decimal arithmetic instead of binary float for financial records."""
    gross = Decimal(str(gross_amount))
    rate = Decimal(str(tax_rate))
    return (gross * (Decimal("1") + rate)).quantize(Decimal("0.01"), rounding=ROUND_HALF_UP)


def build_analytics_event(user_consent_opt_in: bool, event_name: str) -> str | None:
    """Enforce GDPR Art. 6/7 & ePrivacy Art. 5(3) opt-in consent gate with data minimization."""
    if not user_consent_opt_in:
        return None
    payload = {"event": event_name}
    return json.dumps(payload, separators=(",", ":"))
