"""Client fingerprinting with HMAC-SHA256 at RELAXED / NORMAL / STRICT levels.

Fingerprint levels determine which request attributes are included in the
pseudonymous client identifier:

* ``RELAXED`` - client IP only
* ``NORMAL``  - client IP + user agent
* ``STRICT``  - client IP + user agent + accept-language + accept-encoding

Forwarding headers (``X-Forwarded-For``, ``X-Real-IP``) are only honoured when
the immediate peer is a trusted proxy, preventing IP spoofing from untrusted
clients.
"""

from __future__ import annotations

import hashlib
import hmac
import ipaddress
from typing import Optional

from fastapi import Request

from backend.config import get_settings


def _is_trusted_proxy(client_host: Optional[str], trusted_proxies: list[str]) -> bool:
    """Return True if the client host is a trusted proxy (CIDR or exact IP)."""
    if not client_host:
        return False
    try:
        client_ip = ipaddress.ip_address(client_host)
    except ValueError:
        return False
    for proxy in trusted_proxies:
        try:
            if "/" in proxy:
                network = ipaddress.ip_network(proxy, strict=False)
                if client_ip in network:
                    return True
            else:
                if client_ip == ipaddress.ip_address(proxy):
                    return True
        except ValueError:
            continue
    return False


def extract_client_ip(request: Request) -> str:
    """Extract the real client IP, ignoring spoofed forwarding headers from untrusted peers.

    The direct socket peer IP is always trustworthy. Forwarding headers are
    only consulted when the immediate peer is inside ``AEGIS_TRUSTED_PROXIES``.
    """
    settings = get_settings()
    trusted = settings.trusted_proxies if settings else ["127.0.0.1", "::1"]
    client_host = request.client.host if request.client else None

    if client_host and _is_trusted_proxy(client_host, trusted):
        xff = request.headers.get("x-forwarded-for", "").strip()
        if xff:
            # Take the leftmost (original client) IP from the comma-separated list.
            return xff.split(",")[0].strip()
        x_real_ip = request.headers.get("x-real-ip", "").strip()
        if x_real_ip:
            return x_real_ip

    # Fall back to the direct socket peer IP (unforgeable).
    return client_host or "unknown"


def compute_fingerprint(
    client_ip: str,
    user_agent: str,
    *,
    level: Optional[str] = None,
    accept_language: Optional[str] = None,
    accept_encoding: Optional[str] = None,
) -> str:
    """Compute an HMAC-SHA256 fingerprint for a client.

    Args:
        client_ip: The client's IP address.
        user_agent: The client's User-Agent header value.
        level: Fingerprinting level (RELAXED, NORMAL, STRICT). Defaults to
            ``AEGIS_FINGERPRINT_LEVEL`` or ``NORMAL``.
        accept_language: Accept-Language header (used only at STRICT level).
        accept_encoding: Accept-Encoding header (used only at STRICT level).

    Returns:
        A hex-encoded HMAC-SHA256 digest.
    """
    settings = get_settings()
    level = (level or settings.fingerprint_level or "NORMAL").upper()
    if level not in {"RELAXED", "NORMAL", "STRICT"}:
        level = "NORMAL"

    secret = (settings.fingerprint_hmac_secret or "default-dev-secret").encode("utf-8")

    parts: list[str] = [client_ip]
    if level in {"NORMAL", "STRICT"}:
        parts.append(user_agent)
    if level == "STRICT":
        if accept_language:
            parts.append(accept_language)
        if accept_encoding:
            parts.append(accept_encoding)

    message = "|".join(parts).encode("utf-8")
    return hmac.new(secret, message, hashlib.sha256).hexdigest()


def compute_fingerprint_from_request(
    request: Request,
    *,
    level: Optional[str] = None,
) -> str:
    """Compute a fingerprint directly from an incoming HTTP request.

    The client IP is extracted with trusted-proxy spoofing protection.
    """
    client_ip = extract_client_ip(request)
    user_agent = request.headers.get("user-agent", "unknown")
    settings = get_settings()
    level = (level or settings.fingerprint_level or "NORMAL").upper()
    if level not in {"RELAXED", "NORMAL", "STRICT"}:
        level = "NORMAL"

    parts: list[str] = [client_ip, user_agent]
    if level == "STRICT":
        accept_language = request.headers.get("accept-language", "").strip()
        accept_encoding = request.headers.get("accept-encoding", "").strip()
        if accept_language:
            parts.append(accept_language)
        if accept_encoding:
            parts.append(accept_encoding)

    secret = (settings.fingerprint_hmac_secret or "default-dev-secret").encode("utf-8")
    message = "|".join(parts).encode("utf-8")
    return hmac.new(secret, message, hashlib.sha256).hexdigest()
