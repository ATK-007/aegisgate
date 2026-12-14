"""Unit tests for client fingerprinting at RELAXED / NORMAL / STRICT levels."""

from __future__ import annotations

from types import SimpleNamespace

from backend.security.fingerprint import (
    compute_fingerprint,
    compute_fingerprint_from_request,
    extract_client_ip,
)


def _make_request(client_host: str, headers: dict | None = None) -> SimpleNamespace:
    """Build a minimal request-like object for fingerprint testing."""
    return SimpleNamespace(
        client=SimpleNamespace(host=client_host),
        headers=headers or {},
    )


def test_compute_fingerprint_relaxed_level() -> None:
    """RELAXED level includes client IP only."""
    fp1 = compute_fingerprint("10.0.0.1", "Mozilla/5.0", level="RELAXED")
    fp2 = compute_fingerprint("10.0.0.1", "Different UA", level="RELAXED")
    assert fp1 == fp2  # Same IP, different UA -> same fingerprint at RELAXED


def test_compute_fingerprint_normal_level() -> None:
    """NORMAL level includes client IP + user agent."""
    fp1 = compute_fingerprint("10.0.0.1", "Mozilla/5.0", level="NORMAL")
    fp2 = compute_fingerprint("10.0.0.1", "Different UA", level="NORMAL")
    assert fp1 != fp2  # Same IP, different UA -> different fingerprint at NORMAL


def test_compute_fingerprint_strict_level() -> None:
    """STRICT level includes client IP + user agent + accept-language + accept-encoding."""
    fp1 = compute_fingerprint(
        "10.0.0.1", "Mozilla/5.0", level="STRICT",
        accept_language="en-US", accept_encoding="gzip",
    )
    fp2 = compute_fingerprint(
        "10.0.0.1", "Mozilla/5.0", level="STRICT",
        accept_language="fr-FR", accept_encoding="gzip",
    )
    assert fp1 != fp2  # Different accept-language -> different fingerprint


def test_compute_fingerprint_same_inputs_same_output() -> None:
    """Identical inputs should produce identical fingerprints."""
    fp1 = compute_fingerprint("10.0.0.1", "Mozilla/5.0", level="NORMAL")
    fp2 = compute_fingerprint("10.0.0.1", "Mozilla/5.0", level="NORMAL")
    assert fp1 == fp2


def test_compute_fingerprint_different_ips_different_output() -> None:
    """Different IPs should produce different fingerprints."""
    fp1 = compute_fingerprint("10.0.0.1", "Mozilla/5.0", level="RELAXED")
    fp2 = compute_fingerprint("10.0.0.2", "Mozilla/5.0", level="RELAXED")
    assert fp1 != fp2


def test_extract_client_ip_trusted_proxy_uses_xff() -> None:
    """When the peer is a trusted proxy, X-Forwarded-For should be honoured."""
    req = _make_request(
        "127.0.0.1",
        {"x-forwarded-for": "203.0.113.5, 198.51.100.2"},
    )
    ip = extract_client_ip(req)
    assert ip == "203.0.113.5"


def test_extract_client_ip_untrusted_proxy_ignores_xff() -> None:
    """When the peer is NOT a trusted proxy, X-Forwarded-For should be ignored."""
    req = _make_request(
        "198.51.100.99",
        {"x-forwarded-for": "203.0.113.5"},
    )
    ip = extract_client_ip(req)
    assert ip == "198.51.100.99"  # Falls back to direct peer IP


def test_extract_client_ip_x_real_ip_trusted_proxy() -> None:
    """X-Real-IP should be used when X-Forwarded-For is absent and peer is trusted."""
    req = _make_request("127.0.0.1", {"x-real-ip": "203.0.113.7"})
    ip = extract_client_ip(req)
    assert ip == "203.0.113.7"


def test_extract_client_ip_no_forwarding_headers() -> None:
    """Without forwarding headers, the direct peer IP is returned."""
    req = _make_request("10.0.0.55")
    ip = extract_client_ip(req)
    assert ip == "10.0.0.55"


def test_compute_fingerprint_from_request_invalid_level_defaults_to_normal() -> None:
    """An invalid fingerprint level should fall back to NORMAL."""
    req = _make_request("10.0.0.1", {"user-agent": "Mozilla/5.0"})
    fp = compute_fingerprint_from_request(req, level="INVALID_LEVEL")
    fp_normal = compute_fingerprint_from_request(req, level="NORMAL")
    assert fp == fp_normal
