"""Alert notifier: SSRF-safe webhook and SMTP email delivery.

Outbound webhook URLs are validated against private/loopback/link-local IP
ranges to prevent SSRF attacks, and are restricted to ``https://`` unless an
explicit allowlist is configured.
"""

from __future__ import annotations

import ipaddress
import logging
import smtplib
import ssl
from email.message import EmailMessage
from typing import Any, Optional
from urllib.parse import urlparse

import httpx

logger = logging.getLogger(__name__)


def _is_ssrf_safe(url: str, allowlist: Optional[set[str]] = None) -> bool:
    """Return True if the URL is safe to send webhooks to.

    Blocks private, loopback, and link-local IP ranges unless the hostname
    is explicitly allowlisted. Requires ``https://`` scheme unless allowlisted.
    """
    allowlist = allowlist or set()
    try:
        parsed = urlparse(url)
    except Exception:
        return False

    scheme = parsed.scheme.lower()
    host = parsed.hostname or ""

    # Allowlist check - if hostname is explicitly allowed, permit it
    if host in allowlist:
        return scheme in {"http", "https"}

    # Require https for non-allowlisted destinations
    if scheme != "https":
        return False

    # Resolve and check IP ranges
    try:
        addr = ipaddress.ip_address(host)
    except ValueError:
        # Hostname - cannot resolve here, allow DNS resolution at request time
        # but block obvious localhost references
        if host.lower() in {"localhost", "localhost.localdomain"}:
            return False
        return True

    # Block private, loopback, link-local, multicast, reserved
    if (
        addr.is_private
        or addr.is_loopback
        or addr.is_link_local
        or addr.is_multicast
        or addr.is_reserved
    ):
        return False

    return True


class AlertNotifier:
    """Sends alert notifications via webhook (HTTP POST) or SMTP email."""

    def __init__(
        self,
        webhook_allowlist: Optional[set[str]] = None,
        smtp_host: Optional[str] = None,
        smtp_port: int = 587,
        smtp_from: Optional[str] = None,
        smtp_user: Optional[str] = None,
        smtp_password: Optional[str] = None,
        smtp_use_tls: bool = True,
        timeout_seconds: float = 5.0,
    ) -> None:
        self._webhook_allowlist = webhook_allowlist or set()
        self._smtp_host = smtp_host
        self._smtp_port = smtp_port
        self._smtp_from = smtp_from
        self._smtp_user = smtp_user
        self._smtp_password = smtp_password
        self._smtp_use_tls = smtp_use_tls
        self._timeout = timeout_seconds
        self._client = httpx.AsyncClient(timeout=timeout_seconds)

    async def notify(self, alert: dict[str, Any]) -> bool:
        """Send an alert notification via all configured channels.

        Returns True if at least one channel succeeded.
        """
        success = False

        destination_type = alert.get("destination_type", "webhook")
        destination_target = alert.get("destination_target", "")

        if destination_type == "webhook":
            if await self._send_webhook(destination_target, alert):
                success = True
        elif destination_type == "email":
            if await self._send_email(destination_target, alert):
                success = True
        else:
            logger.warning("Unknown alert destination type: %s", destination_type)

        return success

    # ------------------------------------------------------------------
    # Webhook delivery
    # ------------------------------------------------------------------
    async def _send_webhook(self, url: str, alert: dict[str, Any]) -> bool:
        if not _is_ssrf_safe(url, self._webhook_allowlist):
            logger.warning("Webhook URL blocked by SSRF protection: %s", url)
            return False

        try:
            response = await self._client.post(
                url,
                json=alert,
                headers={"Content-Type": "application/json"},
            )
            if response.is_success:
                logger.info("Webhook alert delivered to %s", url)
                return True
            logger.warning(
                "Webhook alert failed: HTTP %s for %s",
                response.status_code,
                url,
            )
            return False
        except httpx.RequestError as exc:
            logger.warning("Webhook alert error for %s: %s", url, exc)
            return False

    # ------------------------------------------------------------------
    # Email delivery
    # ------------------------------------------------------------------
    async def _send_email(self, target: str, alert: dict[str, Any]) -> bool:
        if not self._smtp_host or not self._smtp_from:
            logger.warning("Email not configured: missing SMTP host or from address")
            return False

        try:
            msg = EmailMessage()
            msg["From"] = self._smtp_from
            msg["To"] = target
            msg["Subject"] = f"[AegisGate Alert] {alert.get('alert_name', 'alert')}"
            body = self._format_email_body(alert)
            msg.set_content(body)

            await self._send_smtp(msg)
            logger.info("Email alert delivered to %s", target)
            return True
        except Exception as exc:  # pragma: no cover - network errors
            logger.exception("Email alert failed to %s: %s", target, exc)
            return False

    async def _send_smtp(self, msg: EmailMessage) -> None:
        import asyncio

        loop = asyncio.get_event_loop()
        await loop.run_in_executor(None, self._send_smtp_sync, msg)

    def _send_smtp_sync(self, msg: EmailMessage) -> None:
        context = ssl.create_default_context() if self._smtp_use_tls else None
        smtp_host = self._smtp_host or "localhost"
        with smtplib.SMTP(smtp_host, self._smtp_port, timeout=self._timeout) as smtp:
            if self._smtp_use_tls:
                smtp.starttls(context=context)
            if self._smtp_user and self._smtp_password:
                smtp.login(self._smtp_user, self._smtp_password)
            smtp.send_message(msg)

    # ------------------------------------------------------------------
    # Helpers
    # ------------------------------------------------------------------
    @staticmethod
    def _format_email_body(alert: dict[str, Any]) -> str:
        lines = [
            f"AegisGate Alert: {alert.get('alert_name', 'unknown')}",
            f"Severity: {alert.get('severity', 'unknown')}",
            f"Trigger: {alert.get('trigger_type', 'unknown')}",
            f"Endpoint: {alert.get('endpoint', 'unknown')}",
            f"Risk Score: {alert.get('risk_score', 0)}",
            f"Fired At: {alert.get('fired_at', 0)}",
            "",
            "Event Details:",
            f"  Event ID: {alert.get('event_id', 'unknown')}",
            f"  Client: {alert.get('client_profile_id', 'unknown')}",
        ]
        return "\n".join(lines)

    async def close(self) -> None:
        """Close the HTTP client session."""
        await self._client.aclose()
