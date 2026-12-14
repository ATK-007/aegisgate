"""Alert rule evaluation, deduplication, and cooldown management.

Alerts are evaluated against security events flowing through the system.
Each alert rule has a trigger type, minimum severity, cooldown period, and
destination. Fired alerts are deduplicated within the cooldown window to
prevent notification storms.
"""

from __future__ import annotations

import asyncio
import hashlib
import logging
import time
from dataclasses import dataclass
from typing import Any, Optional, Protocol

from backend.database.models import AlertConfig, SecurityEvent

logger = logging.getLogger(__name__)


class AlertNotifierProtocol(Protocol):
    """Protocol for alert notifiers."""

    async def notify(self, alert: dict[str, Any]) -> bool: ...


@dataclass(frozen=True)
class AlertRule:
    """Resolved alert rule ready for evaluation."""

    name: str
    trigger_type: str
    min_severity: str
    destination_type: str
    destination_target: str
    cooldown_seconds: int


@dataclass
class AlertState:
    """Runtime state for an alert rule (cooldown tracking)."""

    rule_name: str
    last_fired_at: float = 0.0
    fire_count: int = 0


SEVERITY_ORDER: dict[str, int] = {
    "low": 0,
    "medium": 1,
    "high": 2,
    "critical": 3,
}


def severity_meets_threshold(severity: str, min_severity: str) -> bool:
    """Return True if ``severity`` meets or exceeds ``min_severity``."""
    return SEVERITY_ORDER.get(severity.lower(), 0) >= SEVERITY_ORDER.get(
        min_severity.lower(), 0
    )


class AlertManager:
    """Evaluates security events against alert rules with dedup and cooldown."""

    def __init__(
        self,
        alert_configs: Optional[list[AlertConfig]] = None,
        notifier: Optional[AlertNotifierProtocol] = None,
    ) -> None:
        self._rules: dict[str, AlertRule] = {}
        self._states: dict[str, AlertState] = {}
        self._notifier = notifier
        self._fired_alerts: list[dict[str, Any]] = []
        if alert_configs:
            self.load_configs(alert_configs)

    # ------------------------------------------------------------------
    # Configuration
    # ------------------------------------------------------------------
    def load_configs(self, configs: list[AlertConfig]) -> None:
        """Load alert configuration objects into the manager."""
        for cfg in configs:
            rule = AlertRule(
                name=cfg.name,
                trigger_type=cfg.trigger_type,
                min_severity=cfg.min_severity,
                destination_type=cfg.destination_type,
                destination_target=cfg.destination_target,
                cooldown_seconds=cfg.cooldown_seconds,
            )
            self._rules[cfg.name] = rule
            self._states[cfg.name] = AlertState(rule_name=cfg.name)
        logger.info("Loaded %d alert rules", len(self._rules))

    def add_rule(self, rule: AlertRule) -> None:
        """Add a single alert rule."""
        self._rules[rule.name] = rule
        self._states[rule.name] = AlertState(rule_name=rule.name)

    def remove_rule(self, name: str) -> None:
        """Remove an alert rule by name."""
        self._rules.pop(name, None)
        self._states.pop(name, None)

    # ------------------------------------------------------------------
    # Evaluation
    # ------------------------------------------------------------------
    def evaluate_event(
        self,
        event: SecurityEvent,
        now: Optional[float] = None,
    ) -> Optional[dict[str, Any]]:
        """Evaluate a security event against all alert rules.

        Returns the fired alert record if a rule triggered and cooldown
        permits, or None if no rule fired / cooldown active.
        """
        now = now if now is not None else time.time()

        for rule in self._rules.values():
            if not self._rule_matches(rule, event):
                continue

            state = self._states[rule.name]
            if now - state.last_fired_at < rule.cooldown_seconds:
                continue  # cooldown active

            # Fire the alert
            state.last_fired_at = now
            state.fire_count += 1

            alert_record = {
                "alert_name": rule.name,
                "trigger_type": rule.trigger_type,
                "severity": event.severity,
                "destination_type": rule.destination_type,
                "destination_target": rule.destination_target,
                "event_id": str(event.id),
                "client_profile_id": (
                    str(event.client_profile_id) if event.client_profile_id else None
                ),
                "endpoint": event.endpoint,
                "risk_score": event.risk_score,
                "fired_at": now,
                "cooldown_seconds": rule.cooldown_seconds,
            }
            self._fired_alerts.append(alert_record)

            logger.warning(
                "Alert fired",
                extra={
                    "alert_name": rule.name,
                    "trigger_type": rule.trigger_type,
                    "severity": event.severity,
                    "event_id": str(event.id),
                },
            )

            # Dispatch notification asynchronously (fire-and-forget)
            if self._notifier is not None:
                try:
                    asyncio.get_event_loop().create_task(
                        self._notifier.notify(alert_record)
                    )
                except Exception as exc:  # pragma: no cover - defensive
                    logger.exception("Alert notifier failed: %s", exc)

            return alert_record

        return None

    def _rule_matches(self, rule: AlertRule, event: SecurityEvent) -> bool:
        """Return True if the event matches the alert rule trigger & severity."""
        # Trigger type matching
        if rule.trigger_type != "*" and rule.trigger_type != event.event_type:
            return False
        # Severity threshold
        if not severity_meets_threshold(event.severity, rule.min_severity):
            return False
        return True

    # ------------------------------------------------------------------
    # Query
    # ------------------------------------------------------------------
    def fired_alerts(
        self,
        limit: int = 50,
        offset: int = 0,
    ) -> list[dict[str, Any]]:
        """Return fired alerts, most recent first."""
        sorted_alerts = sorted(
            self._fired_alerts, key=lambda a: a["fired_at"], reverse=True
        )
        return sorted_alerts[offset : offset + limit]

    def fired_alerts_count(self) -> int:
        """Return total number of fired alerts."""
        return len(self._fired_alerts)

    def rule_states(self) -> dict[str, dict[str, Any]]:
        """Return runtime state for each rule."""
        return {
            name: {
                "last_fired_at": state.last_fired_at,
                "fire_count": state.fire_count,
                "cooldown_seconds": self._rules[name].cooldown_seconds,
            }
            for name, state in self._states.items()
        }

    def dedup_key(self, rule_name: str, event_type: str, client_id: Optional[str]) -> str:
        """Compute a deduplication key for an alert."""
        raw = f"{rule_name}:{event_type}:{client_id or 'anonymous'}"
        return hashlib.sha256(raw.encode("utf-8")).hexdigest()[:16]
