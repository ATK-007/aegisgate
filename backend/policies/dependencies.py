"""FastAPI dependency-injection integration for AegisGate rate limiting."""

from __future__ import annotations

from collections.abc import Awaitable
from typing import Callable, Optional

from fastapi import Request, Response, status

from backend.algorithms.base import AlgorithmType, RateLimitDecision
from backend.algorithms.engine import EngineEvaluationResult, RateLimiterEngine
from backend.middleware.exceptions import AppError
from backend.middleware.rate_limit import extract_rate_limit_subject, merge_rate_limit_headers
from backend.policies.models import PolicyScope, RateLimitPolicy


def rate_limit_dependency(
    quota: int,
    window_seconds: int = 60,
    algorithm: AlgorithmType = AlgorithmType.SLIDING_WINDOW,
    cost: int = 1,
    burst_capacity: Optional[int] = None,
    refill_rate: Optional[float] = None,
    scope: PolicyScope = PolicyScope.ENDPOINT,
    scope_target: Optional[str] = None,
    policy_id: Optional[str] = None,
    policy_name: Optional[str] = None,
) -> Callable[[Request, Response], Awaitable[Optional[EngineEvaluationResult]]]:
    """Return a FastAPI `Depends(...)` callable enforcing the given rate-limit policy."""

    async def dependency(
        request: Request,
        response: Response,
    ) -> Optional[EngineEvaluationResult]:
        settings = getattr(request.app.state, "settings", None)
        if settings is not None and not settings.rate_limit_enabled:
            return None

        engine: Optional[RateLimiterEngine] = getattr(
            request.app.state, "rate_limiter_engine", None
        )
        if engine is None:
            return None

        trusted = settings.trusted_proxies if settings is not None else ["127.0.0.1", "::1"]
        sensitive_prefixes = settings.sensitive_path_prefixes if settings is not None else []
        subject = getattr(request.state, "rate_limit_subject", None) or (
            extract_rate_limit_subject(request, trusted, sensitive_prefixes)
        )
        pid = policy_id or f"dep_{request.url.path}"
        pname = policy_name or f"Dependency limit for {request.url.path}"
        target = scope_target or (None if scope == PolicyScope.GLOBAL else request.url.path)

        policy = RateLimitPolicy(
            id=pid,
            name=pname,
            scope=scope,
            scope_target=target,
            algorithm=algorithm,
            quota=quota,
            window_seconds=window_seconds,
            burst_capacity=burst_capacity,
            refill_rate=refill_rate,
            cost=cost,
        )

        charged_keys: set[str] = getattr(request.state, "rate_limit_charged_keys", set())
        request.state.rate_limit_charged_keys = charged_keys
        eval_result = await engine.evaluate_policies(
            policies=[policy],
            subject=subject,
            charged_keys=charged_keys,
        )

        if not eval_result.allowed:
            prior: list[tuple[RateLimitPolicy, RateLimitDecision]] = getattr(
                request.state, "rate_limit_committed_pairs", []
            )
            if prior:
                await engine.refund_decisions(prior)
                prior.clear()
            headers = eval_result.to_headers()
            primary = eval_result.primary_decision
            raise AppError(
                code="RATE_LIMIT_EXCEEDED",
                message=f"Rate limit exceeded for policy '{pid}'.",
                status_code=status.HTTP_429_TOO_MANY_REQUESTS,
                details={
                    "limit": primary.limit if primary else quota,
                    "remaining": primary.remaining if primary else 0,
                    "retry_after": int(headers.get("Retry-After", "1")),
                    "policy": pid,
                    "algorithm": algorithm.value,
                },
                headers=headers,
            )

        committed_pairs: list[tuple[RateLimitPolicy, RateLimitDecision]] = getattr(
            request.state, "rate_limit_committed_pairs", []
        )
        for decision in eval_result.decisions:
            committed_pairs.append((policy, decision))
        request.state.rate_limit_committed_pairs = committed_pairs

        merge_rate_limit_headers(response, eval_result)
        return eval_result

    return dependency
