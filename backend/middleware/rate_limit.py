"""Global FastAPI rate-limiting middleware and trusted-proxy subject extraction."""

from __future__ import annotations

import hashlib
import ipaddress
import logging
from collections.abc import Awaitable
from typing import Callable, Optional

from fastapi import Request, Response, status
from fastapi.responses import JSONResponse
from starlette.middleware.base import BaseHTTPMiddleware

from backend.algorithms.base import RateLimitDecision
from backend.algorithms.engine import EngineEvaluationResult, RateLimiterEngine
from backend.middleware.exceptions import _get_request_id
from backend.policies.models import PolicyRegistry, RateLimitPolicy, RateLimitSubject
from backend.schemas.common import build_error_response
from backend.storage.base import StorageUnavailableError

logger = logging.getLogger(__name__)


def _normalize_ip(raw_ip: str) -> str:
    """Normalize IPv4 addresses and group IPv6 addresses to /64 prefixes."""
    try:
        addr = ipaddress.ip_address(raw_ip.strip())
        if isinstance(addr, ipaddress.IPv6Address):
            net = ipaddress.IPv6Network(f"{addr}/64", strict=False)
            return str(net)
        return str(addr)
    except ValueError:
        return "unknown"


def _is_trusted_proxy(peer_ip: str, trusted_proxies: list[str]) -> bool:
    try:
        peer = ipaddress.ip_address(peer_ip)
    except ValueError:
        return False
    for entry in trusted_proxies:
        try:
            if "/" in entry:
                if peer in ipaddress.ip_network(entry, strict=False):
                    return True
            elif peer == ipaddress.ip_address(entry):
                return True
        except ValueError:
            continue
    return False


def extract_rate_limit_subject(
    request: Request,
    trusted_proxies: list[str],
    sensitive_prefixes: Optional[list[str]] = None,
) -> RateLimitSubject:
    """Extract normalized RateLimitSubject safely without trusting spoofed headers."""
    peer_ip = request.client.host if request.client else "127.0.0.1"
    client_ip = peer_ip

    if _is_trusted_proxy(peer_ip, trusted_proxies):
        xff = request.headers.get("X-Forwarded-For", "").strip()
        if xff:
            hops = [hop.strip() for hop in xff.split(",") if hop.strip()]
            # Walk right-to-left to find the first untrusted hop
            for hop in reversed(hops):
                if not _is_trusted_proxy(hop, trusted_proxies):
                    client_ip = hop
                    break
            else:
                client_ip = hops[0]

    normalized_ip = _normalize_ip(client_ip)
    tenant_id = getattr(request.state, "tenant_id", None) or "default"
    user_id = getattr(request.state, "user_id", None)
    api_key_id = getattr(request.state, "api_key_id", None)

    raw_api_key = request.headers.get("X-API-Key", "").strip()
    if api_key_id is None and raw_api_key:
        api_key_id = hashlib.sha256(raw_api_key.encode("utf-8")).hexdigest()[:16]

    client_hash = hashlib.sha256(normalized_ip.encode("utf-8")).hexdigest()[:16]
    is_sensitive = any(request.url.path.startswith(prefix) for prefix in (sensitive_prefixes or []))
    return RateLimitSubject(
        client_id=client_hash,
        path=request.url.path,
        method=request.method,
        tenant_id=tenant_id,
        user_id=user_id,
        api_key_id=api_key_id,
        is_sensitive=is_sensitive,
    )


def merge_rate_limit_headers(response: Response, result: EngineEvaluationResult) -> None:
    """Attach RateLimit-* headers, preserving stricter headers already set downstream."""
    new_headers = result.to_headers()
    if not new_headers:
        return
    existing_remaining = response.headers.get("RateLimit-Remaining")
    if existing_remaining is not None and result.primary_decision is not None:
        try:
            if int(existing_remaining) <= result.primary_decision.remaining:
                return
        except ValueError:
            pass
    for key, value in new_headers.items():
        response.headers[key] = value


class RateLimitMiddleware(BaseHTTPMiddleware):
    """Global rate-limiting middleware enforcing registered scoped policies."""

    async def dispatch(
        self, request: Request, call_next: Callable[[Request], Awaitable[Response]]
    ) -> Response:
        settings = getattr(request.app.state, "settings", None)
        if settings is not None and not settings.rate_limit_enabled:
            return await call_next(request)

        engine: Optional[RateLimiterEngine] = getattr(
            request.app.state, "rate_limiter_engine", None
        )
        registry: Optional[PolicyRegistry] = getattr(request.app.state, "policy_registry", None)
        if engine is None or registry is None:
            return await call_next(request)

        trusted_proxies = settings.trusted_proxies if settings is not None else ["127.0.0.1", "::1"]
        sensitive_prefixes = settings.sensitive_path_prefixes if settings is not None else []
        subject = extract_rate_limit_subject(request, trusted_proxies, sensitive_prefixes)
        request.state.rate_limit_subject = subject

        policies = registry.resolve(subject)
        charged_keys: set[str] = getattr(request.state, "rate_limit_charged_keys", set())
        request.state.rate_limit_charged_keys = charged_keys

        try:
            result = await engine.evaluate_policies(
                policies=policies,
                subject=subject,
                charged_keys=charged_keys,
            )
        except StorageUnavailableError as exc:
            request_id = _get_request_id(request)
            return JSONResponse(
                status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
                content=build_error_response(
                    request_id=request_id,
                    code="STORAGE_UNAVAILABLE",
                    message=str(exc),
                    details={"retry_after": exc.retry_after},
                ),
                headers={"Retry-After": str(exc.retry_after), "X-Request-ID": request_id},
            )

        if not result.allowed:
            request_id = _get_request_id(request)
            headers = result.to_headers()
            headers["X-Request-ID"] = request_id
            primary = result.primary_decision
            logger.warning(
                "Rate limit exceeded in middleware",
                extra={
                    "path": request.url.path,
                    "method": request.method,
                    "policy_id": primary.policy_id if primary else "unknown",
                    "retry_after": headers.get("Retry-After", "1"),
                },
            )
            return JSONResponse(
                status_code=status.HTTP_429_TOO_MANY_REQUESTS,
                content=build_error_response(
                    request_id=request_id,
                    code="RATE_LIMIT_EXCEEDED",
                    message=(
                        f"Rate limit exceeded for policy "
                        f"'{primary.policy_id if primary else 'default'}'."
                    ),
                    details={
                        "limit": primary.limit if primary else 0,
                        "remaining": primary.remaining if primary else 0,
                        "retry_after": int(headers.get("Retry-After", "1")),
                        "policy": primary.policy_id if primary else "default",
                        "algorithm": primary.algorithm.value if primary else "unknown",
                    },
                ),
                headers=headers,
            )

        committed_pairs: list[tuple[RateLimitPolicy, RateLimitDecision]] = getattr(
            request.state, "rate_limit_committed_pairs", []
        )
        policy_by_id = {p.id: p for p in policies}
        for decision in result.decisions:
            if decision.policy_id in policy_by_id:
                committed_pairs.append((policy_by_id[decision.policy_id], decision))
        request.state.rate_limit_committed_pairs = committed_pairs

        response = await call_next(request)
        merge_rate_limit_headers(response, result)
        override_headers: Optional[dict[str, str]] = getattr(
            request.state, "rate_limit_override_headers", None
        )
        if override_headers:
            existing_rem = response.headers.get("RateLimit-Remaining")
            override_rem = override_headers.get("RateLimit-Remaining")
            should_apply = existing_rem is None
            if existing_rem is not None and override_rem is not None:
                try:
                    should_apply = int(override_rem) <= int(existing_rem)
                except ValueError:
                    should_apply = False
            if should_apply:
                for k, v in override_headers.items():
                    response.headers[k] = v
        return response
