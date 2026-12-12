"""Per-route decorator integration for AegisGate rate limiting."""

from __future__ import annotations

import functools
import inspect
import typing
from typing import Any, Callable, Optional, TypeVar

from fastapi import Request, Response, status
from fastapi.concurrency import run_in_threadpool
from fastapi.responses import JSONResponse

from backend.algorithms.base import AlgorithmType, RateLimitDecision
from backend.algorithms.engine import EngineEvaluationResult, RateLimiterEngine
from backend.middleware.exceptions import _get_request_id
from backend.middleware.rate_limit import extract_rate_limit_subject, merge_rate_limit_headers
from backend.policies.models import PolicyScope, RateLimitPolicy
from backend.schemas.common import build_error_response

F = TypeVar("F", bound=Callable[..., Any])


def rate_limit(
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
) -> Callable[[F], F]:
    """Decorator enforcing a rate-limiting policy on a FastAPI route handler.

    Works on both async and sync route handlers, whether or not the handler
    explicitly declares `request: Request` or `response: Response`.
    """

    def decorator(func: F) -> F:
        pid = policy_id or f"route_{func.__module__}.{func.__name__}"
        pname = policy_name or f"Decorator limit for {func.__name__}"
        sig = inspect.signature(func)
        accepts_request = "request" in sig.parameters
        accepts_response = "response" in sig.parameters
        is_async = inspect.iscoroutinefunction(func)

        @functools.wraps(func)
        async def wrapper(*args: Any, **kwargs: Any) -> Any:
            request: Optional[Request] = kwargs.get("request")
            if request is None:
                for arg in args:
                    if isinstance(arg, Request):
                        request = arg
                        break

            response: Optional[Response] = kwargs.get("response")
            if response is None:
                for arg in args:
                    if isinstance(arg, Response):
                        response = arg
                        break

            if not accepts_request:
                kwargs.pop("request", None)
            if not accepts_response:
                kwargs.pop("response", None)

            eval_result: Optional[EngineEvaluationResult] = None
            if request is not None:
                engine: Optional[RateLimiterEngine] = getattr(
                    request.app.state, "rate_limiter_engine", None
                )
                settings = getattr(request.app.state, "settings", None)
                enabled = True if settings is None else settings.rate_limit_enabled
                if engine is not None and enabled:
                    trusted = (
                        settings.trusted_proxies if settings is not None else ["127.0.0.1", "::1"]
                    )
                    sensitive_prefixes = (
                        settings.sensitive_path_prefixes if settings is not None else []
                    )
                    subject = getattr(request.state, "rate_limit_subject", None) or (
                        extract_rate_limit_subject(request, trusted, sensitive_prefixes)
                    )
                    target = scope_target or (
                        None if scope == PolicyScope.GLOBAL else request.url.path
                    )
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
                    charged_keys: set[str] = getattr(
                        request.state, "rate_limit_charged_keys", set()
                    )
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
                        request_id = _get_request_id(request)
                        headers = eval_result.to_headers()
                        headers["X-Request-ID"] = request_id
                        primary = eval_result.primary_decision
                        return JSONResponse(
                            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
                            content=build_error_response(
                                request_id=request_id,
                                code="RATE_LIMIT_EXCEEDED",
                                message=f"Rate limit exceeded for policy '{pid}'.",
                                details={
                                    "limit": primary.limit if primary else quota,
                                    "remaining": primary.remaining if primary else 0,
                                    "retry_after": int(headers.get("Retry-After", "1")),
                                    "policy": pid,
                                    "algorithm": algorithm.value,
                                },
                            ),
                            headers=headers,
                        )

            result = await func(*args, **kwargs) if is_async else await run_in_threadpool(
                func, *args, **kwargs
            )
            if eval_result is not None and response is not None:
                merge_rate_limit_headers(response, eval_result)
            elif eval_result is not None and isinstance(result, Response):
                merge_rate_limit_headers(result, eval_result)
            elif eval_result is not None and request is not None:
                request.state.rate_limit_override_headers = eval_result.to_headers()
            return result

        # Resolve postponed annotations (`from __future__ import annotations`) in the
        # wrapped endpoint's globals so FastAPI never treats them as unresolved ForwardRefs.
        try:
            resolved_hints = typing.get_type_hints(func, include_extras=True)
        except Exception:
            resolved_hints = {}

        params = [
            p.replace(annotation=resolved_hints.get(p.name, p.annotation))
            for p in sig.parameters.values()
        ]
        if not accepts_request:
            req_param = inspect.Parameter(
                "request",
                kind=inspect.Parameter.KEYWORD_ONLY,
                annotation=Request,
            )
            kw_only_idx = next(
                (i for i, p in enumerate(params) if p.kind == inspect.Parameter.VAR_KEYWORD),
                len(params),
            )
            params.insert(kw_only_idx, req_param)
            resolved_hints["request"] = Request

        wrapper.__annotations__ = resolved_hints
        wrapper.__signature__ = sig.replace(  # type: ignore[attr-defined]
            parameters=params,
            return_annotation=resolved_hints.get("return", sig.return_annotation),
        )

        return wrapper  # type: ignore[return-value]

    return decorator
