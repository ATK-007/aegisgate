"""Asynchronous SQLAlchemy database engine, pooling, and transaction management."""

from __future__ import annotations

import logging
import time
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from typing import Any, Optional

from fastapi import Request
from sqlalchemy import text
from sqlalchemy.ext.asyncio import (
    AsyncEngine,
    AsyncSession,
    async_sessionmaker,
    create_async_engine,
)
from sqlalchemy.pool import StaticPool

logger = logging.getLogger(__name__)


class DatabaseManager:
    """Manages async SQLAlchemy engine, connection pooling, and transactions."""

    def __init__(
        self,
        database_url: str,
        pool_size: int = 10,
        max_overflow: int = 20,
        echo: bool = False,
    ) -> None:
        if not database_url:
            raise ValueError("database_url must be provided.")
        self._database_url = database_url
        is_sqlite = database_url.startswith("sqlite")

        engine_kwargs: dict[str, Any] = {"echo": echo, "future": True}
        if is_sqlite:
            if ":memory:" in database_url:
                engine_kwargs["poolclass"] = StaticPool
                engine_kwargs["connect_args"] = {"check_same_thread": False}
        else:
            engine_kwargs["pool_size"] = pool_size
            engine_kwargs["max_overflow"] = max_overflow
            engine_kwargs["pool_pre_ping"] = True

        self._engine: AsyncEngine = create_async_engine(database_url, **engine_kwargs)
        self._session_factory: async_sessionmaker[AsyncSession] = async_sessionmaker(
            bind=self._engine,
            class_=AsyncSession,
            expire_on_commit=False,
            autoflush=False,
        )

    @property
    def engine(self) -> AsyncEngine:
        return self._engine

    @property
    def session_factory(self) -> async_sessionmaker[AsyncSession]:
        return self._session_factory

    @asynccontextmanager
    async def session_scope(self) -> AsyncIterator[AsyncSession]:
        """Yield a transactional AsyncSession, committing on exit or rolling back on error."""
        async with self._session_factory() as session:
            try:
                yield session
                await session.commit()
            except Exception:
                await session.rollback()
                raise

    async def health_check(self) -> dict[str, Any]:
        """Verify database connectivity via SELECT 1 and measure latency."""
        start = time.perf_counter()
        try:
            async with self._engine.connect() as conn:
                await conn.execute(text("SELECT 1"))
            latency_ms = round((time.perf_counter() - start) * 1000, 3)
            return {
                "backend": "database",
                "status": "healthy",
                "latency_ms": latency_ms,
            }
        except Exception as exc:
            latency_ms = round((time.perf_counter() - start) * 1000, 3)
            logger.warning("Database health check failed: %s", type(exc).__name__)
            return {
                "backend": "database",
                "status": "unhealthy",
                "latency_ms": latency_ms,
                "error": type(exc).__name__,
            }

    async def dispose(self) -> None:
        """Close connection pool cleanly on application shutdown."""
        await self._engine.dispose()


async def get_db_session(request: Request) -> AsyncIterator[AsyncSession]:
    """FastAPI dependency yielding a request-scoped database session."""
    db_manager: Optional[DatabaseManager] = getattr(request.app.state, "db_manager", None)
    if db_manager is None:
        raise RuntimeError("DatabaseManager is not configured on app.state.")
    async with db_manager.session_scope() as session:
        yield session
