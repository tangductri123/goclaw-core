"""SPEC-33 PostgreSQL connection lifecycle for SQL-Bridge."""
from __future__ import annotations

import asyncio
import os
from contextlib import asynccontextmanager
from typing import Any, AsyncIterator

import asyncpg
from pydantic import BaseModel, ConfigDict, Field, SecretStr


class DatabaseSettings(BaseModel):
    """Validated runtime settings; secrets are read only from environment variables."""

    model_config = ConfigDict(strict=True, extra="forbid")
    database_url: SecretStr = Field(alias="DATABASE_URL")
    min_pool_size: int = Field(default=2, alias="DB_POOL_MIN", ge=1, le=50)
    max_pool_size: int = Field(default=10, alias="DB_POOL_MAX", ge=1, le=100)
    command_timeout_seconds: float = Field(default=10.0, alias="DB_COMMAND_TIMEOUT_SECONDS", gt=0, le=120)
    connect_timeout_seconds: float = Field(default=10.0, alias="DB_CONNECT_TIMEOUT_SECONDS", gt=0, le=120)
    retry_attempts: int = Field(default=3, alias="DB_RETRY_ATTEMPTS", ge=1, le=10)
    retry_base_delay_seconds: float = Field(default=0.25, alias="DB_RETRY_BASE_DELAY_SECONDS", gt=0, le=10)

    @classmethod
    def from_env(cls) -> "DatabaseSettings":
        raw: dict[str, Any] = {}
        for name in ("DATABASE_URL", "DB_POOL_MIN", "DB_POOL_MAX", "DB_COMMAND_TIMEOUT_SECONDS", "DB_CONNECT_TIMEOUT_SECONDS", "DB_RETRY_ATTEMPTS", "DB_RETRY_BASE_DELAY_SECONDS"):
            if (value := os.getenv(name)) is not None:
                raw[name] = value if name == "DATABASE_URL" else float(value) if "SECONDS" in name else int(value)
        if "DATABASE_URL" not in raw or not raw["DATABASE_URL"]:
            raise ValueError("DATABASE_URL must be provided by the runtime environment")
        return cls.model_validate(raw)


class PostgresManager:
    def __init__(self, settings: DatabaseSettings | None = None) -> None:
        self.settings = settings or DatabaseSettings.from_env()
        if self.settings.min_pool_size > self.settings.max_pool_size:
            raise ValueError("DB_POOL_MIN must not exceed DB_POOL_MAX")
        self._pool: asyncpg.Pool | None = None

    async def start(self) -> None:
        if self._pool is not None:
            return
        last_error: Exception | None = None
        for attempt in range(self.settings.retry_attempts):
            try:
                self._pool = await asyncpg.create_pool(
                    dsn=self.settings.database_url.get_secret_value(),
                    min_size=self.settings.min_pool_size,
                    max_size=self.settings.max_pool_size,
                    timeout=self.settings.connect_timeout_seconds,
                    command_timeout=self.settings.command_timeout_seconds,
                    server_settings={"application_name": "sql-bridge"},
                )
                await self.healthcheck()
                return
            except (OSError, asyncpg.PostgresError, asyncio.TimeoutError) as exc:
                last_error = exc
                if self._pool is not None:
                    await self._pool.close()
                    self._pool = None
                if attempt + 1 < self.settings.retry_attempts:
                    await asyncio.sleep(self.settings.retry_base_delay_seconds * (2**attempt))
        raise ConnectionError("PostgreSQL startup failed after retries") from last_error

    async def close(self) -> None:
        if self._pool is not None:
            await self._pool.close()
            self._pool = None

    async def healthcheck(self) -> bool:
        if self._pool is None:
            raise RuntimeError("PostgresManager is not started")
        value = await self._pool.fetchval("SELECT 1")
        return value == 1

    @asynccontextmanager
    async def acquire(self) -> AsyncIterator[asyncpg.Connection[Any]]:
        if self._pool is None:
            raise RuntimeError("PostgresManager is not started")
        async with self._pool.acquire() as connection:
            yield connection
