"""Typed helpers for PostgreSQL outbox events and Redis Pub/Sub hints.

The producer must call append_event() using the same open asyncpg transaction
as the business write. This module never commits or rolls back that transaction.
"""
from __future__ import annotations

import json
import re
from collections.abc import Mapping
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any, Protocol
from uuid import UUID

import asyncpg

_TENANT_RE = re.compile(r"^[A-Za-z0-9_.-]{1,128}$")
_EVENT_RE = re.compile(r"^[a-z][a-z0-9_.-]{0,127}$")
_MAX_PAYLOAD_BYTES = 64 * 1024
_CHANNEL_PREFIX = "poke_gateway:events:"


class RedisPublisher(Protocol):
    async def publish(self, channel: str, message: str) -> int: ...


class EventIdConflict(ValueError):
    """An event ID already exists with different event contents."""


@dataclass(frozen=True)
class EventEnvelope:
    event_id: UUID
    tenant_id: str
    event_type: str
    payload: Mapping[str, Any]
    schema_version: int = 1
    correlation_id: str | None = None
    causation_id: str | None = None
    created_at: datetime | None = None

    def validated_payload_json(self) -> str:
        if not isinstance(self.event_id, UUID):
            raise TypeError("event_id must be a UUID")
        if not isinstance(self.tenant_id, str) or not _TENANT_RE.fullmatch(self.tenant_id):
            raise ValueError("tenant_id must be 1-128 letters, digits, underscore, dot, or hyphen")
        if not isinstance(self.event_type, str) or not _EVENT_RE.fullmatch(self.event_type):
            raise ValueError("event_type must be a lowercase event identifier")
        if type(self.schema_version) is not int or self.schema_version < 1:
            raise ValueError("schema_version must be a positive integer")
        if not isinstance(self.payload, Mapping):
            raise ValueError("payload must be a JSON object")
        for name, value in (("correlation_id", self.correlation_id), ("causation_id", self.causation_id)):
            if value is not None and not isinstance(value, str):
                raise TypeError(f"{name} must be a string or None")
        if self.created_at is not None and (
            not isinstance(self.created_at, datetime)
            or self.created_at.tzinfo is None
            or self.created_at.utcoffset() is None
        ):
            raise ValueError("created_at must be timezone-aware")

        encoded = json.dumps(
            self.payload,
            sort_keys=True,
            separators=(",", ":"),
            ensure_ascii=False,
            allow_nan=False,
        )
        if len(encoded.encode("utf-8")) > _MAX_PAYLOAD_BYTES:
            raise ValueError("event payload exceeds 64 KiB")
        return encoded


async def append_event(conn: asyncpg.Connection, event: EventEnvelope) -> UUID:
    """Insert idempotently into outbox_events.id; leave transaction ownership to caller."""
    payload_json = event.validated_payload_json()
    inserted_id = await conn.fetchval(
        """
        INSERT INTO event_mesh.outbox_events
            (id, tenant_id, event_type, schema_version, payload, correlation_id, causation_id)
        VALUES ($1, $2, $3, $4, $5::jsonb, $6, $7)
        ON CONFLICT (id) DO NOTHING
        RETURNING id
        """,
        event.event_id,
        event.tenant_id,
        event.event_type,
        event.schema_version,
        payload_json,
        event.correlation_id,
        event.causation_id,
    )
    if inserted_id is not None:
        if not isinstance(inserted_id, UUID):
            raise TypeError("outbox_events.id must be PostgreSQL uuid")
        return inserted_id

    existing = await conn.fetchrow(
        """
        SELECT tenant_id, event_type, schema_version, payload, correlation_id, causation_id
        FROM event_mesh.outbox_events
        WHERE id = $1
        """,
        event.event_id,
    )
    if existing is None:
        raise RuntimeError("conflicting outbox insert could not be read back")

    existing_payload = existing["payload"]
    if isinstance(existing_payload, str):
        existing_payload = json.loads(existing_payload)
    if (
        existing["tenant_id"] != event.tenant_id
        or existing["event_type"] != event.event_type
        or existing["schema_version"] != event.schema_version
        or existing_payload != json.loads(payload_json)
        or existing["correlation_id"] != event.correlation_id
        or existing["causation_id"] != event.causation_id
    ):
        raise EventIdConflict(f"event_id {event.event_id} already belongs to a different event")
    return event.event_id


async def publish_event_reference(
    redis: RedisPublisher,
    *,
    event_id: UUID,
    tenant_id: str,
    event_type: str,
    schema_version: int,
    created_at: datetime,
) -> int:
    """Publish a small reference; Redis subscriber count is not consumer acknowledgement."""
    if not isinstance(event_id, UUID):
        raise TypeError("event_id must be a UUID")
    if not isinstance(tenant_id, str) or not _TENANT_RE.fullmatch(tenant_id):
        raise ValueError("invalid tenant_id for Redis channel")
    if not isinstance(event_type, str) or not _EVENT_RE.fullmatch(event_type):
        raise ValueError("invalid event_type for Redis message")
    if type(schema_version) is not int or schema_version < 1:
        raise ValueError("schema_version must be a positive integer")
    if not isinstance(created_at, datetime) or created_at.tzinfo is None or created_at.utcoffset() is None:
        raise ValueError("created_at must be timezone-aware")

    message = json.dumps(
        {
            "event_id": str(event_id),
            "tenant_id": tenant_id,
            "event_type": event_type,
            "schema_version": schema_version,
            "created_at": created_at.astimezone(timezone.utc).isoformat(),
        },
        separators=(",", ":"),
        ensure_ascii=False,
    )
    return await redis.publish(f"{_CHANNEL_PREFIX}{tenant_id}", message)


async def publish_event_hint(redis: RedisPublisher, event: EventEnvelope) -> int:
    """Publish a hint for an already-committed event; relay workers should publish row references."""
    event.validated_payload_json()
    return await publish_event_reference(
        redis,
        event_id=event.event_id,
        tenant_id=event.tenant_id,
        event_type=event.event_type,
        schema_version=event.schema_version,
        created_at=event.created_at or datetime.now(timezone.utc),
    )
