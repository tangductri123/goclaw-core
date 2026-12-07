"""SPEC-30 heartbeat registry for gateway Atoms."""
from __future__ import annotations

from datetime import datetime, timezone
from threading import RLock
from typing import Final
from uuid import UUID

from pydantic import BaseModel, ConfigDict, Field


class Heartbeat(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True, frozen=True)

    atom_id: str = Field(min_length=1)
    team_id: str = Field(min_length=1)
    status: str = Field(min_length=1)
    capabilities: frozenset[str] = frozenset()
    observed_at: datetime


class MeshRegistry:
    """Thread-safe in-memory liveness registry with JSON-safe snapshots."""

    def __init__(self) -> None:
        self._heartbeats: dict[str, Heartbeat] = {}
        self._lock = RLock()

    def register(self, heartbeat: Heartbeat) -> None:
        with self._lock:
            self._heartbeats[heartbeat.atom_id] = heartbeat

    def beat(self, atom_id: str, team_id: str, status: str = "healthy", capabilities: frozenset[str] = frozenset()) -> Heartbeat:
        heartbeat = Heartbeat(atom_id=atom_id, team_id=team_id, status=status, capabilities=capabilities, observed_at=datetime.now(timezone.utc))
        self.register(heartbeat)
        return heartbeat

    def get(self, atom_id: str) -> Heartbeat | None:
        with self._lock:
            return self._heartbeats.get(atom_id)

    def snapshot(self) -> tuple[dict[str, object], ...]:
        with self._lock:
            return tuple(item.model_dump(mode="json") for item in self._heartbeats.values())

    def clear(self) -> None:
        with self._lock:
            self._heartbeats.clear()


REGISTRY: Final[MeshRegistry] = MeshRegistry()
