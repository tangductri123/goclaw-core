"""Atom 05: deterministic anomaly detection at the gateway boundary."""
from __future__ import annotations

from collections import defaultdict, deque
from datetime import datetime, timedelta, timezone
from hashlib import sha256
import re
from typing import Any, Mapping

from pydantic import BaseModel, ConfigDict, Field, field_validator

from gateway.atoms.base_runner import BaseAtomRunner

_SECRET = re.compile(
    r"(?i)(authorization|token|password|secret|api[_-]?key|cookie)\s*[:=]\s*[^,;\s]+"
)


class ErrorSignal(BaseModel):
    model_config = ConfigDict(extra="ignore", populate_by_name=True)

    id: str = ""
    occurred_at: datetime = Field(alias="occurredAt")
    service: str
    environment: str
    severity: str
    message: str
    error_type: str | None = Field(default=None, alias="errorType")
    stack: str | None = None
    metadata: dict[str, Any] = Field(default_factory=dict)

    @field_validator("occurred_at")
    @classmethod
    def aware(cls, value: datetime) -> datetime:
        if value.tzinfo is None:
            return value.replace(tzinfo=timezone.utc)
        return value.astimezone(timezone.utc)


class Atom05Policy(BaseModel):
    model_config = ConfigDict(extra="forbid")

    window_seconds: int = Field(default=300, ge=1)
    threshold: int = Field(default=5, ge=1)
    cooldown_seconds: int = Field(default=300, ge=0)
    production_only: bool = False


class AnomalySignal(BaseModel):
    model_config = ConfigDict(frozen=True)

    status: str
    fingerprint: str
    reason: str | None = None
    service: str
    environment: str
    occurred_at: datetime


class Atom05AnomalySignalReconRunner(BaseAtomRunner):
    capabilities = frozenset({"read"})

    def __init__(self, policy: Atom05Policy | None = None) -> None:
        self.policy = policy or Atom05Policy()
        self._windows: dict[str, deque[datetime]] = defaultdict(deque)
        self._alerted: dict[str, datetime] = {}

    @staticmethod
    def _redact(value: str) -> str:
        return _SECRET.sub(lambda match: f"{match.group(1)}=<redacted>", value)

    def _fingerprint(self, event: ErrorSignal) -> str:
        basis = (
            f"{event.service}|{event.environment}|{event.error_type or ''}|"
            f"{self._redact(event.message)}"
        )
        return sha256(basis.encode()).hexdigest()[:16]

    def run(self, event: Mapping[str, Any] | ErrorSignal) -> AnomalySignal:
        signal = event if isinstance(event, ErrorSignal) else ErrorSignal.model_validate(event)
        fingerprint = self._fingerprint(signal)
        now = signal.occurred_at
        window = self._windows[fingerprint]
        cutoff = now - timedelta(seconds=self.policy.window_seconds)
        while window and window[0] < cutoff:
            window.popleft()
        window.append(now)

        if self.policy.production_only and signal.environment != "production":
            status = "ignored"
        elif len(window) < self.policy.threshold:
            status = "ignored"
        else:
            last = self._alerted.get(fingerprint)
            if last and now - last < timedelta(seconds=self.policy.cooldown_seconds):
                return AnomalySignal(
                    status="suppressed", fingerprint=fingerprint, reason="cooldown",
                    service=signal.service, environment=signal.environment, occurred_at=now,
                )
            self._alerted[fingerprint] = now
            return AnomalySignal(
                status="alerted", fingerprint=fingerprint, reason="error_rate_spike",
                service=signal.service, environment=signal.environment, occurred_at=now,
            )
        return AnomalySignal(
            status=status, fingerprint=fingerprint, service=signal.service,
            environment=signal.environment, occurred_at=now,
        )

    async def on_error(self, event: Mapping[str, Any] | ErrorSignal) -> AnomalySignal:
        return self.run(event)
