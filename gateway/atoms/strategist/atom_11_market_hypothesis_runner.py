"""Atom 11: deterministic market-hypothesis synthesis."""
from __future__ import annotations
from datetime import datetime, timezone
from typing import Any, Callable, Mapping
from pydantic import BaseModel, ConfigDict, Field, field_validator
from gateway.atoms.base_runner import BaseAtomRunner

class MarketSignal(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True, populate_by_name=True)
    name: str = Field(min_length=1)
    direction: str = Field(min_length=1)
    strength: float = Field(ge=0.0, le=1.0)
    observation: str = Field(min_length=1)

class MarketHypothesisInput(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True, populate_by_name=True)
    request_id: str = Field(alias="requestId", min_length=1)
    market: str = Field(min_length=1)
    thesis: str = Field(min_length=1)
    signals: tuple[MarketSignal, ...] = Field(min_length=1)
    confidence: float = Field(ge=0.0, le=1.0)
    horizon: str = Field(min_length=1)
    risks: tuple[str, ...] = ()
    @field_validator("market", "thesis", "horizon")
    @classmethod
    def strip_text(cls, value: str) -> str:
        value = value.strip()
        if not value: raise ValueError("must not be blank")
        return value

class MarketHypothesisOutput(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True, populate_by_name=True)
    schema_version: str = Field(default="1", alias="schemaVersion")
    request_id: str = Field(alias="requestId")
    status: str
    market: str
    thesis: str
    confidence: float = Field(ge=0.0, le=1.0)
    horizon: str
    signal_count: int = Field(alias="signalCount", ge=0)
    risks: tuple[str, ...]
    generated_at: datetime = Field(alias="generatedAt")
    extension_errors: tuple[str, ...] = Field(default=(), alias="extensionErrors")

class Atom11MarketHypothesisRunner(BaseAtomRunner):
    capabilities = frozenset({"read", "strategize"})
    def __init__(self, *, extension_hooks: tuple[Callable[[MarketHypothesisOutput], Any], ...] = ()) -> None:
        self._extension_hooks = extension_hooks; self._tools: Mapping[str, Callable[..., Any]] = {}; self._booted = False; self._healthy = False
    def boot(self) -> None: self._booted = True; self._healthy = True
    def bind_tools(self, tools: Mapping[str, Callable[..., Any]] | None = None) -> None: self._tools = dict(tools or {})
    def healthcheck(self) -> bool: return self._booted and self._healthy
    def shutdown(self) -> None: self._healthy = False; self._booted = False; self._tools = {}
    def _build(self, request: MarketHypothesisInput) -> MarketHypothesisOutput:
        return MarketHypothesisOutput(requestId=request.request_id, status="proposed", market=request.market, thesis=request.thesis, confidence=request.confidence, horizon=request.horizon, signalCount=len(request.signals), risks=request.risks, generatedAt=datetime.now(timezone.utc))
    async def execute(self, input_data: Mapping[str, Any] | MarketHypothesisInput) -> MarketHypothesisOutput:
        """SPEC-30 execution hook."""
        request = input_data if isinstance(input_data, MarketHypothesisInput) else MarketHypothesisInput.model_validate(input_data)
        result = self._build(request); errors: list[str] = []
        for hook in self._extension_hooks:
            try: hook(result)
            except Exception as exc: errors.append(f"{type(exc).__name__}: {exc}")
        return result.model_copy(update={"extension_errors": tuple(errors)})
    def run(self, event: Mapping[str, Any] | MarketHypothesisInput) -> MarketHypothesisOutput:
        if not self.healthcheck(): self.boot()
        request = event if isinstance(event, MarketHypothesisInput) else MarketHypothesisInput.model_validate(event)
        result = self._build(request); errors: list[str] = []
        for hook in self._extension_hooks:
            try: hook(result)
            except Exception as exc: errors.append(f"{type(exc).__name__}: {exc}")
        return result.model_copy(update={"extension_errors": tuple(errors)})
