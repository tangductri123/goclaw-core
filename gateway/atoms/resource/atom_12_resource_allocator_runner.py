"""Atom 12: deterministic resource allocation using the 37-K weighted math contract."""
from __future__ import annotations

from decimal import Decimal, ROUND_DOWN, ROUND_HALF_UP
from typing import Any, Callable, Mapping

from pydantic import BaseModel, ConfigDict, Field, field_validator

from gateway.atoms.base_runner import BaseAtomRunner


_MONEY_QUANTUM = Decimal("0.01")


class ResourceDemand(BaseModel):
    """A consumer's bounded, weighted demand for one resource pool."""

    model_config = ConfigDict(extra="forbid", frozen=True, populate_by_name=True)

    consumer_id: str = Field(alias="consumerId", min_length=1)
    weight: Decimal = Field(default=Decimal("1"), gt=0)
    minimum: Decimal = Field(default=Decimal("0"), ge=0)
    maximum: Decimal | None = Field(default=None, ge=0)

    @field_validator("maximum")
    @classmethod
    def max_not_below_minimum(cls, value: Decimal | None, info: Any) -> Decimal | None:
        minimum = info.data.get("minimum")
        if value is not None and minimum is not None and value < minimum:
            raise ValueError("maximum must be greater than or equal to minimum")
        return value


class ResourceAllocationInput(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True, populate_by_name=True)

    request_id: str = Field(alias="requestId", min_length=1)
    available: Decimal = Field(ge=0)
    demands: tuple[ResourceDemand, ...] = Field(min_length=1)
    precision: int = Field(default=2, ge=0, le=6)


class Allocation(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True, populate_by_name=True)

    consumer_id: str = Field(alias="consumerId")
    amount: Decimal = Field(ge=0)


class ResourceAllocationOutput(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True, populate_by_name=True)

    schema_version: str = Field(default="1", alias="schemaVersion")
    request_id: str = Field(alias="requestId")
    allocations: tuple[Allocation, ...]
    allocated: Decimal = Field(ge=0)
    unallocated: Decimal = Field(ge=0)
    minimums_satisfied: bool = Field(alias="minimumsSatisfied")
    extension_errors: tuple[str, ...] = Field(default=(), alias="extensionErrors")


class Atom12ResourceAllocatorRunner(BaseAtomRunner):
    """Allocate a finite pool by weighted capped water-filling.

    The core is pure/deterministic. Team 2 and Team 4 integrations are additive
    hooks and are deliberately isolated so an extension can never break the core.
    """

    capabilities = frozenset({"read", "allocate"})

    def __init__(self, *, team2_hook: Callable[[ResourceAllocationOutput], Any] | None = None,
                 team4_hook: Callable[[ResourceAllocationOutput], Any] | None = None) -> None:
        self._extensions = tuple(h for h in (team2_hook, team4_hook) if h is not None)

    @staticmethod
    def _quantize(value: Decimal, precision: int) -> Decimal:
        quantum = Decimal(1).scaleb(-precision)
        return value.quantize(quantum, rounding=ROUND_DOWN)

    def _allocate(self, request: ResourceAllocationInput) -> ResourceAllocationOutput:
        precision = request.precision
        available = self._quantize(request.available, precision)
        demands = sorted(request.demands, key=lambda d: d.consumer_id)
        amounts = {d.consumer_id: Decimal("0") for d in demands}
        remaining = available

        # 37-K: satisfy floors first, then distribute residual proportionally
        # to weights, repeatedly removing consumers at their caps.
        floor_total = sum((d.minimum for d in demands), Decimal("0"))
        if floor_total <= remaining:
            for d in demands:
                amounts[d.consumer_id] = self._quantize(d.minimum, precision)
            remaining -= self._quantize(floor_total, precision)
        else:
            for d in demands:
                amounts[d.consumer_id] = self._quantize(remaining * d.minimum / floor_total, precision) if floor_total else Decimal("0")
            remaining = Decimal("0")

        active = {d.consumer_id for d in demands if d.maximum is None or amounts[d.consumer_id] < d.maximum}
        while remaining > 0 and active:
            weight_total = sum((d.weight for d in demands if d.consumer_id in active), Decimal("0"))
            if not weight_total:
                break
            distributed = Decimal("0")
            for d in demands:
                if d.consumer_id not in active:
                    continue
                share = self._quantize(remaining * d.weight / weight_total, precision)
                room = d.maximum - amounts[d.consumer_id] if d.maximum is not None else share
                add = min(share, room)
                amounts[d.consumer_id] += add
                distributed += add
                if d.maximum is not None and amounts[d.consumer_id] >= d.maximum:
                    active.remove(d.consumer_id)
            if distributed <= 0:
                break
            remaining -= distributed

        allocations = tuple(Allocation(consumerId=d.consumer_id, amount=amounts[d.consumer_id]) for d in demands)
        allocated = sum((a.amount for a in allocations), Decimal("0"))
        return ResourceAllocationOutput(requestId=request.request_id, allocations=allocations,
            allocated=allocated, unallocated=available - allocated,
            minimumsSatisfied=floor_total <= available)

    def run(self, event: Mapping[str, Any] | ResourceAllocationInput) -> ResourceAllocationOutput:
        request = event if isinstance(event, ResourceAllocationInput) else ResourceAllocationInput.model_validate(event)
        result = self._allocate(request)
        errors: list[str] = []
        for hook in self._extensions:
            try:
                hook(result)
            except Exception as exc:  # extension failures must not crash Atom 12
                errors.append(f"{type(exc).__name__}: {exc}")
        return result.model_copy(update={"extension_errors": tuple(errors)})
