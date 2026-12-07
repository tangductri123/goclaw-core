"""SPEC-30 structured JSON dispatcher for routing requests to Atoms."""
from __future__ import annotations

import inspect
from typing import Any, Mapping

from pydantic import BaseModel, ConfigDict, Field

from gateway.atoms.base_runner import BaseAtomRunner
from gateway.mesh_registry import MeshRegistry, REGISTRY


class MeshRequest(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)

    request_id: str = Field(min_length=1)
    atom_id: str = Field(min_length=1)
    payload: dict[str, Any]


class MeshResponse(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)

    request_id: str
    atom_id: str
    status: str
    result: Any = None
    error: str | None = None


class MeshDispatcher:
    def __init__(self, registry: MeshRegistry = REGISTRY) -> None:
        self._registry = registry
        self._runners: dict[str, BaseAtomRunner] = {}

    def attach(self, atom_id: str, runner: BaseAtomRunner, team_id: str, capabilities: frozenset[str] | None = None) -> None:
        self._runners[atom_id] = runner
        self._registry.beat(atom_id, team_id, capabilities=capabilities or runner.capabilities)

    async def dispatch(self, request: MeshRequest | Mapping[str, Any]) -> MeshResponse:
        req = request if isinstance(request, MeshRequest) else MeshRequest.model_validate(request)
        runner = self._runners.get(req.atom_id)
        if runner is None:
            return MeshResponse(request_id=req.request_id, atom_id=req.atom_id, status="not_found", error="atom is not attached")
        try:
            result = runner.run(req.payload)
            if inspect.isawaitable(result):
                result = await result
            self._registry.beat(req.atom_id, self._registry.get(req.atom_id).team_id if self._registry.get(req.atom_id) else "unknown", capabilities=runner.capabilities)
            encoded = result.model_dump(mode="json") if isinstance(result, BaseModel) else result
            return MeshResponse(request_id=req.request_id, atom_id=req.atom_id, status="ok", result=encoded)
        except Exception as exc:
            return MeshResponse(request_id=req.request_id, atom_id=req.atom_id, status="error", error=f"{type(exc).__name__}: {exc}")


def attach_team3(dispatcher: MeshDispatcher) -> tuple[str, ...]:
    """Instantiate and attach Team 3 (Atoms 13-15) to a dispatcher."""
    from gateway.team3.runners import TEAM_3_RUNNERS

    attached: list[str] = []
    for atom_id, runner_type in TEAM_3_RUNNERS.items():
        dispatcher.attach(atom_id, runner_type(), team_id="team_3")
        attached.append(atom_id)
    return tuple(attached)

DEFAULT_DISPATCHER = MeshDispatcher()
TEAM3_ATTACHED = attach_team3(DEFAULT_DISPATCHER)
