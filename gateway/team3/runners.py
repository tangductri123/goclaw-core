"""SPEC-30 Team 3 runner structure; concrete behavior is intentionally additive."""
from __future__ import annotations

from typing import Any, Mapping

from pydantic import BaseModel, ConfigDict, Field

from gateway.atoms.base_runner import BaseAtomRunner


class Team3Input(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)
    payload: dict[str, Any] = Field(default_factory=dict)


class Team3Output(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)
    atom_id: str
    status: str = "initialized"
    payload: dict[str, Any]


class _Team3Runner(BaseAtomRunner):
    atom_id: str
    capabilities = frozenset({"read"})

    def run(self, event: Mapping[str, Any] | Team3Input) -> Team3Output:
        request = event if isinstance(event, Team3Input) else Team3Input.model_validate(event)
        return Team3Output(atom_id=self.atom_id, payload=request.payload)


class Atom13Runner(_Team3Runner):
    atom_id = "atom_13"


class Atom14Runner(_Team3Runner):
    atom_id = "atom_14"


class Atom15Runner(_Team3Runner):
    atom_id = "atom_15"


TEAM_3_RUNNERS: dict[str, type[_Team3Runner]] = {
    "atom_13": Atom13Runner,
    "atom_14": Atom14Runner,
    "atom_15": Atom15Runner,
}
