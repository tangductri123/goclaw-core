"""Atom 10: deterministic, budget-bounded knowledge-graph context digests."""
from __future__ import annotations

import hashlib
import json
import unicodedata
from typing import Any, Literal, Mapping

from pydantic import BaseModel, ConfigDict, Field, field_validator

from gateway.atoms.base_runner import BaseAtomRunner


class MemoryNode(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True, populate_by_name=True)

    id: str = Field(min_length=1)
    kind: str = Field(min_length=1)
    label: str = Field(min_length=1)
    content: str = ""
    importance: float = Field(default=0.0, ge=0.0, le=1.0)


class MemoryEdge(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True, populate_by_name=True)

    source_id: str = Field(alias="sourceId", min_length=1)
    target_id: str = Field(alias="targetId", min_length=1)
    relation: str = Field(min_length=1)
    weight: float = Field(default=1.0, ge=0.0)


class MemoryCompactorInput(BaseModel):
    """Validated input snapshot and deterministic compaction policy."""

    model_config = ConfigDict(extra="forbid", frozen=True, populate_by_name=True)

    graph_revision: str = Field(alias="graphRevision", min_length=1)
    nodes: tuple[MemoryNode, ...] = ()
    edges: tuple[MemoryEdge, ...] = ()
    max_tokens: int = Field(alias="maxTokens", ge=1)
    format: Literal["markdown", "json"] = "json"

    @field_validator("graph_revision")
    @classmethod
    def normalize_revision(cls, value: str) -> str:
        return unicodedata.normalize("NFC", value.strip())


class MemoryCompactorOutput(BaseModel):
    """Canonical digest and accounting metadata."""

    model_config = ConfigDict(extra="forbid", frozen=True, populate_by_name=True)

    schema_version: str = Field(default="1", alias="schemaVersion")
    graph_revision: str = Field(alias="graphRevision")
    format: Literal["markdown", "json"]
    digest: str
    selected_node_count: int = Field(alias="selectedNodeCount", ge=0)
    selected_edge_count: int = Field(alias="selectedEdgeCount", ge=0)
    omitted_node_count: int = Field(alias="omittedNodeCount", ge=0)
    omitted_edge_count: int = Field(alias="omittedEdgeCount", ge=0)
    truncated: bool
    digest_hash: str = Field(alias="digestHash", min_length=64, max_length=64)


class Atom10MemoryCompactorRunner(BaseAtomRunner):
    capabilities = frozenset({"read"})

    @staticmethod
    def _clean(value: str) -> str:
        return unicodedata.normalize("NFC", value.replace("\x00", "").replace("\r\n", "\n").strip())

    @classmethod
    def _canonical_nodes(cls, nodes: tuple[MemoryNode, ...]) -> list[MemoryNode]:
        seen: dict[str, MemoryNode] = {}
        for node in nodes:
            normalized = node.model_copy(update={"label": cls._clean(node.label), "content": cls._clean(node.content)})
            if node.id in seen and seen[node.id] != normalized:
                raise ValueError(f"conflicting duplicate node: {node.id}")
            seen[node.id] = normalized
        return sorted(seen.values(), key=lambda n: (-n.importance, n.kind, n.id))

    @staticmethod
    def _canonical_edges(edges: tuple[MemoryEdge, ...]) -> list[MemoryEdge]:
        unique = {(e.source_id, e.target_id, e.relation): e for e in edges}
        return sorted(unique.values(), key=lambda e: (e.source_id, e.target_id, e.relation, -e.weight))

    @staticmethod
    def _json(nodes: list[MemoryNode], edges: list[MemoryEdge]) -> str:
        payload = {"nodes": [n.model_dump(by_alias=True, exclude_none=True) for n in nodes], "edges": [e.model_dump(by_alias=True) for e in edges]}
        return json.dumps(payload, ensure_ascii=False, sort_keys=True, separators=(",", ":"))

    @staticmethod
    def _markdown(nodes: list[MemoryNode], edges: list[MemoryEdge]) -> str:
        lines = ["# Context Digest", "", "## Nodes"]
        for node in nodes:
            content = f": {node.content}" if node.content else ""
            lines.append(f"- {node.id} [{node.kind}] {node.label}{content}")
        lines.extend(["", "## Edges"])
        for edge in edges:
            lines.append(f"- {edge.source_id} --{edge.relation}--> {edge.target_id}")
        return "\n".join(lines)

    def run(self, event: Mapping[str, Any] | MemoryCompactorInput) -> MemoryCompactorOutput:
        request = event if isinstance(event, MemoryCompactorInput) else MemoryCompactorInput.model_validate(event)
        nodes = self._canonical_nodes(request.nodes)
        edges = self._canonical_edges(request.edges)
        selected: list[MemoryNode] = []
        selected_ids: set[str] = set()
        for node in nodes:
            candidate = selected + [node]
            candidate_edges = [e for e in edges if e.source_id in {n.id for n in candidate} and e.target_id in {n.id for n in candidate}]
            rendered = self._render(request.format, candidate, candidate_edges)
            if len(rendered) <= request.max_tokens:
                selected.append(node)
                selected_ids.add(node.id)
        selected_edges = [e for e in edges if e.source_id in selected_ids and e.target_id in selected_ids]
        digest = self._render(request.format, selected, selected_edges)
        canonical = digest.encode("utf-8")
        return MemoryCompactorOutput(
            graphRevision=request.graph_revision, format=request.format, digest=digest,
            selectedNodeCount=len(selected), selectedEdgeCount=len(selected_edges),
            omittedNodeCount=len(nodes) - len(selected), omittedEdgeCount=len(edges) - len(selected_edges),
            truncated=len(selected) < len(nodes) or len(selected_edges) < len(edges),
            digestHash=hashlib.sha256(canonical).hexdigest(),
        )

    def _render(self, format: Literal["markdown", "json"], nodes: list[MemoryNode], edges: list[MemoryEdge]) -> str:
        return self._markdown(nodes, edges) if format == "markdown" else self._json(nodes, edges)
