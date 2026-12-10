"""BWI-324 (Operad-Wire): Colored-operad port type, dimensional unit, and trust-tier verifier."""

from __future__ import annotations

import json
from collections import deque
from dataclasses import dataclass, field
from typing import Any

from .rust_core import sha256_hex

TRUST_TIER_RANK: dict[str, int] = {
    "T0": 0,  # Untrusted / external
    "T1": 1,  # Sanitized / sandboxed
    "T2": 2,  # Verified / signed
    "T3": 3,  # Trusted / root
}


def trust_rank(tier: str) -> int:
    """Return numeric rank for trust tier T0..T3."""
    if tier not in TRUST_TIER_RANK:
        raise ValueError(f"Unknown trust tier {tier!r}; expected one of T0, T1, T2, T3.")
    return TRUST_TIER_RANK[tier]


@dataclass(frozen=True)
class PortSpec:
    """Typed, unit-annotated, trust-bounded operad port."""

    name: str
    dtype: str
    unit: str = "dimensionless"
    trust_tier: str = "T0"
    required: bool = True

    def __post_init__(self) -> None:
        trust_rank(self.trust_tier)

    def to_dict(self) -> dict[str, Any]:
        return {
            "name": self.name,
            "dtype": self.dtype,
            "unit": self.unit,
            "trust_tier": self.trust_tier,
            "required": self.required,
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> PortSpec:
        return cls(
            name=str(data["name"]),
            dtype=str(data["dtype"]),
            unit=str(data.get("unit", "dimensionless")),
            trust_tier=str(data.get("trust_tier", "T0")),
            required=bool(data.get("required", True)),
        )


@dataclass(frozen=True)
class OperadNode:
    """An operad morphism with multi-input ports and typed output ports."""

    node_id: str
    inputs: tuple[PortSpec, ...] = ()
    outputs: tuple[PortSpec, ...] = ()

    def input_map(self) -> dict[str, PortSpec]:
        return {p.name: p for p in self.inputs}

    def output_map(self) -> dict[str, PortSpec]:
        return {p.name: p for p in self.outputs}

    def to_dict(self) -> dict[str, Any]:
        return {
            "node_id": self.node_id,
            "inputs": [p.to_dict() for p in self.inputs],
            "outputs": [p.to_dict() for p in self.outputs],
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> OperadNode:
        return cls(
            node_id=str(data["node_id"]),
            inputs=tuple(PortSpec.from_dict(p) for p in data.get("inputs", ())),
            outputs=tuple(PortSpec.from_dict(p) for p in data.get("outputs", ())),
        )


@dataclass(frozen=True)
class WireEdge:
    """Directed wire connecting an output port to an input port."""

    src_node: str
    src_port: str
    dst_node: str
    dst_port: str

    def to_dict(self) -> dict[str, str]:
        return {
            "src_node": self.src_node,
            "src_port": self.src_port,
            "dst_node": self.dst_node,
            "dst_port": self.dst_port,
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> WireEdge:
        return cls(
            src_node=str(data["src_node"]),
            src_port=str(data["src_port"]),
            dst_node=str(data["dst_node"]),
            dst_port=str(data["dst_port"]),
        )


@dataclass(frozen=True)
class WiringViolation:
    """Structured operad composition violation."""

    code: str
    message: str
    edge: WireEdge | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "code": self.code,
            "message": self.message,
            "edge": self.edge.to_dict() if self.edge is not None else None,
        }


@dataclass(frozen=True)
class WiringReport:
    """Deterministic result of verifying an operad wiring diagram."""

    valid: bool
    violations: tuple[WiringViolation, ...] = ()
    topo_order: tuple[str, ...] = ()
    effective_trust_tier: str = "T0"
    wiring_digest: str = ""
    open_inputs: tuple[str, ...] = ()
    open_outputs: tuple[str, ...] = ()

    def to_dict(self) -> dict[str, Any]:
        return {
            "valid": self.valid,
            "violations": [v.to_dict() for v in self.violations],
            "topo_order": list(self.topo_order),
            "effective_trust_tier": self.effective_trust_tier,
            "wiring_digest": self.wiring_digest,
            "open_inputs": list(self.open_inputs),
            "open_outputs": list(self.open_outputs),
        }


@dataclass(frozen=True)
class OperadPipeline:
    """A colored-operad wiring diagram of nodes and directed port wires."""

    name: str
    nodes: tuple[OperadNode, ...] = ()
    edges: tuple[WireEdge, ...] = ()
    metadata: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return {
            "name": self.name,
            "nodes": [n.to_dict() for n in self.nodes],
            "edges": [e.to_dict() for e in self.edges],
            "metadata": self.metadata,
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> OperadPipeline:
        return cls(
            name=str(data.get("name", "pipeline")),
            nodes=tuple(OperadNode.from_dict(n) for n in data.get("nodes", ())),
            edges=tuple(WireEdge.from_dict(e) for e in data.get("edges", ())),
            metadata=dict(data.get("metadata", {})),
        )


def _canonical_wiring_digest(pipeline: OperadPipeline) -> str:
    canonical = json.dumps(pipeline.to_dict(), sort_keys=True, separators=(",", ":"))
    return sha256_hex(canonical.encode("utf-8"), prefer_rust=False)


def verify_wiring(pipeline: OperadPipeline, *, require_closed_inputs: bool = False) -> WiringReport:
    """Verify port types, dimensional units, trust tiers, arity, and acyclicity."""
    violations: list[WiringViolation] = []
    node_map: dict[str, OperadNode] = {}

    for node in pipeline.nodes:
        if node.node_id in node_map:
            violations.append(
                WiringViolation("OW001-DUPLICATE-NODE", f"Duplicate node_id {node.node_id!r}.")
            )
        node_map[node.node_id] = node

    bound_inputs: dict[tuple[str, str], int] = {}
    used_outputs: set[tuple[str, str]] = set()
    adj: dict[str, list[str]] = {nid: [] for nid in node_map}
    indegree: dict[str, int] = {nid: 0 for nid in node_map}

    for edge in pipeline.edges:
        src_node = node_map.get(edge.src_node)
        dst_node = node_map.get(edge.dst_node)
        if src_node is None:
            violations.append(
                WiringViolation(
                    "OW002-MISSING-NODE",
                    f"Source node {edge.src_node!r} not found.",
                    edge,
                )
            )
            continue
        if dst_node is None:
            violations.append(
                WiringViolation(
                    "OW002-MISSING-NODE",
                    f"Destination node {edge.dst_node!r} not found.",
                    edge,
                )
            )
            continue

        src_port = src_node.output_map().get(edge.src_port)
        dst_port = dst_node.input_map().get(edge.dst_port)
        if src_port is None:
            violations.append(
                WiringViolation(
                    "OW003-MISSING-PORT",
                    f"Output port {edge.src_node}.{edge.src_port} not found.",
                    edge,
                )
            )
            continue
        if dst_port is None:
            violations.append(
                WiringViolation(
                    "OW003-MISSING-PORT",
                    f"Input port {edge.dst_node}.{edge.dst_port} not found.",
                    edge,
                )
            )
            continue

        if dst_port.dtype != "Any" and src_port.dtype != dst_port.dtype:
            violations.append(
                WiringViolation(
                    "OW004-TYPE-MISMATCH",
                    f"Type mismatch {src_port.dtype!r} -> {dst_port.dtype!r}.",
                    edge,
                )
            )

        if src_port.unit != dst_port.unit:
            violations.append(
                WiringViolation(
                    "OW005-UNIT-MISMATCH",
                    f"Dimensional unit mismatch {src_port.unit!r} -> {dst_port.unit!r}.",
                    edge,
                )
            )

        if trust_rank(src_port.trust_tier) < trust_rank(dst_port.trust_tier):
            violations.append(
                WiringViolation(
                    "OW006-TRUST-VIOLATION",
                    (
                        f"Trust tier {src_port.trust_tier} below required "
                        f"{dst_port.trust_tier} on {edge.dst_node}.{edge.dst_port}."
                    ),
                    edge,
                )
            )

        key_in = (edge.dst_node, edge.dst_port)
        bound_inputs[key_in] = bound_inputs.get(key_in, 0) + 1
        if bound_inputs[key_in] > 1:
            violations.append(
                WiringViolation(
                    "OW007-DUPLICATE-INPUT-WIRE",
                    f"Input port {edge.dst_node}.{edge.dst_port} wired multiple times.",
                    edge,
                )
            )

        used_outputs.add((edge.src_node, edge.src_port))
        adj[edge.src_node].append(edge.dst_node)
        indegree[edge.dst_node] += 1

    # Kahn topological sort
    queue: deque[str] = deque(sorted(nid for nid, deg in indegree.items() if deg == 0))
    topo: list[str] = []
    while queue:
        cur = queue.popleft()
        topo.append(cur)
        for nxt in sorted(adj[cur]):
            indegree[nxt] -= 1
            if indegree[nxt] == 0:
                queue.append(nxt)

    if len(topo) != len(node_map):
        violations.append(
            WiringViolation("OW008-CYCLE-DETECTED", "Operad wiring graph contains a cycle.")
        )

    open_inputs: list[str] = []
    open_outputs: list[str] = []
    for nid in sorted(node_map):
        node = node_map[nid]
        for p in node.inputs:
            if (nid, p.name) not in bound_inputs:
                open_inputs.append(f"{nid}.{p.name}")
                if require_closed_inputs and p.required:
                    violations.append(
                        WiringViolation(
                            "OW009-UNBOUND-REQUIRED-INPUT",
                            f"Required input port {nid}.{p.name} is unbound.",
                        )
                    )
        for p in node.outputs:
            if (nid, p.name) not in used_outputs:
                open_outputs.append(f"{nid}.{p.name}")

    # Effective trust tier is the minimum output trust tier across open outputs (or all outputs)
    tiers: list[int] = []
    for node in pipeline.nodes:
        for p in node.outputs:
            if not open_outputs or f"{node.node_id}.{p.name}" in open_outputs:
                tiers.append(trust_rank(p.trust_tier))
    min_rank = min(tiers) if tiers else 0
    rank_to_tier = {v: k for k, v in TRUST_TIER_RANK.items()}

    return WiringReport(
        valid=len(violations) == 0,
        violations=tuple(violations),
        topo_order=tuple(topo),
        effective_trust_tier=rank_to_tier[min_rank],
        wiring_digest=_canonical_wiring_digest(pipeline),
        open_inputs=tuple(open_inputs),
        open_outputs=tuple(open_outputs),
    )


def compose_operads(
    outer_name: str,
    left: OperadPipeline,
    right: OperadPipeline,
    bridge_edges: tuple[WireEdge, ...],
) -> OperadPipeline:
    """Associatively compose two operad pipelines via explicit bridge edges."""
    return OperadPipeline(
        name=outer_name,
        nodes=left.nodes + right.nodes,
        edges=left.edges + right.edges + bridge_edges,
        metadata={"composed_from": [left.name, right.name]},
    )
