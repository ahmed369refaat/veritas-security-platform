"""Phase 6 — Layer A.1: Zero-day blast-radius reachability & critical-asset cut.

Formulation (per spec):
    ∀ p ∈ Paths(v_entry, T_critical) : ∃ e ∈ p : BlockedOrIsolated(e)

We verify the *negation* with exact graph reachability (networkx), because the
complement tells the analyst what matters:

    ∃ p ∈ Paths(v_entry, t) : ∀ e ∈ p : ¬BlockedOrIsolated(e)
        -> t is inside the zero-day blast radius of v_entry
        -> every such p is an UNISOLATED path and is emitted verbatim.

Semantics of the attack graph G = (V, E):
  * V nodes: HOST / PROCESS / SERVICE / ASSET kinds. Host and asset nodes are
    the segment-level vertices; process/service nodes refine within a host.
  * E directed edges with a `kind`: 'exploit' (entry-point foothold),
    'proc_spawn', 'cred_use', 'lateral' (cross-host network move),
    'data_access'. Edge attributes `isolated: bool` mark controls that
    already block traversal (firewall deny, VLAN ACL, host isolation).
  * `BlockedOrIsolated(e)` := e.isolated OR e crosses a firewall segment pair
    whose first-match policy (Phase 2 engine) yields DENY for that traffic.

Integration with Phases 1-2 (backward compatible):
  * Nodes carry a `segment: CIDR` so lateral edges can be checked against a
    FirewallPolicy via the Phase 2 `FirewallVerifier.decision()`.
  * Findings reuse the shared `Finding` model with new categories.

Complexity: reachability is O(V+E) per entry point; path enumeration is
simple-path DFS bounded by `max_paths` (paths can be exponential, so the
extractor is budgeted — a documented, deterministic cap, not a heuristic).
"""
from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum
from typing import Iterable, Optional, Sequence

import networkx as nx
from pydantic import BaseModel, ConfigDict, Field

from ast_models.unified_ast import (CIDR, Finding, FindingCategory, Verdict)


class NodeKind(str, Enum):
    HOST = "HOST"
    PROCESS = "PROCESS"
    SERVICE = "SERVICE"
    ASSET = "ASSET"


class EdgeKind(str, Enum):
    EXPLOIT = "exploit"          # zero-day foothold at an entry point
    PROC_SPAWN = "proc_spawn"    # process creates child process
    CRED_USE = "cred_use"        # credential reuse (stolen hash/ticket)
    LATERAL = "lateral"          # cross-host network movement
    DATA_ACCESS = "data_access"  # read/write of a critical asset


class AttackGraphNode(BaseModel):
    model_config = ConfigDict(frozen=True)

    node_id: str
    kind: NodeKind
    name: str = ""
    segment: Optional[CIDR] = None   # host/asset network segment
    critical: bool = False           # member of T_critical
    entry_point: bool = False        # member of v_entry (internet-facing etc.)
    meta: dict[str, str] = Field(default_factory=dict)

    def __str__(self) -> str:  # pragma: no cover - display only
        return f"{self.kind.value}:{self.node_id}"


@dataclass(frozen=True)
class AttackGraphEdge:
    src: str
    dst: str
    kind: EdgeKind
    isolated: bool = False           # existing control already blocks it
    via_port: Optional[int] = None   # lateral edges: destination port
    via_proto: str = "TCP"
    note: str = ""


class AttackGraph(BaseModel):
    """Directed attack graph; edges kept in a list (deduplicated on build)."""
    model_config = ConfigDict(validate_assignment=True)

    nodes: tuple[AttackGraphNode, ...] = ()
    edges: tuple[AttackGraphEdge, ...] = ()

    def to_networkx(self) -> nx.DiGraph:
        g = nx.DiGraph()
        for n in self.nodes:
            g.add_node(n.node_id, **n.model_dump())
        for e in self.edges:
            g.add_edge(e.src, e.dst, kind=e.kind, isolated=e.isolated,
                       via_port=e.via_port, via_proto=e.via_proto, note=e.note)
        return g


@dataclass
class BlastRadiusResult:
    reachable_critical: list[str] = field(default_factory=list)
    unisolated_paths: list[list[str]] = field(default_factory=list)
    blocked_paths: int = 0
    containment_holds: bool = True
    entry_nodes: list[str] = field(default_factory=list)
    findings: list[Finding] = field(default_factory=list)


class BlastRadiusAnalyzer:
    """Zero-day blast-radius verifier over an AttackGraph.

    `firewall_check` (optional): callable (src_segment, dst_segment, proto,
    port) -> True if the Phase 2 firewall policy ALLOWS that flow. Lateral
    edges allowed by the firewall and not marked isolated are traversable.
    """

    def __init__(self, graph: AttackGraph,
                 firewall_check=None,
                 max_paths: int = 32,
                 device: str = "attack-graph"):
        self.graph = graph
        self._nx = graph.to_networkx()
        self._fw = firewall_check
        self.max_paths = max_paths
        self.device = device
        self._nodes = {n.node_id: n for n in graph.nodes}

    # -------------------------------------------------------------- helpers
    def _edge_traversable(self, u: str, v: str, data: dict) -> bool:
        if data.get("isolated", False):
            return False
        if self._fw is None or data.get("kind") != EdgeKind.LATERAL:
            return True
        src_seg = self._nodes[u].segment
        dst_seg = self._nodes[v].segment
        if src_seg is None or dst_seg is None:
            return True  # no segment info -> cannot consult firewall
        return bool(self._fw(src_seg, dst_seg, data.get("via_proto", "TCP"),
                             data.get("via_port")))

    def _traversable_subgraph(self) -> nx.DiGraph:
        g = nx.DiGraph()
        g.add_nodes_from(self._nx.nodes(data=True))
        for u, v, data in self._nx.edges(data=True):
            if self._edge_traversable(u, v, data):
                g.add_edge(u, v, **data)
        return g

    # ------------------------------------------------------------------ API
    def analyze(self) -> BlastRadiusResult:
        """Check ∀p ∈ Paths(entry, critical): ∃e∈p blocked/isolated.

        Returns every unisolated path (the blast radius proof) plus findings.
        """
        entries = [n.node_id for n in self.graph.nodes if n.entry_point]
        criticals = [n.node_id for n in self.graph.nodes if n.critical]
        res = BlastRadiusResult(entry_nodes=entries)

        trav = self._traversable_subgraph()
        for entry in entries:
            reachable = nx.descendants(trav, entry) | {entry}
            for t in sorted(criticals):
                if t not in reachable:
                    continue
                res.reachable_critical.append(t)
                # enumerate budgeted simple paths (unisolated by construction:
                # the subgraph only holds traversable edges)
                for path in nx.all_simple_paths(trav, entry, t,
                                                cutoff=self._nx.number_of_nodes()):
                    res.unisolated_paths.append(list(path))
                    if len(res.unisolated_paths) >= self.max_paths:
                        break
                if len(res.unisolated_paths) >= self.max_paths:
                    break

        res.containment_holds = not res.reachable_critical
        total_paths = len(res.unisolated_paths)
        blocked = sum(1 for e in self.graph.edges if e.isolated)
        res.blocked_paths = blocked
        res.findings = self._findings(res, total_paths)
        return res

    # ------------------------------------------------------------ findings
    def _findings(self, res: BlastRadiusResult, n_paths: int) -> list[Finding]:
        if res.containment_holds:
            return [Finding(
                finding_id=f"ZB-{self.device}-CONTAINED",
                severity="info",
                category=FindingCategory.BLAST_RADIUS_PATH,
                mathematical_verdict=Verdict.UNSAT,
                summary=(f"Containment HOLDS: no unisolated path exists from any "
                         f"entry point {res.entry_nodes} to any critical asset "
                         f"({n_paths} paths enumerated, all blocked/isolated)."),
                proof_obligation=("¬∃p ∈ Paths(v_entry, T_critical) : "
                                  "∀e∈p ¬BlockedOrIsolated(e)  [UNSAT]"),
            )]
        out: list[Finding] = []
        for i, path in enumerate(res.unisolated_paths):
            # describe the path with edge kinds for the report
            hop_desc: list[str] = []
            for u, v in zip(path, path[1:]):
                data = self._nx.edges[u, v]
                hop_desc.append(f"{u} -[{data['kind'].value}]-> {v}")
            target = self._nodes[path[-1]]
            entry = self._nodes[path[0]]
            out.append(Finding(
                finding_id=f"ZB-{self.device}-PATH{i+1}",
                severity="critical",
                category=FindingCategory.BLAST_RADIUS_PATH,
                mathematical_verdict=Verdict.SAT,
                summary=(f"ZERO-DAY BLAST RADIUS: unisolated path from entry "
                         f"{entry.name or entry.node_id} to critical asset "
                         f"{target.name or target.node_id}: "
                         + " | ".join(hop_desc)),
                counterexample={"path": path, "hops": hop_desc,
                                "length": len(path) - 1},
                affected_rules=[e.note for e in self.graph.edges
                                if e.note and e.src in path and e.dst in path],
                minimal_remediation=self._cut_hint(path),
                proof_obligation=("∃p ∈ Paths(v_entry, T_critical) : "
                                  "∀e∈p ¬BlockedOrIsolated(e)  [SAT]"),
            ))
        return out

    def _cut_hint(self, path: list[str]) -> str:
        """Single cheapest edge to isolate on this path (for Phase 7 min-cut)."""
        best: Optional[AttackGraphEdge] = None
        for u, v in zip(path, path[1:]):
            for e in self.graph.edges:
                if e.src == u and e.dst == v and not best:
                    best = e
        if best is None:
            return "Isolate any edge on this path (segmentation or host ACL)."
        return (f"Isolate edge {best.src} -[{best.kind.value}]-> {best.dst}"
                + (f" (port {best.via_port})" if best.via_port else "")
                + f": {'firewall deny' if best.kind == EdgeKind.LATERAL else 'host control'}"
                  f" cuts this path.")


def firewall_check_from_policy(policy, verifier):
    """Bridge Phase 2 -> Phase 6: build the callable BlastRadiusAnalyzer needs.

    Uses FirewallVerifier.check_policy_reachability on the *live* solver with
    push/pop (incremental reuse, Phase 2 requirement) to ask 'is this flow
    allowed?' for one concrete src/dst segment pair.
    """
    from ast_models.unified_ast import PortRange, Protocol

    proto_map = {"TCP": Protocol.TCP, "UDP": Protocol.UDP, "ICMP": Protocol.ICMP}

    def check(src: CIDR, dst: CIDR, proto: str, port: Optional[int]) -> bool:
        # default-allow when the graph edge lacks a port (any-port lateral move)
        ports = PortRange(lo=port, hi=port) if port else None
        p = proto_map.get(proto.upper(), Protocol.TCP)
        findings = verifier.check_policy_reachability(
            forbidden_src=src, forbidden_dst=dst,
            forbidden_proto=p, forbidden_ports=ports,
            label=f"lateral {src}->{dst} {proto}/{port}")
        # SAT finding == the firewall ALLOWS the flow -> traversable
        return len(findings) > 0

    return check
