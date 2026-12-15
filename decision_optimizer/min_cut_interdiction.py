"""Phase 7 — Layer B.2: minimum-disruption network interdiction / min-cut.

Formulation (per spec):
    min   Σ_{e∈E} disruption_cost(e) · y_e
    s.t.  ∀P ∈ Paths(S, T) : Σ_{e∈P} y_e ≥ 1,   y_e ∈ {0,1}

Two independent exact methods, cross-verified (disagreement ⇒ rejected):

 1. MAX-FLOW / MIN-CUT (polytime): a super-source feeds all entry points and
    all critical assets drain into a super-sink; edge capacity = isolation
    disruption cost. The min cut of that graph is the interdiction optimum
    (max-flow = min-cut theorem, verified arithmetically in code).
    Deterministic canonical cut: the source-closest minimum cut — the set
    reachable from the super-source in the residual graph of one max-flow.
    This cut is unique regardless of which max flow is found (classical
    result), so the output is reproducible run-to-run.

 2. LAZY-CONSTRAINT MILP (scipy HiGHS): start with no path constraints; each
    round solves the relaxed program, checks by graph reachability whether
    the incumbent y leaves some (entry, critical) path uncut, and adds the
    violated path constraints. Terminates when the incumbent is feasible for
    the FULL program — at which point it is also optimal for it (standard
    lazy-constraint argument), and its objective must equal the max-flow
    optimum (asserted).

Cost semantics: disruption_cost(e) = operational pain of isolating e
(0.25 = trivial ACL edit ... 3.0 = decommission). Edges already isolated by
existing controls cost 0 — cutting them is free, which is exactly right.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Optional, Sequence

import networkx as nx
import numpy as np
from scipy.optimize import Bounds, LinearConstraint, milp


@dataclass(frozen=True)
class InterdictionEdge:
    src: str
    dst: str
    cost: float                    # disruption cost of isolating this edge
    note: str = ""
    already_isolated: bool = False  # cost 0: already blocked by a control


@dataclass
class InterdictionResult:
    cut_edges: list[tuple[str, str]] = field(default_factory=list)
    cut_notes: dict[tuple[str, str], str] = field(default_factory=dict)
    total_cost: float = 0.0
    maxflow_value: float = 0.0
    milp_value: float = float("nan")
    milp_rounds: int = 0
    method_agreement: bool = False
    verified: bool = False
    n_paths_total: int = 0
    paths_by_pair: dict[str, list[list[str]]] = field(default_factory=dict)


class MinCutInterdictor:
    """Minimum-disruption isolation of all (entry, critical) attack paths."""

    def __init__(self, nodes: Sequence[str], edges: Sequence[InterdictionEdge]):
        self.nodes = list(nodes)
        self.edges = list(edges)
        self._edge_index = {(e.src, e.dst): i for i, e in enumerate(self.edges)}
        self._g = nx.DiGraph()
        self._g.add_nodes_from(self.nodes)
        for e in self.edges:
            cap = 0.0 if e.already_isolated else float(e.cost)
            self._g.add_edge(e.src, e.dst, cost=cap, note=e.note,
                             free=e.already_isolated)

    # ------------------------------------------------------------------
    def solve(self, entries: Sequence[str], criticals: Sequence[str],
              max_rounds: int = 64) -> InterdictionResult:
        res = InterdictionResult()
        missing = [n for n in (*entries, *criticals) if n not in self._g]
        if missing:
            raise ValueError(f"unknown nodes: {missing}")
        entries = list(dict.fromkeys(entries))
        criticals = list(dict.fromkeys(criticals))

        # ---- 1) exact max-flow / canonical min cut on the super graph
        sg = self._super_graph(entries, criticals)
        flow_value, flow_dict = nx.maximum_flow(sg, "__S__", "__T__",
                                                capacity="cost")
        res.maxflow_value = float(flow_value)

        # residual graph → source-closest (canonical, unique) min cut
        residual = nx.DiGraph()
        residual.add_nodes_from(sg.nodes())  # every node, incl. super ends
        for u, v in sg.edges():
            cap = sg.edges[u, v]["cost"]
            f = flow_dict[u][v]
            if cap - f > 1e-9:
                residual.add_edge(u, v)
            if f > 1e-9:
                residual.add_edge(v, u)
        s_side = nx.descendants(residual, "__S__") | {"__S__"}
        t_side = set(sg.nodes()) - s_side
        cut = {(u, v) for u in s_side for v in t_side
               if sg.has_edge(u, v) and u not in ("__T__",) and v != "__S__"}
        # drop super-graph arcs; keep only original attack-graph edges
        real_cut = sorted(e for e in cut if e in self._edge_index)
        cut_cost = sum(self._g.edges[u, v]["cost"] for u, v in real_cut)

        # max-flow = min-cut arithmetic self-check
        assert abs(cut_cost - flow_value) < 1e-6, \
            f"max-flow {flow_value} != canonical cut cost {cut_cost}"

        res.cut_edges = real_cut
        res.cut_notes = {(e.src, e.dst): e.note for e in self.edges}
        res.total_cost = float(cut_cost)

        # ---- 2) lazy-constraint MILP cross-check
        milp_val, rounds = self._lazy_milp(entries, criticals, max_rounds)
        res.milp_value = milp_val if milp_val is not None else float("nan")
        res.milp_rounds = rounds
        res.method_agreement = (milp_val is not None
                                 and abs(milp_val - res.maxflow_value) < 1e-6)
        res.verified = res.method_agreement and self._verify_cut(res, entries, criticals)

        # ---- per-pair path audit
        for s in entries:
            for t in criticals:
                try:
                    paths = [list(p) for p in nx.all_simple_paths(self._g, s, t)]
                except nx.NetworkXNoPath:
                    paths = []
                res.paths_by_pair[f"{s}->{t}"] = paths
                res.n_paths_total += len(paths)
        return res

    # ------------------------------------------------------------- helpers
    #: super arcs must never be chosen in a min cut: capacity ≫ any real
    #: total cost, so the optimum never includes them.
    _SUPER_CAP = 1e9

    def _super_graph(self, entries: Sequence[str], criticals: Sequence[str]) -> nx.DiGraph:
        sg = nx.DiGraph()
        sg.add_nodes_from(self._g.nodes(data=True))
        sg.add_node("__S__")
        sg.add_node("__T__")
        for n in entries:
            sg.add_edge("__S__", n, cost=self._SUPER_CAP, note="super", free=True)
        for n in criticals:
            sg.add_edge(n, "__T__", cost=self._SUPER_CAP, note="super", free=True)
        for u, v, d in self._g.edges(data=True):
            sg.add_edge(u, v, **d)
        return sg

    def _lazy_milp(self, entries: Sequence[str], criticals: Sequence[str],
                   max_rounds: int) -> tuple[Optional[float], int]:
        """Lazy path-constraint MILP. Returns (objective, rounds) or (None, rounds)."""
        m = len(self.edges)
        c = [self._g.edges[e.src, e.dst]["cost"] for e in self.edges]
        rows: list[list[float]] = []
        for _round in range(1, max_rounds + 1):
            constraints = (LinearConstraint(A=np.array(rows), lb=np.ones(len(rows)),
                                            ub=np.full(len(rows), np.inf))
                           if rows else None)
            sol = milp(c=c, constraints=constraints,
                       integrality=np.ones(m),
                       bounds=Bounds(0.0, 1.0))
            if not sol.success or sol.x is None:
                return None, _round
            y = [int(round(v)) for v in sol.x]

            # find every path still uncut under this y: the *surviving*
            # graph is the ORIGINAL graph minus the edges y isolates
            unc_paths: list[list[str]] = []
            probe = nx.DiGraph()
            probe.add_nodes_from(self._g.nodes())
            for i, e in enumerate(self.edges):
                if y[i] == 0 and not self._g.edges[e.src, e.dst].get("free", False):
                    probe.add_edge(e.src, e.dst)
            for s in entries:
                for t in criticals:
                    if not probe.has_node(s) or not probe.has_node(t):
                        continue
                    if nx.has_path(probe, s, t):
                        # ALL remaining simple paths on uncut edges violate
                        try:
                            unc_paths.extend(list(nx.all_simple_paths(probe, s, t)))
                        except nx.NetworkXNoPath:
                            pass
            if not unc_paths:
                value = float(sol.fun)
                # independent feasibility check: the surviving graph must
                # show NO (entry, critical) path at all
                for s in entries:
                    for t in criticals:
                        if nx.has_path(probe, s, t):
                            return None, _round
                return value, _round
            for p in unc_paths:
                seq = set(zip(p, p[1:]))
                row = [0.0] * m
                for i, e in enumerate(self.edges):
                    if (e.src, e.dst) in seq:
                        row[i] = 1.0
                rows.append(row)
        return None, max_rounds  # did not converge within budget

    def _verify_cut(self, res: InterdictionResult, entries: Sequence[str],
                    criticals: Sequence[str]) -> bool:
        """Independent replay: every (entry, critical) path must cross the cut;
        the reported cost must equal the sum of chosen edge costs."""
        cut = set(res.cut_edges)
        for s in entries:
            for t in criticals:
                try:
                    paths = list(nx.all_simple_paths(self._g, s, t))
                except nx.NetworkXNoPath:
                    paths = []
                for p in paths:
                    seq = set(zip(p, p[1:]))
                    if not (seq & cut):
                        return False
        cost = sum(self._g.edges[u, v]["cost"] for u, v in res.cut_edges)
        return abs(cost - res.total_cost) < 1e-6 and res.cut_edges
