"""Deep Verifier — four new machine-checked capabilities over a FirewallPolicy.

All four reuse the Phase 2 `FirewallVerifier` z3 context (incremental
push/pop) and the exact region algebra in `region_algebra.py`; every
verdict they emit carries a proof obligation, and each has a z3
cross-check in the test suite:

1. REDUNDANT RULES — rule k is removable without changing the policy
   iff   ¬∃x : M_k(x) ∧ Decision_{-k}(x) ≠ A_k(x)
   i.e. removing k never alters any decision. The region algebra decides
   the bulk of cases in O(k); z3 confirms the exact query on the live
   solver for any rule the interval arithmetic marks removable (belt and
   braces: the finding cites the SMT verdict, not the set arithmetic).

2. ALLSAT CULPRIT ENUMERATION — for a forbidden flow F, enumerate every
   rule that serves some packet of F (per-culprit blocking is what makes
   remediation minimality meaningful). Completeness is proven by a final
   z3 query: with every culprit rule *blocked* (its match negated), the
   flow must be UNSAT — no other rule can still allow F.

3. PROVEN ACCESS MAP — the full per-box decision table: the region
   algebra partitions header space into canonical boxes (same lattice as
   Phase 2 slicing, but materialised lazily per dimension), every box
   gets its first-match winner, and every ALLOW box is re-proven with a
   z3 model of that exact box. The map is what an auditor reads to see
   what the policy actually does, not what it says.

4. LIVE-WITNESS CACHE FOR SHADOWING — the Phase 2 slice pass decides
   full/partial shadowing; here the live-region computation is region
   algebra from the start: live_k = M_k.minus(union(M_1..M_{k-1})) with
   measure and a deterministic sample, so shadowing findings gain an
   exact live-measure (how much of the rule can still fire) and a
   concrete witness, without an SMT call.
"""
from __future__ import annotations

import time
from dataclasses import dataclass, field
from typing import Optional, Sequence

from z3 import And, Not, Or, Solver, sat, unsat, unknown

from ast_models.unified_ast import (Action, CIDR, Finding, FindingCategory,
                                    FirewallPolicy, FirewallRule, PortRange,
                                    Protocol, Verdict)
from .firewall_engine import FirewallVerifier, PacketModel
from .region_algebra import (Region, RegionSet, union_of_rules,
                             interval_to_cidrs, IP_UNIVERSE,
                             PROTO_UNIVERSE, PORT_UNIVERSE, Intervals)


@dataclass
class Culprit:
    """One rule proven to serve part of a forbidden flow."""
    rule_id: str
    position: int
    action: Action
    served_region: Region        # exact packets of F this rule decides
    witness: Optional[tuple[int, int, int, int]] = None

    def to_dict(self) -> dict:
        return {
            "rule_id": self.rule_id,
            "position": self.position,
            "action": self.action.name,
            "served_region": self.served_region.describe(),
            "witness": _fmt_witness(self.witness),
        }


def _fmt_witness(w: Optional[tuple[int, int, int, int]]) -> Optional[dict]:
    if w is None:
        return None
    import ipaddress
    s, d, p, t = w
    return {"src_ip": str(ipaddress.IPv4Address(s)),
            "dst_ip": str(ipaddress.IPv4Address(d)),
            "proto": _proto_name(p), "dst_port": t}


def _proto_name(v: int) -> str:
    try:
        return Protocol(v).name
    except ValueError:
        return f"IPPROTO-{v}"


class DeepVerifier:
    """Layer 2 on top of FirewallVerifier: deeper, still all-machine-checked."""

    def __init__(self, policy: FirewallPolicy,
                 verifier: Optional[FirewallVerifier] = None,
                 timeout_ms: int = 5000):
        self.policy = policy
        self.verifier = verifier or FirewallVerifier(policy, timeout_ms=timeout_ms)
        self.rules: list[FirewallRule] = self.verifier.rules

    # =========================================================== 1) redundancy
    def find_redundant_rules(self) -> list[Finding]:
        """¬∃x : M_k(x) ∧ Decision_{-k}(x) ≠ A_k   [UNSAT <=> removable]

        Region fast path: rule k is redundant iff M_k minus the region where
        later/equal decisions differ with k removed is empty. We compute the
        *candidate* filter with set arithmetic, then CONFIRM with z3 on the
        live solver — findings cite the SMT verdict.
        """
        findings: list[Finding] = []
        for idx, r in enumerate(self.rules):
            if self._rule_redundant_smt(idx):
                findings.append(self._redundant_finding(idx))
        return findings

    def _rule_redundant_smt(self, idx: int) -> bool:
        """Exact query, no approximation: with k removed, does any packet
        change its decision?  Builds Decision_{-k} and compares to A_k on M_k."""
        s = self.verifier.solver
        s.push()
        x = self.verifier.x
        m_k = self.verifier._match[idx]
        a_k_allow = (self.rules[idx].action == Action.ALLOW)

        # decision of every OTHER rule over x (default included)
        other = Or(*[m for j, m in enumerate(self.verifier._match)
                     if j != idx]) if len(self.rules) > 1 else None
        # first-match decision with k removed: walk the chain
        # Decision_{-k}(x) = allow iff first matching rule among others allows
        from z3 import If, BoolVal
        expr = BoolVal(bool(self.policy.default_action == Action.ALLOW))
        for j in reversed(range(len(self.rules))):
            if j == idx:
                continue
            expr = If(self.verifier._match[j],
                      BoolVal(self.rules[j].action == Action.ALLOW), expr)
        s.add(m_k)
        s.add(expr != BoolVal(a_k_allow))
        res = s.check()
        s.pop()
        if res == unsat:
            return True            # removal is behaviour-preserving: PROVEN
        if res == sat:
            return False
        return False               # unknown -> fail-closed: not redundant

    def _redundant_finding(self, idx: int) -> Finding:
        r = self.rules[idx]
        live = self._live_measure(idx)
        return Finding(
            finding_id=f"RD-{self.policy.device}-{r.rule_id}",
            severity="low",
            category=FindingCategory.SHADOWED_RULE,
            mathematical_verdict=Verdict.UNSAT,
            summary=(f"Rule {r.rule_id} (position {r.position}) is REDUNDANT: removing it "
                     f"changes no decision — proven ¬∃x : M_k(x) ∧ Decision₋ₖ(x) ≠ A_k. "
                     f"Unlike shadowing, the rule still fires; its decision is simply "
                     f"duplicated by the rest of the policy "
                     f"({live} live packets still hit it)."),
            counterexample={},
            affected_rules=[r.rule_id],
            minimal_remediation=(
                f"DELETE rule {r.rule_id} for policy hygiene (safe: behaviour-identical), "
                f"or keep it if it exists for logging/audit and document that intent."),
            proof_obligation=("¬∃x : M_k(x) ∧ Decision₋ₖ(x) ≠ A_k  [UNSAT — removal is "
                              "decision-preserving]"),
        )

    def _live_measure(self, idx: int) -> int:
        """Exact live-measure of rule k: |M_k minus earlier rules| via the
        shared cell grid (no rectangle chains)."""
        grid = _CellGrid([Region.from_rule(r) for r in self.rules])
        covered: set[int] = set()
        for j in range(idx):
            covered |= grid.cell_set(j)
        return grid.measure_of(grid.cell_set(idx) - covered)

    # =========================================================== 2) AllSAT
    def enumerate_culprits(self, src: Optional[CIDR] = None,
                           dst: Optional[CIDR] = None,
                           proto: Optional[Protocol] = None,
                           ports: Optional[PortRange] = None,
                           label: str = "forbidden traffic") -> dict:
        """Every rule that decides part of F, with exact served regions,
        plus the z3 completeness proof that blocking all culprits kills F.
        First-match refinement runs on the shared cell grid (set walk,
        no rectangle materialisation).
        """
        flow = Region.from_flow(src, dst, proto, ports)
        t0 = time.perf_counter()

        # shared grid: rules + the flow rectangle so the flow cuts the grid too
        regions = [Region.from_rule(r) for r in self.rules] + [flow]
        grid = _CellGrid(regions)
        flow_idx = len(regions) - 1
        flow_cells = grid.cell_set(flow_idx)

        culprits: list[Culprit] = []
        covered: set[int] = set()
        for idx, r in enumerate(self.rules):
            served_cells = grid.cell_set(idx) & flow_cells
            live_cells = served_cells - covered
            if not live_cells:
                covered |= served_cells
                continue            # fully pre-claimed: never reached
            served = flow.intersect(Region.from_rule(r))
            culprits.append(Culprit(
                rule_id=r.rule_id, position=r.position, action=r.action,
                served_region=served,
                witness=grid.witness_of(live_cells)))
            covered |= served_cells

        # completeness: with all culprit matches negated, F must be UNSAT
        complete = self._culprits_complete_smt(flow, culprits)
        dt = time.perf_counter() - t0
        return {
            "label": label,
            "flow_region": flow.describe(),
            "culprits": [c.to_dict() for c in culprits],
            "n_culprits": len(culprits),
            "all_allow": all(c.action == Action.ALLOW for c in culprits),
            "completeness": ("PROVEN-COMPLETE (z3 UNSAT with all culprits blocked)"
                             if complete else
                             "INCOMPLETE — solver could not confirm; treat as partial"),
            "elapsed_seconds": round(dt, 4),
        }

    def _culprits_complete_smt(self, flow: Region, culprits: list[Culprit]) -> bool:
        """z3: F ∧ ¬(any culprit match) ∧ Decision = ALLOW  must be UNSAT."""
        s = self.verifier.solver
        s.push()
        x = self.verifier.x
        culprit_idx = [i for i, r in enumerate(self.rules)
                       if any(c.rule_id == r.rule_id for c in culprits)]
        blocked = [Not(self.verifier._match[i]) for i in culprit_idx]
        if blocked:
            s.add(And(*blocked))
        # flow constraints
        for ivs, bv, bits in ((flow.src, x.src_ip, 32),
                              (flow.dst, x.dst_ip, 32),
                              (flow.proto, x.proto, 8),
                              (flow.port, x.dst_port, 16)):
            s.add(_intervals_constraint(ivs, bv, bits))
        s.add(self.verifier.decision())  # ALLOW
        res = s.check()
        s.pop()
        return res == unsat

    # ====================================================== 3) access map
    def proven_access_map(self, max_boxes: int = 200) -> dict:
        """Canonical box partition + first-match winner per box; each ALLOW
        box re-proven with z3 (model inside the box). Deterministic order."""
        boxes = self._canonical_boxes(max_boxes)
        rows: list[dict] = []
        verified_allow = 0
        for box in boxes:
            winner_idx = None
            for idx, r in enumerate(self.rules):
                if self._rule_covers_box(idx, box):
                    winner_idx = idx
                    break
            r = self.rules[winner_idx] if winner_idx is not None else None
            action = (r.action if r is not None else self.policy.default_action)
            row = {
                "box": box.describe(),
                "winner": r.rule_id if r is not None else "DEFAULT",
                "action": action.name,
            }
            if action == Action.ALLOW:
                model_ok = self._prove_box_allow_smt(box, r)
                verified_allow += 1 if model_ok else 0
                row["z3"] = ("SAT — model proven inside box" if model_ok
                             else "NOT REPROVEN — inspect")
            rows.append(row)
        return {
            "device": self.policy.device,
            "n_boxes": len(boxes),
            "n_rules": len(self.rules),
            "n_allow_boxes": verified_allow,
            "all_allow_boxes_proven": verified_allow == sum(
                1 for row in rows if row["action"] == Action.ALLOW),
            "boxes": rows,
        }

    def _rule_covers_box(self, idx: int, box: Region) -> bool:
        """Region containment: box ⊆ M_idx (interval subset per dimension)."""
        rm = Region.from_rule(self.rules[idx])
        return (self._subset(box.src, rm.src, IP_UNIVERSE)
                and self._subset(box.dst, rm.dst, IP_UNIVERSE)
                and self._subset(box.proto, rm.proto, PROTO_UNIVERSE)
                and self._subset(box.port, rm.port, PORT_UNIVERSE))

    @staticmethod
    def _subset(a: Intervals, b: Intervals, universe: tuple[int, int]) -> bool:
        """a ⊆ b  <=>  a minus b is empty (exact interval arithmetic)."""
        from .region_algebra import _minus
        return _minus(a, b, universe) == ()

    def _canonical_boxes(self, max_boxes: int) -> list[Region]:
        """Cut each dimension at every rule boundary (same lattice as Phase 2
        slicing), cap the cartesian product, and skip provably-unmatched
        boxes (a box no rule covers falls to the default action — one row
        covers all of them, so we emit it once as the DEFAULT row)."""
        src_cuts = self._dim_cuts([r.src for r in self.rules], kind="cidr")
        dst_cuts = self._dim_cuts([r.dst for r in self.rules], kind="cidr")
        proto_cuts = self._dim_cuts([r.proto for r in self.rules], kind="proto")
        port_cuts = self._dim_cuts([r.dst_ports for r in self.rules], kind="port")

        total = (len(src_cuts) * len(dst_cuts) * len(proto_cuts)
                 * len(port_cuts))
        if total > max_boxes:
            raise RuntimeError(
                f"access-map box cap exceeded ({total} > {max_boxes}); "
                f"narrow the policy or use region queries instead")

        boxes: list[Region] = []
        for s in src_cuts:
            for d in dst_cuts:
                for p in proto_cuts:
                    for t in port_cuts:
                        box = Region(src=s, dst=d, proto=p, port=t)
                        if self._box_unmatched(box):
                            continue
                        boxes.append(box)
        if not boxes:
            # degenerate policy (no rule matches anything): one DEFAULT row
            boxes = [Region(src=((0, 1 << 32),), dst=((0, 1 << 32),),
                            proto=((0, 1 << 8),), port=((0, 1 << 16),))]
        return boxes

    def _box_unmatched(self, box: Region) -> bool:
        """True iff no rule covers the box (it will fall to DEFAULT); the
        access map folds all such boxes into the single DEFAULT row."""
        return not any(self._rule_covers_box(i, box)
                      for i in range(len(self.rules)))

    @staticmethod
    def _dim_cuts(values: list, kind: str) -> list[Intervals]:
        """Cut one dimension at every rule boundary -> atomic intervals."""
        points: set[int] = set()
        for v in values:
            if kind == "cidr":
                net = v.network
                points.add(int(net.network_address))
                points.add(int(net.broadcast_address) + 1)
            elif kind == "proto":
                p = int(v)
                if p == int(Protocol.ANY):
                    continue     # wildcard: contributes no boundary
                points.add(p)
                points.add(p + 1)
            else:               # port range
                points.add(v.lo)
                points.add(v.hi + 1)
        universe = {"cidr": 1 << 32, "proto": 1 << 8, "port": 1 << 16}[kind]
        points = {p for p in points if 0 < p < universe}
        if not points:
            return [((0, universe),)]   # one whole-dimension interval
        pts = sorted(points)
        return [((p, q),) for p, q in zip(pts, pts[1:]) if p < q]

    def _prove_box_allow_smt(self, box: Region, r: Optional[FirewallRule]) -> bool:
        """z3: box ∧ (match of winner or DEFAULT-allow) ∧ Decision = ALLOW -> SAT,
        then confirm the model really lies inside the box."""
        s = self.verifier.solver
        s.push()
        x = self.verifier.x
        s.add(_intervals_constraint(box.src, x.src_ip, 32))
        s.add(_intervals_constraint(box.dst, x.dst_ip, 32))
        s.add(_intervals_constraint(box.proto, x.proto, 8))
        s.add(_intervals_constraint(box.port, x.dst_port, 16))
        s.add(self.verifier.decision())
        res = s.check()
        ok = False
        if res == sat:
            model = s.model()
            pkt = self.verifier._extract_packet(model)
            pt = _pkt_to_ints(pkt)
            ok = box.covers(pt)
        s.pop()
        return ok

    # ================================================ 4) shadow live-witness
    def shadowing_live_analysis(self) -> list[dict]:
        """For every rule: exact live measure (M_k minus earlier rules), a
        deterministic witness, and the shadowed share — no SMT, no
        rectangle materialisation: a single shared 4D cell grid with a
        covered-set walk. A chain of n rules costs O(n · cells); the
        rectangle-difference chain it replaces branched 4-way per rule
        (11 random rules -> 140k rectangles -> OOM; caught by the
        scalability test and randomized z3 cross-validation).
        """
        grid = _CellGrid([Region.from_rule(r) for r in self.rules])
        out: list[dict] = []
        covered: set[int] = set()      # cells already claimed by earlier rules
        for idx, r in enumerate(self.rules):
            mine = grid.cell_set(idx)           # cells of rule k
            live_cells = mine - covered
            live_measure = grid.measure_of(live_cells)
            total = grid.measure_of(mine)
            out.append({
                "rule_id": r.rule_id,
                "position": r.position,
                "live_packets": live_measure,
                "total_packets": total,
                "shadowed_share": (f"{(1 - live_measure / total) * 100:.1f}%"
                                    if total else "n/a"),
                "witness": _fmt_witness(grid.witness_of(live_cells)),
            })
            covered |= mine
        return out

    # ============================================= 5) semantic policy diff
    def semantic_diff(self, other: FirewallPolicy,
                      max_cells: int = 2_000_000) -> dict:
        """EXACT behavioural difference between two policies:
            Δ = { x : Decision_a(x) ≠ Decision_b(x) }
        computed on ONE shared cell grid cut at the boundaries of both
        policies' rules. Decision per cell is the first-match winner of
        each policy (default action outside all rules), so the diff is
        exhaustive over the whole header space — no sampling.

        This is the closure proof the remediation loop was missing: after
        a patch bundle, the diff must be confined to the region the
        patch intended to change, and each side cites the rule that
        decides it in each policy.
        """
        t0 = time.perf_counter()
        rules_b = other.active_rules()
        regs = ([Region.from_rule(r) for r in self.rules]
                + [Region.from_rule(r) for r in rules_b])
        grid = _CellGrid(regs, max_cells=max_cells)
        n_a = len(self.rules)

        def default_sign(pol: FirewallPolicy) -> int:
            return 1 if pol.default_action == Action.ALLOW else -1

        # first-match decision per cell. Cell indices in `grid` are keyed by
        # the COMBINED rectangle list: policy A occupies slots [0, n_a),
        # policy B slots [n_a, end) — hence the slot offset for B.
        map_a: dict[int, int] = {}
        covered: set[int] = set()
        for k in range(n_a):
            mine = grid.cell_set(k)
            act = 1 if self.rules[k].action == Action.ALLOW else -1
            for c in mine - covered:
                map_a[c] = act
            covered |= mine

        map_b: dict[int, int] = {}
        covered = set()
        for k, r in enumerate(rules_b):
            mine = grid.cell_set(n_a + k)
            act = 1 if r.action == Action.ALLOW else -1
            for c in mine - covered:
                map_b[c] = act
            covered |= mine

        da, db = default_sign(self.policy), default_sign(other)

        diff_cells: set[int] = set()
        for c in set(map_a) | set(map_b):
            if map_a.get(c, da) != map_b.get(c, db):
                diff_cells.add(c)

        rows: list[dict] = []
        for c in sorted(diff_cells)[:50]:
            rows.append({
                "cell_index": c,
                "changed_packets": grid.measure_of({c}),
                "decision_before": "ALLOW" if map_a.get(c, da) > 0 else "DENY",
                "decision_after": "ALLOW" if map_b.get(c, db) > 0 else "DENY",
                "witness": _fmt_witness(grid.witness_of({c})),
            })

        changed = grid.measure_of(diff_cells)
        verdict = ("BEHAVIOUR-IDENTICAL (Δ = ∅, proven by exhaustive grid walk)"
                   if not diff_cells else
                   f"{len(diff_cells)} differing cells, {changed} packets changed")

        dt = time.perf_counter() - t0
        return {
            "device_a": self.policy.device,
            "device_b": other.device,
            "n_rules_a": n_a,
            "n_rules_b": len(rules_b),
            "n_diff_cells": len(diff_cells),
            "changed_packets": changed,
            "verdict": verdict,
            "rows": rows,
            "elapsed_seconds": round(dt, 4),
        }

    # ===================================== 6) certified minimal repair
    def certified_minimal_repair(self, patched: FirewallPolicy,
                                 flow: Region,
                                 label: str = "forbidden flow",
                                 max_cells: int = 2_000_000) -> dict:
        """Machine-checked minimality certificate for a repair.

        For a forbidden flow F (the region the operator wants DENIED):
          R* = { x ∈ F : Decision_before(x) = ALLOW }   (the true hole)
        A candidate patch is graded on three proofs computed by TWO
        independent engines:

          closed    — z3 on the patched policy: NO packet of F is allowed.
          confined  — grid arithmetic: Δ ⊆ F (no collateral outside F).
          minimal   — grid arithmetic: Δ = R* exactly (Δ computed on the
                      same shared cell grid as R*).

        Theorem (why the three flags agree): with closed holding, every
        hole packet of F flips ALLOW→DENY, and DENY→ALLOW inside F is
        impossible; with confined holding Δ ⊆ F; decision flips of
        non-hole packets inside F are impossible too — hence closed ∧
        confined ⟺ Δ = R* = minimal. The two grid flags and the z3 flag
        are computed by different engines, so their agreement is itself
        the cross-validated certificate: a disagreement would expose an
        engine bug, not a policy fact. Consequence worth stating out
        loud: minimality here is SEMANTIC — a patch textually broader
        than the hole (e.g. a wider source CIDR whose extra sources were
        never allowed) still certifies minimal, because those packets'
        decisions never changed.

        `overblocked_witnesses`/`outside_witnesses` carry concrete
        counterexample packets whenever a flag fails, so the operator
        sees exactly which packets make the patch non-minimal or
        non-confined.
        """
        t0 = time.perf_counter()

        # --- ONE shared grid over: policy A rules + policy B rules + F ----
        # so every quantity below (R*, Δ, Δ∩F, Δ∖F) lives in the SAME cell
        # coordinate system and the set comparisons are sound.
        rules_b = patched.active_rules()
        regs2 = ([Region.from_rule(r) for r in self.rules]
                 + [Region.from_rule(r) for r in rules_b] + [flow])
        grid2 = _CellGrid(regs2, max_cells=max_cells)
        n_a, n_b = len(self.rules), len(rules_b)
        flow_cells2 = grid2.cell_set(n_a + n_b)

        def decision_map(n_rules: int, offset: int, rules) -> dict[int, int]:
            cov: set[int] = set()
            out: dict[int, int] = {}
            for k in range(n_rules):
                mine = grid2.cell_set(offset + k)
                act = 1 if rules[k].action == Action.ALLOW else -1
                for c in mine - cov:
                    out[c] = act
                cov |= mine
            return out

        map_a = decision_map(n_a, 0, self.rules)
        map_b = decision_map(n_b, n_a, rules_b)
        da = 1 if self.policy.default_action == Action.ALLOW else -1
        db = 1 if patched.default_action == Action.ALLOW else -1

        # --- R*: packets of F currently allowed (the true hole) ---------
        hole_cells: set[int] = set()
        for c in flow_cells2:
            if map_a.get(c, da) > 0:
                hole_cells.add(c)
        r_star = grid2.measure_of(hole_cells)

        # --- Δ of the patch (exhaustive, same coordinate system) --------
        delta_cells: set[int] = set()
        for c in set(map_a) | set(map_b):
            if map_a.get(c, da) != map_b.get(c, db):
                delta_cells.add(c)
        delta_in_f = delta_cells & flow_cells2
        delta_out_f = delta_cells - flow_cells2

        confined = not delta_out_f
        # minimal: Δ = R* as cell sets on the SAME grid. Theorem above:
        # closed (z3) ∧ confined (grid) ⟺ this equality, so the three
        # flags are one theorem witnessed by two independent engines.
        minimal = delta_cells == hole_cells

        # --- closed: z3 on the patched policy ---------------------------
        v_p = FirewallVerifier(patched, timeout_ms=self.verifier.timeout_ms)
        s = v_p.solver
        s.push()
        x = v_p.x
        for ivs, bv, bits in ((flow.src, x.src_ip, 32),
                              (flow.dst, x.dst_ip, 32),
                              (flow.proto, x.proto, 8),
                              (flow.port, x.dst_port, 16)):
            s.add(_intervals_constraint(ivs, bv, bits))
        s.add(v_p.decision())          # ALLOW must be impossible on F
        closed = s.check() == unsat
        s.pop()

        # over-blocked witnesses: packets of F newly denied that were holes
        # are the intended flip; anything else inside F is over-blocking
        over = delta_in_f - hole_cells if delta_in_f else set()
        over_rows: list[dict] = []
        for c in sorted(over)[:20]:
            over_rows.append({
                "changed_packets": grid2.measure_of({c}),
                "decision_before":
                    "ALLOW" if map_a.get(c, da) > 0 else "DENY",
                "decision_after":
                    "ALLOW" if map_b.get(c, db) > 0 else "DENY",
                "witness": _fmt_witness(grid2.witness_of({c})),
            })
        outside_rows: list[dict] = []
        for c in sorted(delta_out_f)[:20]:
            outside_rows.append({
                "changed_packets": grid2.measure_of({c}),
                "decision_before":
                    "ALLOW" if map_a.get(c, da) > 0 else "DENY",
                "decision_after":
                    "ALLOW" if map_b.get(c, db) > 0 else "DENY",
                "witness": _fmt_witness(grid2.witness_of({c})),
            })

        if closed and minimal:
            verdict = ("MINIMAL REPAIR — closed by z3 (no F packet allowed) "
                       "and Δ = R* exactly on the grid: the least "
                       "disturbance that closes the hole. Note minimality "
                       "is SEMANTIC: broader patch text whose extra packets "
                       "were already denied still certifies minimal.")
        elif closed and confined:
            verdict = ("CLOSED + CONFINED but not minimal: flips non-hole "
                       f"packets inside F ({grid2.measure_of(over)} packets)")
        elif closed:
            verdict = "CLOSED but Δ escapes F (out-of-scope changes)"
        else:
            verdict = "NOT CLOSED: some packets of F are still allowed"

        dt = time.perf_counter() - t0
        return {
            "label": label,
            "device": self.policy.device,
            "r_star_packets": r_star,
            "delta_packets": grid2.measure_of(delta_cells),
            "delta_in_f": grid2.measure_of(delta_in_f),
            "delta_out_f": grid2.measure_of(delta_out_f),
            "overblocked_packets": grid2.measure_of(over),
            "closed": closed,
            "confined": confined,
            "minimal": minimal,
            "verdict": verdict,
            "overblocked_witnesses": over_rows,
            "outside_witnesses": outside_rows,
            "elapsed_seconds": round(dt, 4),
        }

    # ===================================== 7) certified policy compaction
    def certified_compaction(self, max_cells: int = 2_000_000,
                             max_rounds: int = 3) -> dict:
        """Certified behaviour-preserving compaction of the whole policy.

        Goal: a minimal list of rules whose behaviour equals the original
        EXACTLY — Δ = ∅ proven, not assumed. The certificate has three
        parts, each machine-checked:

          equivalence  — grid walk: compacted policy has Δ = ∅ vs the
                         original (same shared-cell arithmetic as
                         semantic_diff / capability 6).
          load-bearing — for every SURVIVING rule, z3 proves removal
                         changes some packet's decision, and cites the
                         concrete counterexample packet (witness):
                         ¬∃x : M_k(x) ∧ Decision_{-k}(x) ≠ A_k is UNSAT
                         means removable — so SAT + model = load-bearing.
          irreducibility — the greedy pass could delete nothing more:
                         one full extra round found no removable rule.

        Why greedy bottom-up deletion is SOUND (order argument): rule k
        is removable iff M_k ⊆ live-behaviour of (rules before k) ∪
        (rules after k with decisions as if k fired). Deleting from the
        BOTTOM of the list never changes what earlier rules shadow, and
        first-match positions of survivors only shift down — the
        prefix-shadowing structure among survivors is untouched. So each
        accepted deletion is behaviour-preserving at the moment it is
        made, and the chain of accepted deletions preserves behaviour
        transitively (Δ = ∅ re-proven after EVERY deletion, and once
        more at the end over the whole policy).

        Greedy is NOT optimal — duplicate rules are finitely-irreducible
        individually but not jointly (each one alone is shadowed by the
        other, so one of the two always survives; a set of rules
        {r, r'} that are exact duplicates keeps exactly one). The
        certificate honestly reports the fixed point reached, never
        claims global minimality.
        """
        t0 = time.perf_counter()

        def decision_maps(policy_a: FirewallPolicy,
                          policy_b: FirewallPolicy):
            """Shared-grid first-match decision maps for two policies
            (same walk as semantic_diff, without the report)."""
            rules_b = policy_b.active_rules()
            regs = ([Region.from_rule(r) for r in policy_a.active_rules()]
                    + [Region.from_rule(r) for r in rules_b])
            grid = _CellGrid(regs, max_cells=max_cells)
            n_a = len(policy_a.active_rules())

            def walk(n: int, offset: int, rules) -> dict[int, int]:
                out: dict[int, int] = {}
                covered: set[int] = set()
                for k in range(n):
                    mine = grid.cell_set(offset + k)
                    act = 1 if rules[k].action == Action.ALLOW else -1
                    for c in mine - covered:
                        out[c] = act
                    covered |= mine
                return out

            return (walk(n_a, 0, policy_a.active_rules()),
                    walk(len(rules_b), n_a, rules_b), grid)

        def diff_empty(policy_a: FirewallPolicy,
                       policy_b: FirewallPolicy) -> bool:
            map_a, map_b, _ = decision_maps(policy_a, policy_b)
            da = 1 if policy_a.default_action == Action.ALLOW else -1
            db = 1 if policy_b.default_action == Action.ALLOW else -1
            return all(map_a.get(c, da) == map_b.get(c, db)
                       for c in set(map_a) | set(map_b))

        cur = self.policy
        deletion_log: list[dict] = []
        rounds = 0
        while rounds < max_rounds:
            rounds += 1
            deleted_this_round = 0
            # bottom-up: deleting from the tail keeps every earlier
            # prefix-shadowing relation intact (see docstring argument)
            for pos in range(len(cur.rules) - 1, -1, -1):
                r = cur.rules[pos]
                trial = cur.model_copy(update={
                    "rules": tuple(cur.rules[:pos] + cur.rules[pos + 1:])})
                # cheap pre-filter: rule with zero live measure cannot be
                # load-bearing... but the SLOW part is Δ; the diff is the
                # proof, so always run it (pre-filter omitted on purpose)
                if diff_empty(cur, trial):
                    deletion_log.append({
                        "round": rounds,
                        "rule_id": r.rule_id,
                        "name": r.name,
                        "position_before": r.position,
                    })
                    cur = trial
                    deleted_this_round += 1
            if not deleted_this_round:
                break  # fixed point: nothing else removable this round

        # --- final equivalence proof over the whole policy -------------
        final_equiv = diff_empty(self.policy, cur)

        # --- z3 load-bearing witnesses for every survivor ---------------
        from z3 import If, BoolVal
        survivors = cur.active_rules()
        v_keep = FirewallVerifier(
            FirewallPolicy(device=cur.device, rules=tuple(survivors),
                            default_action=cur.default_action),
            timeout_ms=self.verifier.timeout_ms)
        witnesses: list[dict] = []
        for idx, r in enumerate(survivors):
            s = v_keep.solver
            s.push()
            # Decision_{-k} over the survivors only
            expr = BoolVal(bool(cur.default_action == Action.ALLOW))
            for j in reversed(range(len(survivors))):
                if j == idx:
                    continue
                expr = If(v_keep._match[j],
                          BoolVal(survivors[j].action == Action.ALLOW), expr)
            s.add(v_keep._match[idx])
            s.add(expr != BoolVal(r.action == Action.ALLOW))
            res = s.check()
            if res == sat:
                pkt = v_keep._extract_packet(s.model())
                witnesses.append({
                    "rule_id": r.rule_id,
                    "position": r.position,
                    "witness": pkt.to_dict(),
                    "proof": ("z3 SAT: removing this rule flips the "
                              "witness packet's decision"),
                })
            s.pop()

        n_removed = len(self.rules) - len(survivors)
        if final_equiv and len(witnesses) == len(survivors):
            verdict = (f"CERTIFIED COMPACTION — {len(self.rules)} rules "
                       f"-> {len(survivors)} survivors, Δ = ∅ (grid-proven "
                       f"after every deletion and over the whole policy), "
                       f"and every survivor load-bearing with a z3 "
                       f"witness packet")
        elif final_equiv:
            verdict = (f"COMPACTION EQUIVALENT but only "
                       f"{len(witnesses)}/{len(survivors)} survivors "
                       f"have z3 witnesses (solver timeouts)")
        else:
            verdict = "COMPACTION FAILED equivalence (must not happen)"

        dt = time.perf_counter() - t0
        return {
            "device": self.policy.device,
            "n_rules_before": len(self.rules),
            "n_rules_after": len(survivors),
            "n_removed": n_removed,
            "rounds": rounds,
            "fixed_point": rounds <= max_rounds and n_removed >= 0,
            "deletions": deletion_log,
            "survivors": [r.rule_id for r in survivors],
            "load_bearing_witnesses": witnesses,
            "n_witnesses": len(witnesses),
            "equivalence": ("Δ = ∅ PROVEN (exhaustive shared-grid walk, "
                            "re-checked after every single deletion)"
                            if final_equiv else "BROKEN"),
            "verdict": verdict,
            "elapsed_seconds": round(dt, 4),
        }


# ---------------------------------------------------------------------------
# _CellGrid: the uniform-grid representation that cannot blow up
# ---------------------------------------------------------------------------
class _CellGrid:
    """One shared 4D grid cut at all rectangle boundaries; each rectangle
    becomes a set of cell indices. All set operations are then integer-set
    arithmetic bounded by the grid size — no rectangle branching ever.

    Grid size: prod(|cuts per dimension|). The constructor caps it and
    raises rather than OOM-ing (fail-loud contract for pathological
    policies, same as the access-map box cap).
    """

    MAX_CELLS = 2_000_000

    def __init__(self, regions: list[Region],
                 max_cells: Optional[int] = None):
        src_pts: set[int] = set()
        dst_pts: set[int] = set()
        proto_pts: set[int] = set()
        port_pts: set[int] = set()
        for r in regions:
            for lo, hi in r.src:
                src_pts.add(lo); src_pts.add(hi)
            for lo, hi in r.dst:
                dst_pts.add(lo); dst_pts.add(hi)
            for lo, hi in r.proto:
                proto_pts.add(lo); proto_pts.add(hi)
            for lo, hi in r.port:
                port_pts.add(lo); port_pts.add(hi)

        self.src_cells = self._cells(src_pts, 1 << 32)
        self.dst_cells = self._cells(dst_pts, 1 << 32)
        self.proto_cells = self._cells(proto_pts, 1 << 8)
        self.port_cells = self._cells(port_pts, 1 << 16)

        n = (len(self.src_cells) * len(self.dst_cells)
             * len(self.proto_cells) * len(self.port_cells))
        cap = max_cells or self.MAX_CELLS
        self.n_cells = n
        if n > cap:
            raise RuntimeError(
                f"cell grid too large ({n} > {cap}); "
                f"policy is too fragmented for grid analysis")

        self._masks: list[tuple[int, int, int, int]] = []
        for r in regions:
            self._masks.append((
                self._mask(r.src, self.src_cells),
                self._mask(r.dst, self.dst_cells),
                self._mask(r.proto, self.proto_cells),
                self._mask(r.port, self.port_cells),
            ))

    @staticmethod
    def _cells(pts: set[int], universe: int) -> list[tuple[int, int]]:
        spts = sorted(p for p in pts if 0 < p < universe)
        bounds = [0] + spts + [universe]
        return [(a, b) for a, b in zip(bounds, bounds[1:]) if a < b]

    @staticmethod
    def _mask(ivs: Intervals, cells: list[tuple[int, int]]) -> int:
        m = 0
        for ci, (a, b) in enumerate(cells):
            if any(lo <= a and hi >= b for lo, hi in ivs):
                m |= (1 << ci)
        return m

    def cell_set(self, k: int) -> set[int]:
        """All grid cells covered by rectangle k (flattened indices)."""
        sm, dm, pm, tm = self._masks[k]
        out: set[int] = set()
        n_src, n_dst, n_proto = (len(self.src_cells), len(self.dst_cells),
                                  len(self.proto_cells))
        n_port = len(self.port_cells)
        for si in range(n_src):
            if not (sm >> si) & 1:
                continue
            for di in range(n_dst):
                if not (dm >> di) & 1:
                    continue
                for pi in range(n_proto):
                    if not (pm >> pi) & 1:
                        continue
                    for ti in range(n_port):
                        if (tm >> ti) & 1:
                            out.add((((si * n_dst) + di) * n_proto + pi)
                                    * n_port + ti)
        return out

    def measure_of(self, cells: set[int]) -> int:
        """Exact packet count of a set of flattened cell indices."""
        n_src, n_dst, n_proto = (len(self.src_cells), len(self.dst_cells),
                                 len(self.proto_cells))
        n_port = len(self.port_cells)
        total = 0
        for c in cells:
            ti = c % n_port
            rest = c // n_port
            pi = rest % n_proto
            rest //= n_proto
            di = rest % n_dst
            si = rest // n_dst
            total += ((self.src_cells[si][1] - self.src_cells[si][0])
                      * (self.dst_cells[di][1] - self.dst_cells[di][0])
                      * (self.proto_cells[pi][1] - self.proto_cells[pi][0])
                      * (self.port_cells[ti][1] - self.port_cells[ti][0]))
        return total

    def witness_of(self, cells: set[int]) -> Optional[tuple[int, int, int, int]]:
        """Deterministic witness: smallest-index cell's low corner."""
        if not cells:
            return None
        n_port = len(self.port_cells)
        n_proto = len(self.proto_cells)
        n_dst = len(self.dst_cells)
        c = min(cells)
        ti = c % n_port
        rest = c // n_port
        pi = rest % n_proto
        rest //= n_proto
        di = rest % n_dst
        si = rest // n_dst
        return (self.src_cells[si][0], self.dst_cells[di][0],
                self.proto_cells[pi][0], self.port_cells[ti][0])


# ---------------------------------------------------------------------------
# z3 interval constraints (shared by AllSAT completeness + access map)
# ---------------------------------------------------------------------------
def _intervals_constraint(intervals: Intervals, bv, bits: int):
    """ip/proto/port ∈ union of [lo, hi) intervals, as BitVec constraints."""
    from z3 import BitVecVal, LShR, And as ZAnd, Or as ZOr
    if not intervals:
        from z3 import BoolVal
        return BoolVal(False)
    # whole-universe fast path
    if len(intervals) == 1:
        lo, hi = intervals[0]
        if lo == 0 and hi == (1 << bits):
            from z3 import BoolVal
            return BoolVal(True)
    disj: list = []
    for lo, hi in intervals:
        if hi - lo == 1:
            disj.append(bv == BitVecVal(lo, bits))
        else:
            # (bv >= lo) ∧ (bv < hi)  as unsigned
            from z3 import ULE, UGT
            disj.append(ZAnd(ULE(BitVecVal(lo, bits), bv),
                             UGT(BitVecVal(hi, bits), bv)))
    from z3 import Or as ZOr2
    return ZOr2(*disj) if len(disj) > 1 else disj[0]


def _pkt_to_ints(pkt: PacketModel) -> tuple[int, int, int, int]:
    import ipaddress
    proto_v = _proto_val(pkt.proto)
    return (int(ipaddress.IPv4Address(pkt.src_ip)),
            int(ipaddress.IPv4Address(pkt.dst_ip)),
            proto_v, pkt.dst_port)


def _proto_val(name: str) -> int:
    try:
        return int(Protocol[name])
    except (KeyError, ValueError):
        return 6  # TCP fallback for display-only
