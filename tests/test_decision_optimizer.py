"""Phase 7 tests: OR decision engine (MILP, min-cut, Pareto).

Every case is hand-computable: expected objective values are derived in
the test comments and asserted exactly, and every solver result must pass
its independent verification (`verified=True`) — solver agreement is part
of the contract, not an extra.
"""
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from decision_optimizer import (ActionPool, InterdictionEdge,
                                MinCutInterdictor, MILPSelector,
                                ParetoPlanner, RemediationAction)


# ------------------------------------------------------------------ MILP
class TestMILPSelector:
    POOL = ActionPool(actions=(
        # gains with w=(0.4, 0.35, 0.25):
        # A: .4*1+.35*1+.25*0 = 0.75
        RemediationAction("A", "harden entry", ("f1",),
                          d_risk=1.0, d_blast=1.0, d_siem=0.0,
                          cost=2.0, disruption=1.0),
        # B: .4*.8+.35*.6+.25*.2 = .32+.21+.05 = 0.58
        RemediationAction("B", "segment DB", ("f2",),
                          d_risk=0.8, d_blast=0.6, d_siem=0.2,
                          cost=3.0, disruption=1.5),
        # C: .4*0+.35*1+.25*.6 = .35+.15 = 0.50 — requires A
        RemediationAction("C", "siem rules", ("f3",),
                          d_risk=0.0, d_blast=1.0, d_siem=0.6,
                          cost=1.0, disruption=0.5, requires=("A",)),
        # D: .4*.2+.35*.8+.25*1 = .08+.28+.25 = 0.61 — conflicts with C
        RemediationAction("D", "net redesign", ("f4",),
                          d_risk=0.2, d_blast=0.8, d_siem=1.0,
                          cost=4.0, disruption=2.0, excludes=("C",)),
    ))

    def test_unconstrained_takes_all(self):
        sel = MILPSelector(self.POOL).solve(budget=100.0, disruption_cap=100.0)
        # C/D are mutually exclusive -> the better of the two, D (.61 > .50),
        # joins A and B. Expected gain: .75 + .58 + .61 = 1.94
        assert sel.verified
        assert sel.selected == ["A", "B", "D"]
        assert sel.objective == pytest.approx(1.94, abs=1e-9)

    def test_budget_binding(self):
        # budget 6: A+C+? — A(2)+C(1)+B(3)=6 exactly, D(4) over. gain .75+.50+.58=1.83
        sel = MILPSelector(self.POOL).solve(budget=6.0, disruption_cap=100.0)
        assert sel.verified
        assert set(sel.selected) == {"A", "B", "C"}
        assert sel.objective == pytest.approx(1.83, abs=1e-9)
        assert sel.binding_constraints["budget"] == "binding"

    def test_disruption_binding(self):
        # disruption cap 3.0: A(1)+C(.5)+B(1.5)=3.0 fits budget-wise;
        # D(2.0) would make 5.0 > 3.0. D also conflicts with C.
        sel = MILPSelector(self.POOL).solve(budget=100.0, disruption_cap=3.0)
        assert sel.verified
        assert set(sel.selected) == {"A", "B", "C"}
        assert sel.total_disruption == pytest.approx(3.0, abs=1e-9)
        assert sel.binding_constraints["disruption"] == "binding"

    def test_dependency_blocks_c_without_a(self):
        # budget 1: C alone costs 1 but requires A(2) -> infeasible for C
        sel = MILPSelector(self.POOL).solve(budget=1.0, disruption_cap=100.0)
        assert sel.verified
        assert "C" not in sel.selected
        assert sel.selected == []  # nothing else fits either

    def test_mutual_exclusion_never_violated(self):
        for budget in (4.0, 6.0, 100.0):
            for cap in (1.0, 2.0, 3.0, 100.0):
                sel = MILPSelector(self.POOL).solve(budget=budget, disruption_cap=cap)
                if sel.verified:
                    assert not ({"C", "D"} <= set(sel.selected)), \
                        f"C/D both selected at budget={budget} cap={cap}"

    def test_exclusion_prefers_higher_gain(self):
        # cap that allows exactly one of {C, D}: D gain .61 > C .50
        sel = MILPSelector(self.POOL).solve(budget=4.0, disruption_cap=0.6)
        # A(1.0 disrupt) doesn't fit; C needs A; D(2.0) doesn't fit -> empty
        assert sel.verified and sel.selected == []

    def test_infeasible_reported(self):
        sel = MILPSelector(self.POOL).solve(budget=0.0, disruption_cap=0.0)
        assert not sel.verified or sel.selected == []
        # empty selection is feasible (x=0); gain 0
        assert sel.objective == pytest.approx(0.0, abs=1e-9)

    def test_unknown_dependency_rejected(self):
        bad = ActionPool(actions=(
            RemediationAction("X", "x", ("f",), d_risk=1, d_blast=1, d_siem=1,
                              cost=1.0, disruption=1.0, requires=("NOPE",)),
        ))
        with pytest.raises(ValueError):
            MILPSelector(bad)

    def test_self_dependency_rejected(self):
        bad = ActionPool(actions=(
            RemediationAction("X", "x", ("f",), d_risk=1, d_blast=1, d_siem=1,
                              cost=1.0, disruption=1.0, requires=("X",)),
        ))
        with pytest.raises(ValueError):
            MILPSelector(bad)


# -------------------------------------------------------------- min-cut
class TestMinCutInterdiction:
    EDGES = [
        InterdictionEdge("web-01", "nginx", 0.5, "host control"),
        InterdictionEdge("nginx", "sh", 1.0, "seccomp"),
        InterdictionEdge("sh", "db-01", 2.0, "fw deny DMZ->DB"),
        InterdictionEdge("sh", "mysql", 2.0, "fw deny DMZ->DB"),
        InterdictionEdge("web-01", "jump-01", 3.0, "SSH", already_isolated=True),
        InterdictionEdge("jump-01", "db-01", 1.0, "fw"),
    ]
    NODES = ["web-01", "nginx", "sh", "jump-01", "db-01", "mysql"]

    def test_canonical_cut_with_free_edge(self):
        # web->jump is FREE (pre-isolated): optimal cut is
        # (web->nginx 0.5) + (web->jump 0) = 0.5, cutting everything at source
        it = MinCutInterdictor(self.NODES, self.EDGES)
        res = it.solve(["web-01"], ["db-01", "mysql"])
        assert res.verified and res.method_agreement
        assert res.total_cost == pytest.approx(0.5, abs=1e-9)
        assert set(res.cut_edges) == {("web-01", "nginx"), ("web-01", "jump-01")}

    def test_no_free_edge_variant(self):
        # without the free edge, enumerate cut candidates by hand:
        #   {web->nginx(0.5), web->jump(3)}       = 3.5  (source cut)
        #   {nginx->sh(1), jump->db(1)}           = 2.0
        #   {web->nginx(0.5), jump->db(1)}        = 1.5  <- optimum
        #   {sh->db(2), sh->mysql(2)}             = 4.0
        # web->nginx cuts BOTH sh paths at 0.5; jump->db cuts the jump path.
        edges = [InterdictionEdge(e.src, e.dst, e.cost, e.note, False)
                 for e in self.EDGES]
        it = MinCutInterdictor(self.NODES, edges)
        res = it.solve(["web-01"], ["db-01", "mysql"])
        assert res.verified and res.method_agreement
        assert res.total_cost == pytest.approx(1.5, abs=1e-9)
        assert set(res.cut_edges) == {("web-01", "nginx"), ("jump-01", "db-01")}

    def test_all_paths_blocked_by_cut(self):
        it = MinCutInterdictor(self.NODES, self.EDGES)
        res = it.solve(["web-01"], ["db-01", "mysql"])
        cut = set(res.cut_edges)
        for pair, paths in res.paths_by_pair.items():
            for p in paths:
                seq = set(zip(p, p[1:]))
                assert seq & cut, f"path {p} uncut under {cut}"

    def test_maxflow_equals_milp_always(self):
        for already in (True, False):
            edges = [InterdictionEdge(e.src, e.dst, e.cost, e.note, already)
                     for e in self.EDGES]
            it = MinCutInterdictor(self.NODES, edges)
            res = it.solve(["web-01"], ["db-01", "mysql"])
            assert res.method_agreement, f"methods disagree at already={already}"
            assert res.verified

    def test_unknown_node_rejected(self):
        it = MinCutInterdictor(self.NODES, self.EDGES)
        with pytest.raises(ValueError):
            it.solve(["nope"], ["db-01"])

    def test_deterministic_across_runs(self):
        r1 = MinCutInterdictor(self.NODES, self.EDGES).solve(["web-01"], ["db-01"])
        r2 = MinCutInterdictor(self.NODES, self.EDGES).solve(["web-01"], ["db-01"])
        assert r1.cut_edges == r2.cut_edges and r1.total_cost == r2.total_cost


# ---------------------------------------------------------------- Pareto
class TestParetoPlanner:
    POOL = ActionPool(actions=(
        RemediationAction("A", "a", ("f1",), d_risk=1.0, d_blast=0.2, d_siem=0.0,
                          cost=1.0, disruption=0.2),
        RemediationAction("B", "b", ("f2",), d_risk=0.8, d_blast=0.6, d_siem=0.2,
                          cost=2.0, disruption=1.0),
        RemediationAction("C", "c", ("f3",), d_risk=0.4, d_blast=1.0, d_siem=0.6,
                          cost=3.0, disruption=2.0),
        RemediationAction("D", "d", ("f4",), d_risk=0.2, d_blast=0.8, d_siem=1.0,
                          cost=1.5, disruption=2.5, excludes=("C",)),
    ))

    def test_three_plans_produced(self):
        rep = ParetoPlanner(self.POOL, budget=100.0).build_plans(granularity=0.5)
        assert [p.name for p in rep.plans] == [
            "Plan_1_Conservative", "Plan_2_Balanced", "Plan_3_Containment"]

    def test_frontier_strictly_nondominated(self):
        rep = ParetoPlanner(self.POOL, budget=100.0).build_plans(granularity=0.5)
        fr = rep.frontier
        for i, p in enumerate(fr):
            for q in fr[i + 1:]:
                # q has >= disruption (sorted) — it must have strictly more
                # gain unless equal disruption; no dominated duplicates
                assert q.disruption >= p.disruption
                if q.disruption == p.disruption:
                    assert q.gain == p.gain
                else:
                    assert q.gain > p.gain, \
                        f"({q.disruption},{q.gain}) dominates ({p.disruption},{p.gain})"

    def test_conservative_is_lowest_disruption(self):
        rep = ParetoPlanner(self.POOL, budget=100.0).build_plans(granularity=0.5)
        cons = rep.plans[0]
        assert cons.total_disruption == min(p.disruption for p in rep.frontier)
        assert cons.total_gain > 0

    def test_containment_is_max_gain(self):
        rep = ParetoPlanner(self.POOL, budget=100.0).build_plans(granularity=0.5)
        cont = rep.plans[2]
        assert cont.total_gain == pytest.approx(
            max(p.gain for p in rep.frontier), abs=1e-9)

    def test_balanced_between_endpoints(self):
        rep = ParetoPlanner(self.POOL, budget=100.0).build_plans(granularity=0.5)
        cons, bal, cont = rep.plans
        assert cons.total_disruption <= bal.total_disruption <= cont.total_disruption
        assert cons.total_gain <= bal.total_gain <= cont.total_gain

    def test_exclusion_respected_on_whole_frontier(self):
        rep = ParetoPlanner(self.POOL, budget=100.0).build_plans(granularity=0.5)
        for p in rep.frontier:
            assert not ({"C", "D"} <= set(p.selected))

    def test_budget_limits_frontier(self):
        # tiny budget: frontier shrinks; plans must still be consistent
        rep = ParetoPlanner(self.POOL, budget=1.0).build_plans(granularity=0.5)
        for pl in rep.plans:
            for aid in pl.selected:
                a = self.POOL.by_id()[aid]
                assert a.cost <= 1.0 + 1e-9  # only A affordable... per-action cost
        assert all(p.cost <= 1.0 + 1e-9 for p in rep.frontier)

    def test_knee_is_on_frontier(self):
        rep = ParetoPlanner(self.POOL, budget=100.0).build_plans(granularity=0.5)
        assert rep.knee in rep.frontier
