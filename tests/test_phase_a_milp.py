"""Phase A — MILP constraint semantics fixes (fail-first tests).

  A-2a  `requires` must demand EVERY dependency, not just one.
        The old constraint `x_a ≤ Σ_dep x_dep` lets a₂ (which requires
        BOTH a₁ and a₃) run with only a₁ present. The correct encoding
        is per-dependency: x_a ≤ x_dep for EACH dep — a needs all of them.
        The old _verify checked `any(d in sel_set)` — matching the
        wrong constraint, so the bug was self-consistent and invisible.
  A-2b  `excludes` must be pairwise per (a, p) pair: selecting a
        forbids EACH excluded action. The old single summed constraint
        x_a + Σ x_p ≤ 1 is weaker: with TWO excluded actions p, q the
        old constraint still allows x_p = 1 (a=0, q=0, sum=1) — wait,
        that is exactly what pairwise says too when a=0. The REAL
        difference: old constraint forbids a AND (p or q) together but
        also incorrectly forbids p AND q together (x_a=0, x_p=x_q=1
        gives sum 2 > 1) even though a is absent — p and q are only
        mutually exclusive THROUGH a. Pairwise (x_a + x_p ≤ 1 for each
        pair) allows p and q together when a is not selected.

Both tests failed on the pre-fix code (fail-first contract).
"""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from decision_optimizer.milp_selector import (ActionPool, MILPSelector,
                                               RemediationAction)


def act(aid, **kw) -> RemediationAction:
    base = dict(action_id=aid, title=aid, resolves=(),
                d_risk=0.5, d_blast=0.5, d_siem=0.5,
                cost=1.0, disruption=0.5)
    base.update(kw)
    return RemediationAction(**base)


class TestRequiresAllDependencies:
    """A-2a: a2 requires (a1, a3) -> BOTH must be selected with a2."""

    def test_partial_dependencies_rejected(self):
        # a2 requires a1 AND a3. Big budget. The old 'any' semantics
        # could return {a1, a2} (a3 missing); the correct answer
        # requires a3 whenever a2 is in.
        pool = ActionPool(actions=(
            act("a1", d_risk=0.2),
            act("a3", d_risk=0.2),
            act("a2", d_risk=0.9, requires=("a1", "a3")),
        ))
        sel = MILPSelector(pool).solve(budget=100.0, disruption_cap=10.0)
        assert sel.verified
        if "a2" in sel.selected:
            assert "a1" in sel.selected and "a3" in sel.selected, (
                f"a2 selected with partial deps: {sel.selected}")

    def test_requires_all_beats_single_dep_formulation(self):
        """The regression itself, head-on: old constraint x_a2 ≤ x_a1 + x_a3
        is satisfied by ONE dep; the correct x_a2 ≤ x_a1 ∧ x_a2 ≤ x_a3 is
        violated. Craft a pool where the MILP optimum under the WRONG
        constraint selects a2 with only one dep — feasible for the old
        model, infeasible for the correct one."""
        # a1, a3 expensive; a2 requires both; budget fits a2 + only ONE dep.
        # Old model: {a2, a1} feasible (x_a2 ≤ x_a1+x_a3 = 1+0 = 1 ok)
        # Correct model: {a2, a1} violates x_a2 ≤ x_a3 — a2 can't be in.
        pool = ActionPool(actions=(
            act("a1", d_risk=0.3, cost=4.0),
            act("a3", d_risk=0.3, cost=4.0),
            act("a2", d_risk=1.0, cost=1.0, requires=("a1", "a3")),
        ))
        sel = MILPSelector(pool).solve(budget=6.0, disruption_cap=10.0)
        assert sel.verified
        # either a2 is absent, or both deps are present — never partial
        if "a2" in sel.selected:
            assert {"a1", "a3"} <= set(sel.selected)

    def test_verify_method_checks_all_deps(self):
        """_verify itself must reject partial dependency sets."""
        pool = ActionPool(actions=(
            act("a1"), act("a3"),
            act("a2", requires=("a1", "a3")),
        ))
        sel = MILPSelector(pool).solve(budget=100.0, disruption_cap=10.0)
        # force a bogus partial selection and re-verify by hand
        from decision_optimizer.milp_selector import MILPSelection
        bad = MILPSelection(selected=["a1", "a2"])
        bad.total_gain = sum(pool.by_id()[a].gain(*MILPSelector(pool).w)
                             for a in bad.selected)
        bad.objective = bad.total_gain
        assert not MILPSelector(pool)._verify(bad)


class TestExcludesPairwise:
    """A-2b: exclusions are per-pair, not one summed constraint."""

    def test_two_excluded_actions_selectable_together(self):
        """a excludes p and q. p and q have NO relation to each other:
        selecting BOTH p and q (without a) must be allowed.
        The old summed constraint x_a + x_p + x_q ≤ 1 forbade p+q
        even with a absent — over-restrictive."""
        pool = ActionPool(actions=(
            act("a", d_risk=0.1),
            act("p", d_risk=0.6),
            act("q", d_risk=0.6),
            act("a", excludes=("p", "q")),  # will raise? no—duplicate id
        ))
        # note: duplicate action_id is illegal; rebuild properly below
        pool = ActionPool(actions=(
            act("p", d_risk=0.6, cost=1.0),
            act("q", d_risk=0.6, cost=1.0),
            act("a", d_risk=0.1, excludes=("p", "q")),
        ))
        sel = MILPSelector(pool).solve(budget=10.0, disruption_cap=10.0)
        assert sel.verified
        assert set(sel.selected) == {"p", "q"}, (
            f"p and q must be co-selectable without a; got {sel.selected}")

    def test_a_with_either_excluded_forbidden(self):
        """a excludes p and q: selecting a forbids p AND q each."""
        pool = ActionPool(actions=(
            act("a", d_risk=0.9, excludes=("p", "q")),
            act("p", d_risk=0.5),
            act("q", d_risk=0.5),
        ))
        sel = MILPSelector(pool).solve(budget=10.0, disruption_cap=10.0)
        assert sel.verified
        if "a" in sel.selected:
            assert "p" not in sel.selected and "q" not in sel.selected

    def test_verify_method_checks_pairwise(self):
        pool = ActionPool(actions=(
            act("p"), act("q"),
            act("a", excludes=("p", "q")),
        ))
        s = MILPSelector(pool)
        from decision_optimizer.milp_selector import MILPSelection
        bad = MILPSelection(selected=["a", "p"])
        bad.total_gain = sum(pool.by_id()[x].gain(*s.w) for x in bad.selected)
        bad.objective = bad.total_gain
        assert not s._verify(bad)
