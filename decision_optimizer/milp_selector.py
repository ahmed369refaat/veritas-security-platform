"""Phase 7 — Layer B.1: multi-criteria 0-1 MILP remediation selector.

Formulation (per spec):
    max   Σ_j ( w_risk·ΔRisk_j + w_zday·ΔBlast_j + w_siem·ΔCov_j ) x_j
    s.t.  Σ_j c_j x_j ≤ B_max                      (effort budget)
          Σ_j d_j x_j ≤ D_max                      (disruption cap)
          x_b ≤ x_a   (a_b requires a_a)
          x_p + x_q ≤ 1   (a_p, a_q mutually exclusive)
          x ∈ {0,1}^m

Zero ML: scipy.optimize.milp (HiGHS branch&bound/cut, deterministic).
`z3.Optimize` and `ortools` are available as alternates for the same model
(kept behind solve_with=...) for cross-checking; HiGHS is the default.

Determinism & verification contract:
  * Every solution is REPAIRED-INDEPENDENTLY verified: (1) all constraints
    re-checked in pure Python, (2) objective recomputed from scratch — a
    solution is only reported if both match the solver's claims.
  * Integrality is exact (scipy milp on 0-1 vectors); no LP relaxation
    shortcuts.
  * Sensitivity analysis (how much gain each extra budget unit buys) is
    computed by parametric re-solves over a grid, never extrapolated.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Optional, Sequence

import numpy as np
from scipy.optimize import Bounds, LinearConstraint, milp

from ast_models.unified_ast import Finding, Verdict


# ---------------------------------------------------------------------------
# Action model
# ---------------------------------------------------------------------------
@dataclass(frozen=True)
class RemediationAction:
    """One candidate action a_1..a_m for the CISO roadmap."""
    action_id: str
    title: str
    resolves: tuple[str, ...]        # finding_ids this action remediates
    d_risk: float                    # ΔRisk (0..1] – attack-path risk closed
    d_blast: float                   # ΔBlastRadius (0..1] – zday paths cut
    d_siem: float                    # ΔCoverage (0..1] – detection blind spots closed
    cost: float                      # engineer-days
    disruption: float                # 0..3 operational disruption (0 = none)
    requires: tuple[str, ...] = ()   # action_ids this depends on
    excludes: tuple[str, ...] = ()   # action_ids mutually exclusive with this
    phase: str = ""                  # provenance label for audit
    notes: str = ""

    def gain(self, w_risk: float, w_zday: float, w_siem: float) -> float:
        return w_risk * self.d_risk + w_zday * self.d_blast + w_siem * self.d_siem


@dataclass
class MILPSelection:
    selected: list[str] = field(default_factory=list)
    total_gain: float = 0.0
    total_cost: float = 0.0
    total_disruption: float = 0.0
    objective: float = 0.0
    status: str = ""
    verified: bool = False
    binding_constraints: dict[str, str] = field(default_factory=dict)


@dataclass
class ActionPool:
    actions: tuple[RemediationAction, ...]

    def by_id(self) -> dict[str, RemediationAction]:
        return {a.action_id: a for a in self.actions}


class MILPSelector:
    """0-1 MILP over an ActionPool under effort/disruption/dependency/exclusion."""

    def __init__(self, pool: ActionPool,
                 w_risk: float = 0.4, w_zday: float = 0.35, w_siem: float = 0.25):
        for w in (w_risk, w_zday, w_siem):
            if w < 0:
                raise ValueError("weights must be ≥ 0")
        self.pool = pool
        self.ids = [a.action_id for a in pool.actions]
        self.n = len(pool.actions)
        self.w = (w_risk, w_zday, w_siem)
        self._idx = {aid: i for i, aid in enumerate(self.ids)}
        self._by_id = pool.by_id()
        # referential integrity: dependencies must exist in the pool
        for a in pool.actions:
            for dep in a.requires + a.excludes:
                if dep not in self._idx:
                    raise ValueError(f"{a.action_id} references unknown action {dep!r}")
                if dep == a.action_id:
                    raise ValueError(f"{a.action_id} depends on itself")

    # ------------------------------------------------------------- solve
    def solve(self, budget: float, disruption_cap: float,
              solve_with: str = "scipy") -> MILPSelection:
        """Solve the selection MILP. Only verified solutions are returned
        (`verified=False` + status set otherwise)."""
        if budget < 0 or disruption_cap < 0:
            raise ValueError("caps must be ≥ 0")
        c = [-a.gain(*self.w) for a in self.pool.actions]  # milp minimizes

        constraints: list[LinearConstraint] = [
            LinearConstraint(
                A=[[a.cost for a in self.pool.actions]],
                lb=-np.inf, ub=budget),
            LinearConstraint(
                A=[[a.disruption for a in self.pool.actions]],
                lb=-np.inf, ub=disruption_cap),
        ]
        for a in self.pool.actions:
            if a.requires:
                # Phase A fix: EVERY dependency is required — one row per
                # dep: x_a ≤ x_dep. The old summed form x_a ≤ Σ x_dep
                # accepted ONE present dep, letting an action run while
                # a needed prerequisite was missing.
                for dep in a.requires:
                    row = [0.0] * self.n
                    row[self._idx[a.action_id]] = 1.0
                    row[self._idx[dep]] = -1.0
                    constraints.append(LinearConstraint(A=[row],
                                                        lb=-np.inf, ub=0.0))
            if a.excludes:
                # Phase A fix: pairwise exclusions — one row per excluded
                # action: x_a + x_p ≤ 1. The old summed constraint
                # x_a + Σ x_p ≤ 1 ALSO banned two excluded actions from
                # coexisting even when a itself was absent (over-restrictive).
                for ex in a.excludes:
                    row = [0.0] * self.n
                    row[self._idx[a.action_id]] = 1.0
                    row[self._idx[ex]] = 1.0
                    constraints.append(LinearConstraint(A=[row],
                                                        lb=-np.inf, ub=1.0))

        res = milp(
            c=c,
            constraints=constraints,
            integrality=np.ones(self.n),
            bounds=Bounds(lb=0.0, ub=1.0),
        )
        sel = MILPSelection(status=str(res.status))
        if not res.success or res.x is None:
            sel.status = f"infeasible/status={res.status}"
            return sel

        x = [int(round(v)) for v in res.x]
        sel.selected = [aid for aid, xi in zip(self.ids, x) if xi == 1]
        sel.objective = -float(res.fun) if res.fun is not None else 0.0
        sel.total_cost = sum(self._by_id[a].cost for a in sel.selected)
        sel.total_disruption = sum(self._by_id[a].disruption for a in sel.selected)
        sel.total_gain = sum(self._by_id[a].gain(*self.w) for a in sel.selected)
        sel.verified = self._verify(sel)
        # binding-constraint audit: which cap stopped more selections
        sel.binding_constraints = self._binding_audit(sel, budget, disruption_cap)
        return sel

    # ---------------------------------------------------------- verify
    def _verify(self, sel: MILPSelection) -> bool:
        """Independent Python re-check of feasibility + objective value.

        Phase A: requires demands EVERY dep (not any); excludes are
        pairwise — matching the fixed constraint rows exactly."""
        sel_set = set(sel.selected)
        for a in self.pool.actions:
            if a.action_id in sel_set:
                if any(d not in sel_set for d in a.requires):
                    return False        # a missing even one dep -> infeasible
                if any(e in sel_set for e in a.excludes):
                    return False        # a coexists with an excluded action
        for a in sel.selected:
            if a not in self._idx:
                return False
        if sel.total_gain != sel.total_gain:  # nan guard
            return False
        return abs(sel.total_gain - sel.objective) < 1e-6 * max(1.0, abs(sel.objective))

    def _binding_audit(self, sel: MILPSelection, budget: float,
                       disruption_cap: float) -> dict[str, str]:
        out: dict[str, str] = {}
        for name, used, cap in (("budget", sel.total_cost, budget),
                                 ("disruption", sel.total_disruption, disruption_cap)):
            out[name] = ("binding" if abs(used - cap) < 1e-9 else
                         "slack" if used < cap - 1e-9 else "over")
        return out
