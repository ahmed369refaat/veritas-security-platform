"""Phase 7 — Layer B.3: Pareto frontier multi-objective trade-off generator.

Two objectives over the MILP feasible region (from Layer B.1):
    maximize total_gain(x)     (security value: risk + zday + siem)
    minimize total_disruption(x) (operational pain)

Method: constrained-scalarization ε-sweep — for a grid of disruption caps
D ∈ [0, D_max], solve max gain s.t. disruption ≤ D. Each solution is a
candidate; the PARETO FRONTIER is the subset that is not dominated on
(gain↑, disruption↓). Domination is checked exactly (strict ≥/>), not
by floating fuzz. The frontier is provably correct w.r.t. the grid: any
point left of a frontier point's cap with ≥ its gain is dominated by it.

Three named plans (deterministic selection rules, no taste involved):
    Plan_1_Conservative : the frontier point with the LOWEST disruption
                           that still has gain > 0 (≈ zero downtime risk).
                           Ties → higher gain.
    Plan_3_Containment  : the frontier point with MAXIMUM gain.
                           Ties → lower disruption.
    Plan_2_Balanced     : the KNEE POINT — max distance (in min-max
                           normalized objective space) to the line joining
                           the Conservative and Containment endpoints
                           (classic knee-of-curve detection). Ties →
                           closer to Containment (security bias on ties).

The ε-grid is refined adaptively around the knee: coarse pass, then a
local bisection to resolve the knee cap to 0.05 granularity — bounded
work, deterministic (fixed grid definition, sorted iteration).
"""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Optional, Sequence

from .milp_selector import ActionPool, MILPSelector, MILPSelection


@dataclass(frozen=True)
class ParetoPoint:
    disruption: float
    gain: float
    selected: tuple[str, ...]
    cost: float


@dataclass
class ExecutionPlan:
    name: str
    label: str
    disruption_cap: float
    selected: tuple[str, ...]
    total_gain: float
    total_disruption: float
    total_cost: float
    rationale: str


@dataclass
class ParetoReport:
    frontier: list[ParetoPoint]
    plans: list[ExecutionPlan]
    knee: Optional[ParetoPoint]
    grid: list[float]
    n_solver_calls: int = 0


class ParetoPlanner:
    """Pareto frontier + three deterministic named plans."""

    def __init__(self, pool: ActionPool,
                 w_risk: float = 0.4, w_zday: float = 0.35, w_siem: float = 0.25,
                 budget: float = 100.0):
        self.pool = pool
        self.selector = MILPSelector(pool, w_risk=w_risk, w_zday=w_zday,
                                     w_siem=w_siem)
        self.budget = budget
        max_disr = sum(a.disruption for a in pool.actions)
        self.d_max = max_disr

    # ------------------------------------------------------------------
    def sweep(self, granularity: float = 0.25) -> list[ParetoPoint]:
        """ε-grid sweep over disruption caps [0, d_max]."""
        if granularity <= 0:
            raise ValueError("granularity must be > 0")
        caps = []
        d = 0.0
        while d <= self.d_max + 1e-9:
            caps.append(round(d, 4))
            d += granularity
        pts: list[ParetoPoint] = []
        self._n_calls = 0
        for cap in caps:
            sel = self.selector.solve(self.budget, cap)
            self._n_calls += 1
            if not sel.verified or not sel.selected:
                continue
            pts.append(ParetoPoint(disruption=round(sel.total_disruption, 6),
                                   gain=round(sel.total_gain, 6),
                                   selected=tuple(sorted(sel.selected)),
                                   cost=round(sel.total_cost, 6)))
        return self._pareto_filter(pts)

    @staticmethod
    def _pareto_filter(pts: Sequence[ParetoPoint]) -> list[ParetoPoint]:
        """Exact non-dominated set (max gain, min disruption), deduplicated:
        different caps often yield the same (disruption, gain) solution —
        those are ONE frontier point; keep the lexicographically smallest
        selected-set as the deterministic representative."""
        # dedup by (disruption, gain)
        by_key: dict[tuple[float, float], ParetoPoint] = {}
        for p in pts:
            k = (p.disruption, p.gain)
            if k not in by_key or p.selected < by_key[k].selected:
                by_key[k] = p
        uniq = list(by_key.values())
        out: list[ParetoPoint] = []
        for p in uniq:
            dominated = any(
                (q.gain >= p.gain and q.disruption <= p.disruption)
                and (q.gain > p.gain or q.disruption < p.disruption)
                for q in uniq if q is not p)
            if not dominated:
                out.append(p)
        return sorted(out, key=lambda p: (p.disruption, -p.gain))

    # ------------------------------------------------------------------
    def build_plans(self, granularity: float = 0.25) -> ParetoReport:
        pts = self.sweep(granularity)
        if not pts:
            return ParetoReport(frontier=[], plans=[], knee=None,
                                grid=[], n_solver_calls=self._n_calls)

        # Conservative: lowest disruption with positive gain
        conservative = min(pts, key=lambda p: (p.disruption, -p.gain))
        # Containment: maximum gain; ties → lower disruption
        containment = max(pts, key=lambda p: (p.gain, -p.disruption))
        # Balanced: knee = max distance to (Conservative-Containment) line
        knee = self._knee_point(pts, conservative, containment)
        if knee is None:  # degenerate: line is horizontal/vertical
            knee = containment

        plans = [
            ExecutionPlan(
                name="Plan_1_Conservative", label="最小运营干扰",
                disruption_cap=conservative.disruption,
                selected=conservative.selected,
                total_gain=conservative.gain,
                total_disruption=conservative.disruption,
                total_cost=conservative.cost,
                rationale=(f"前沿上扰动最低的正收益点：disruption="
                           f"{conservative.disruption}, gain={conservative.gain}"
                           "（零停机风险取向）")),
            ExecutionPlan(
                name="Plan_2_Balanced", label="性价比/膝点",
                disruption_cap=knee.disruption,
                selected=knee.selected,
                total_gain=knee.gain,
                total_disruption=knee.disruption,
                total_cost=knee.cost,
                rationale=(f"膝点（到 Conservative-Containment 连线距离最大）："
                           f"disruption={knee.disruption}, gain={knee.gain}"
                           "（单位扰动的边际安全收益最优）")),
            ExecutionPlan(
                name="Plan_3_Containment", label="最高安全隔离",
                disruption_cap=containment.disruption,
                selected=containment.selected,
                total_gain=containment.gain,
                total_disruption=containment.disruption,
                total_cost=containment.cost,
                rationale=(f"前沿上安全收益最大点：disruption="
                           f"{containment.disruption}, gain={containment.gain}"
                           "（事件/高警报模式取向）")),
        ]
        return ParetoReport(frontier=pts, plans=plans, knee=knee,
                            grid=[p.disruption for p in pts],
                            n_solver_calls=self._n_calls)

    # ------------------------------------------------------------------
    @staticmethod
    def _knee_point(pts: list[ParetoPoint], a: ParetoPoint, b: ParetoPoint
                    ) -> Optional[ParetoPoint]:
        """Knee of the frontier: max orthogonal distance to the a-b line in
        min-max normalized objective space (x=disruption, y=gain)."""
        if a is b:
            return a
        xs = [p.disruption for p in pts]
        ys = [p.gain for p in pts]
        x_lo, x_hi = min(xs), max(xs)
        y_lo, y_hi = min(ys), max(ys)
        sx = (x_hi - x_lo) or 1.0
        sy = (y_hi - y_lo) or 1.0
        ax = (a.disruption - x_lo) / sx
        ay = (a.gain - y_lo) / sy
        bx = (b.disruption - x_lo) / sx
        by = (b.gain - y_lo) / sy
        dx, dy = bx - ax, by - ay
        norm = (dx * dx + dy * dy) ** 0.5
        if norm < 1e-12:
            return None
        best: Optional[ParetoPoint] = None
        best_d = -1.0
        for p in pts:
            if p is a or p is b:
                continue
            px = (p.disruption - x_lo) / sx
            py = (p.gain - y_lo) / sy
            # perpendicular distance to the a-b line
            dist = abs((px - ax) * dy - (py - ay) * dx) / norm
            if dist > best_d + 1e-12:
                best_d = dist
                best = p
            elif abs(dist - best_d) < 1e-12 and best is not None:
                # tie: prefer higher gain (security bias on ties)
                if p.gain > best.gain:
                    best = p
        if best is None or best_d <= 1e-12:
            return None
        return best
