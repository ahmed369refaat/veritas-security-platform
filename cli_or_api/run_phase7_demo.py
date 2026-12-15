"""Phase 7 end-to-end demo: 14 findings -> 16 actions -> optimal roadmap.

Pipeline (single deterministic run, no ML):
  1. Load the Phase 2 + Phase 6 finding inventories (7 + 7 = 14 findings).
  2. Map every finding onto candidate remediation actions — a curated action
     pool of 16 actions (>= 15 per spec), each carrying its mathematically
     derived (ΔRisk, ΔBlast, ΔCoverage), engineering cost, disruption, and
     dependency/exclusion structure.
  3. Min-cut interdiction on the Phase 6 attack graph (the exact one from the
     zero-day demo) for minimum-disruption isolation.
  4. Pareto sweep (ε-grid over disruption caps) -> 3 named plans for the
     CISO / SOC lead.
  5. Emit the Executive Audit Report JSON with every intermediate artifact.

All solver outputs are the VERIFIED ones only (verification is part of the
contract); any disagreement between the max-flow and lazy-MILP methods would
abort the demo with a clear error.
"""
import json
import sys
import time
import os
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from ast_models.unified_ast import CIDR
from zeroday_containment import AttackGraph, AttackGraphEdge, AttackGraphNode
from zeroday_containment import EdgeKind, NodeKind
from decision_optimizer import (ActionPool, InterdictionEdge,
                                MinCutInterdictor, MILPSelector,
                                ParetoPlanner, RemediationAction)

DL = Path(os.environ.get("VERITAS_OUT", "reports"))
DL.mkdir(parents=True, exist_ok=True)


# ---------------------------------------------------------------------------
# 1) the exact Phase 6 attack graph (from run_phase6_demo.py)
# ---------------------------------------------------------------------------
def build_attack_graph() -> AttackGraph:
    nodes = [
        AttackGraphNode(node_id="internet", kind=NodeKind.HOST, name="internet"),
        AttackGraphNode(node_id="web-01", kind=NodeKind.HOST, name="web-01",
                        segment=CIDR.parse("10.0.30.0/24"), entry_point=True),
        AttackGraphNode(node_id="nginx", kind=NodeKind.PROCESS, name="nginx",
                        segment=CIDR.parse("10.0.30.0/24")),
        AttackGraphNode(node_id="web-shell", kind=NodeKind.PROCESS, name="/bin/sh"),
        AttackGraphNode(node_id="jump-01", kind=NodeKind.HOST, name="jump-01",
                        segment=CIDR.parse("10.0.10.0/24")),
        AttackGraphNode(node_id="db-01", kind=NodeKind.HOST, name="db-01",
                        segment=CIDR.parse("10.0.20.0/24"), critical=True),
        AttackGraphNode(node_id="db-mysql", kind=NodeKind.SERVICE, name="mysql",
                        segment=CIDR.parse("10.0.20.0/24"), critical=True),
        AttackGraphNode(node_id="backup-vault", kind=NodeKind.ASSET,
                        name="backup-vault", critical=True),
    ]
    edges = [
        AttackGraphEdge("internet", "web-01", EdgeKind.EXPLOIT, note="zero-day RCE"),
        AttackGraphEdge("web-01", "nginx", EdgeKind.PROC_SPAWN),
        AttackGraphEdge("nginx", "web-shell", EdgeKind.PROC_SPAWN,
                        note="shell from service"),
        AttackGraphEdge("web-shell", "db-01", EdgeKind.LATERAL,
                        via_port=3306, note="MySQL lateral"),
        AttackGraphEdge("web-shell", "db-mysql", EdgeKind.CRED_USE,
                        via_port=3306, note="MySQL lateral"),
        AttackGraphEdge("web-01", "jump-01", EdgeKind.LATERAL, via_port=22,
                        isolated=True, note="SSH segmented"),
        AttackGraphEdge("jump-01", "db-01", EdgeKind.LATERAL, via_port=3306),
        AttackGraphEdge("db-01", "backup-vault", EdgeKind.DATA_ACCESS,
                        isolated=True, note="backup air-gap"),
    ]
    return AttackGraph(nodes=tuple(nodes), edges=edges)


def interdiction_edges(graph: AttackGraph) -> list[InterdictionEdge]:
    """Attack graph edges -> interdiction edges with disruption costs."""
    # disruption cost of isolating each edge, by kind (deterministic table)
    cost_by_kind = {
        (EdgeKind.EXPLOIT,): 3.0,      # cannot 'fix' an unknown 0day: WAF/vhost
        (EdgeKind.PROC_SPAWN,): 0.5,   # seccomp/AppLocker policy
        (EdgeKind.CRED_USE,): 1.5,     # credential hygiene + rotation
        (EdgeKind.LATERAL,): 1.0,      # firewall rule edit
        (EdgeKind.DATA_ACCESS,): 2.0,  # data-flow re-approval
    }
    out: list[InterdictionEdge] = []
    for e in graph.edges:
        base = cost_by_kind.get((e.kind,), 1.0)
        # already-isolated edges cost 0 — the control exists, restating is free
        cost = 0.0 if e.isolated else base
        out.append(InterdictionEdge(e.src, e.dst, cost,
                                    note=e.note or f"{e.kind.value}",
                                    already_isolated=e.isolated))
    return out


# ---------------------------------------------------------------------------
# 2) the action pool: 16 actions over the 14 findings
# ---------------------------------------------------------------------------
def build_action_pool() -> ActionPool:
    A = RemediationAction
    return ActionPool(actions=(
        # ---- from Phase 2 findings (firewall lab) ----
        A("a01", "删除影子规则 mgmt-smb-deny（重排策略顺序）",
          ("SR-lab-fw-FGT-mgmt-smb-deny",),
          d_risk=0.15, d_blast=0.0, d_siem=0.0,
          cost=0.5, disruption=0.1, phase="P2",
          notes="消除 3 号位规则的全量遮蔽；减少误配面积"),
        A("a02", "删除影子规则 mgmt-db-deny",
          ("SR-lab-fw-FGT-mgmt-db-deny",),
          d_risk=0.15, d_blast=0.0, d_siem=0.0,
          cost=0.5, disruption=0.1, phase="P2"),
        A("a03", "拆分 web-publish 部分遮蔽规则（最小权限端口）",
          ("SR-lab-fw-FGT-web-publish-P",),
          d_risk=0.3, d_blast=0.1, d_siem=0.0,
          cost=1.5, disruption=0.5, phase="P2"),
        A("a04", "删除影子规则 web-blacklist-host",
          ("SR-lab-fw-FGT-web-blacklist-host",),
          d_risk=0.15, d_blast=0.0, d_siem=0.0,
          cost=0.5, disruption=0.1, phase="P2"),
        A("a05", "收紧 users-broad（部分遮蔽 + 过宽授权）",
          ("SR-lab-fw-FGT-users-broad-P",),
          d_risk=0.35, d_blast=0.1, d_siem=0.0,
          cost=2.0, disruption=0.8, phase="P2"),
        A("a06", "封堵 Guest VLAN -> DB MySQL 违规路径（策略 deny + 验证 UNSAT）",
          ("PV-lab-fw-29736",),
          d_risk=0.9, d_blast=0.6, d_siem=0.1,
          cost=2.0, disruption=1.2, phase="P2",
          notes="关键违规：来宾网可达数据库"),
        A("a07", "收敛 Internet -> web tier HTTPS 暴露面（geo/限速/源校验）",
          ("PV-lab-fw-46763",),
          d_risk=0.6, d_blast=0.2, d_siem=0.1,
          cost=2.5, disruption=0.9, phase="P2"),
        # ---- from Phase 6 findings (zero-day containment) ----
        A("a08", "nginx 服务角色 seccomp：禁止 spawn shell（I1）",
          ("IV-I1-75441", "IV-I1-92131"),
          d_risk=0.4, d_blast=0.5, d_siem=0.2,
          cost=3.0, disruption=1.0, phase="P6",
          requires=("a07",),
          notes="依赖 a07：先收敛暴露面再上主机约束，避免变更窗口叠加"),
        A("a09", "web 服务器可写目录 noexec + 隐藏路径告警（I2）",
          ("IV-I2-92131",),
          d_risk=0.35, d_blast=0.2, d_siem=0.3,
          cost=2.0, disruption=0.6, phase="P6"),
        A("a10", "提权白名单：仅 sudo/su/sshd 允许 admin（I3）",
          ("IV-I3-34072",),
          d_risk=0.5, d_blast=0.15, d_siem=0.2,
          cost=2.5, disruption=0.8, phase="P6"),
        A("a11", "DMZ->DB 网络隔离：MySQL 仅允许应用网段（爆炸半径路径）",
          ("ZB-lab-fw-PATH1", "ZB-lab-fw-PATH2"),
          d_risk=0.7, d_blast=0.9, d_siem=0.0,
          cost=3.5, disruption=1.5, phase="P6",
          requires=("a06",),
          notes="依赖 a06：违规路径先封，再做精细化分区"),
        A("a12", "输入验证 ψ 合成守卫（sink 可达性修复）",
          ("IV-I1-75441",),
          d_risk=0.25, d_blast=0.1, d_siem=0.1,
          cost=1.0, disruption=0.2, phase="P6"),
        A("a13", "因果偏离基线重建 + τ 重校准（含夜间时段带）",
          ("CD-79253",),
          d_risk=0.1, d_blast=0.0, d_siem=0.35,
          cost=1.0, disruption=0.1, phase="P6"),
        A("a14", "SIEM 规则：proc_spawn(shell by service) 实时告警",
          ("IV-I1-75441", "CD-79253"),
          d_risk=0.1, d_blast=0.0, d_siem=0.4,
          cost=1.5, disruption=0.3, phase="P6"),
        # ---- infra-structure actions spanning multiple findings ----
        A("a15", "jump-01 到 db-01 的 3306 通道默认 deny（防御纵深化）",
          ("ZB-lab-fw-PATH1", "PV-lab-fw-29736"),
          d_risk=0.3, d_blast=0.4, d_siem=0.0,
          cost=1.0, disruption=0.4, phase="P6",
          excludes=("a11",),
          notes="与 a11 互斥：a11 走白名单细分路线，本动作走一刀切 deny"),
        A("a16", "备份库单向 air-gap 策略复核（确认 free 割持续有效）",
          ("ZB-lab-fw-PATH1",),
          d_risk=0.05, d_blast=0.1, d_siem=0.0,
          cost=0.5, disruption=0.0, phase="P6"),
    ))


def main() -> None:
    t0 = time.perf_counter()

    # ---- inputs ------------------------------------------------------
    p2 = json.loads((DL / "phase2_firewall_report.json").read_text())
    p6 = json.loads((DL / "phase6_zeroday_report.json").read_text())
    finding_ids = [f["finding_id"] for f in p2["findings"]] + \
                  [f["finding_id"] for f in p6["findings"]]
    print(f"inputs: {len(p2['findings'])} P2 findings + "
          f"{len(p6['findings'])} P6 findings = {len(finding_ids)} total")

    pool = build_action_pool()
    covered = {r for a in pool.actions for r in a.resolves}
    uncovered = [f for f in finding_ids if f not in covered]
    assert not uncovered, f"findings with no action: {uncovered}"
    print(f"action pool: {len(pool.actions)} actions, "
          f"covering all {len(finding_ids)} findings")

    # ---- B.1: MILP under CISO constraints ----------------------------
    selector = MILPSelector(pool, w_risk=0.4, w_zday=0.35, w_siem=0.25)
    B_MAX, D_MAX = 12.0, 4.0
    sel = selector.solve(budget=B_MAX, disruption_cap=D_MAX)
    assert sel.verified, "MILP solution failed independent verification"
    print(f"\nB.1 MILP (budget<={B_MAX}d, disruption<={D_MAX}): "
          f"{len(sel.selected)} actions, gain={sel.total_gain:.3f}, "
          f"cost={sel.total_cost:.1f}d, disruption={sel.total_disruption:.1f} "
          f"[{sel.binding_constraints}]")

    # ---- B.2: min-cut interdiction ------------------------------------
    graph = build_attack_graph()
    iedges = interdiction_edges(graph)
    inter = MinCutInterdictor([n.node_id for n in graph.nodes], iedges)
    ires = inter.solve(["web-01"], ["db-01", "db-mysql", "backup-vault"])
    assert ires.verified and ires.method_agreement, \
        "min-cut methods disagree — refusing to report"
    print(f"\nB.2 min-cut: cost={ires.total_cost}, cut={ires.cut_edges} "
          f"(maxflow={ires.maxflow_value} == milp={ires.milp_value}, "
          f"{ires.milp_rounds} lazy rounds)")
    print(f"    paths blocked: {ires.n_paths_total} "
          f"{ {k: len(v) for k, v in ires.paths_by_pair.items()} }")

    # ---- B.3: Pareto + 3 plans ----------------------------------------
    planner = ParetoPlanner(pool, w_risk=0.4, w_zday=0.35, w_siem=0.25,
                            budget=B_MAX)
    rep = planner.build_plans(granularity=0.25)
    assert len(rep.plans) == 3
    print(f"\nB.3 Pareto frontier ({len(rep.frontier)} points, "
          f"{rep.n_solver_calls} solver calls):")
    for p in rep.frontier:
        print(f"    disruption={p.disruption:5.2f}  gain={p.gain:.3f}  "
              f"cost={p.cost:5.1f}d  n={len(p.selected)}")
    print()
    for pl in rep.plans:
        print(f"  {pl.name} ({pl.label}):")
        print(f"    gain={pl.total_gain:.3f} disruption={pl.total_disruption:.2f} "
              f"cost={pl.total_cost:.1f}d actions={len(pl.selected)}")
        print(f"    {pl.rationale}")
        print(f"    -> {', '.join(pl.selected)}")

    # ---- report -------------------------------------------------------
    by_id = pool.by_id()
    report = {
        "title": "Executive Audit Report — Optimal Remediation Roadmap",
        "inputs": {
            "phase2_findings": len(p2["findings"]),
            "phase6_findings": len(p6["findings"]),
            "finding_ids": finding_ids,
        },
        "weights": {"w_risk": 0.4, "w_zday": 0.35, "w_siem": 0.25},
        "constraints": {"budget_engineer_days": B_MAX,
                        "disruption_cap": D_MAX},
        "action_pool": [a.__dict__ | {"phase": a.phase, "notes": a.notes}
                        for a in pool.actions],
        "milp_selection": {
            "selected": sel.selected,
            "titles": [by_id[a].title for a in sel.selected],
            "objective": sel.total_gain,
            "cost_days": sel.total_cost,
            "disruption": sel.total_disruption,
            "binding": sel.binding_constraints,
            "verified": sel.verified,
        },
        "min_cut_interdiction": {
            "cut_edges": [f"{u}->{v} ({ires.cut_notes.get((u, v), '')})"
                          for u, v in ires.cut_edges],
            "total_disruption_cost": ires.total_cost,
            "maxflow_value": ires.maxflow_value,
            "milp_value": ires.milp_value,
            "lazy_rounds": ires.milp_rounds,
            "paths_blocked": ires.n_paths_total,
            "paths_by_pair": ires.paths_by_pair,
            "verified": ires.verified,
        },
        "pareto": {
            "frontier": [
                {"disruption": p.disruption, "gain": p.gain, "cost": p.cost,
                 "actions": list(p.selected)}
                for p in rep.frontier
            ],
            "knee_disruption": rep.knee.disruption if rep.knee else None,
            "n_solver_calls": rep.n_solver_calls,
            "plans": [
                {"name": pl.name, "label": pl.label,
                 "gain": pl.total_gain, "disruption": pl.total_disruption,
                 "cost_days": pl.total_cost,
                 "actions": [
                     {"id": aid, "title": by_id[aid].title,
                      "phase": by_id[aid].phase}
                     for aid in pl.selected],
                 "rationale": pl.rationale}
                for pl in rep.plans
            ],
        },
        "elapsed_seconds": None,
    }
    report["elapsed_seconds"] = round(time.perf_counter() - t0, 3)

    out = DL / "phase7_decision_report.json"
    out.write_text(json.dumps(report, indent=2, ensure_ascii=False))
    print(f"\nreport: {out} ({report['elapsed_seconds']}s)")


if __name__ == "__main__":
    main()
