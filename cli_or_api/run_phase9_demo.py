"""Phase 9 end-to-end demo: telemetry -> graph -> knowledge -> closed loop.

Pipeline, entirely from live artifacts (no hand-drawn graph this time):
  1. Replay the Phase 6 incident TELEMETRY (4 events) into an attack graph.
  2. Complete it conservatively (aliases, segments, services, assets).
  3. Reconcile against the Phase 6 hand-drawn graph through the SAME
     blast-radius engine: both must prove containment fails on db-01.
  4. Feed the completed graph to the KB bridge; the generated patches
     (knowledge-driven, not Phase 7 plan-driven) are applied.
  5. Re-run the engine: containment must now HOLD — proving that the
     Phase 9 stack closes the same breach Phase 8's plan did, but derived
     purely from knowledge + observation.
"""
import json
import sys
import time
import os
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from ast_models.unified_ast import FindingCategory, Verdict
from cli_or_api.run_phase6_demo import (build_attack_graph,
                                        build_incident_events)
from parsers.firewall_parser import FirewallParser
from solver_engine.firewall_engine import FirewallVerifier
from zeroday_containment import (BlastRadiusAnalyzer,
                                 firewall_check_from_policy)
from attack_kb import AttackKB, KnowledgeBridge
from provenance_graph import GraphCompleter, ProvenanceReplayer

DL = Path(os.environ.get("VERITAS_OUT", "reports"))
DL.mkdir(parents=True, exist_ok=True)
DATA = Path(__file__).resolve().parents[1] / "tests" / "data"
T0 = 1_700_000_000.0


def lab_policy():
    text = (DATA / "firewall_test.conf").read_text().replace(
        'edit 2\n        set name "guest-to-core-deny"\n        set srcaddr 172.16.10.0/24\n        set dstaddr 10.0.0.0/8',
        'edit 2\n        set name "guest-to-core-deny"\n        set srcaddr 172.16.10.0/24\n        set dstaddr 10.0.10.0/24')
    return FirewallParser().parse_text(text, device="lab-fw")


def main() -> None:
    t0 = time.perf_counter()
    policy = lab_policy()
    fw = firewall_check_from_policy(policy, FirewallVerifier(policy))

    # ---- 1) replay telemetry -------------------------------------------
    incident = build_incident_events(T0)
    g = ProvenanceReplayer().replay(incident)
    print(f"[1] replay: {len(incident)} events -> {len(g.nodes)} nodes, "
          f"{len(g.edges)} edges")

    # ---- 2) completion ---------------------------------------------------
    g = GraphCompleter().complete(g)
    print(f"[2] complete: {len(g.nodes)} nodes, {len(g.edges)} edges")
    for e in sorted(g.edges, key=lambda x: (x.kind.value, x.src)):
        print(f"      {e.kind.value:11s} {e.src:14s} -> {e.dst:22s}"
              f" port={e.via_port}")

    # ---- 3) reconciliation vs hand-drawn --------------------------------
    hand = build_attack_graph()
    res_re = BlastRadiusAnalyzer(g, firewall_check=fw).analyze()
    res_hd = BlastRadiusAnalyzer(hand, firewall_check=fw).analyze()
    print(f"[3] reconcile: reconstructed holds={res_re.containment_holds} "
          f"reachable={res_re.reachable_critical}")
    print(f"    hand-drawn  holds={res_hd.containment_holds} "
          f"reachable={res_hd.reachable_critical}")
    assert (not res_re.containment_holds) == (not res_hd.containment_holds)
    assert "db-01" in res_re.reachable_critical == res_hd.reachable_critical \
        or "db-01" in res_re.reachable_critical and "db-01" in res_hd.reachable_critical

    # ---- 4) knowledge bridge ---------------------------------------------
    bridge = KnowledgeBridge(AttackKB())
    br = bridge.patches_for_graph(g)
    print(f"[4] bridge: {len(br.patches)} patches, "
          f"matched={list(br.matched)}, skipped={list(br.skipped)}")
    for p in br.patches:
        print(f"      {type(p).__name__:12s} {p.action_ref:24s} {p.rationale[:44]}")

    # ---- 5) apply and re-verify ------------------------------------------
    g2 = g
    for p in br.patches:
        if hasattr(p, "src") and hasattr(p, "dst") and not hasattr(p, "rule_id"):
            g2 = p.apply_on(g2)
    res_after = BlastRadiusAnalyzer(g2, firewall_check=fw).analyze()
    print(f"[5] after patches: holds={res_after.containment_holds} "
          f"reachable={res_after.reachable_critical} "
          f"blocked={res_after.blocked_paths}")
    assert res_after.containment_holds

    dt = time.perf_counter() - t0
    report = {
        "title": "Phase 9 — Provenance Reconstruction & Knowledge Bridge",
        "telemetry_events": len(incident),
        "reconstructed": {
            "nodes": [{"id": n.node_id, "kind": n.kind.value,
                       "segment": str(n.segment) if n.segment else None,
                       "critical": n.critical, "entry": n.entry_point}
                      for n in sorted(g.nodes, key=lambda x: x.node_id)],
            "edges": [{"kind": e.kind.value, "src": e.src, "dst": e.dst,
                       "port": e.via_port}
                      for e in sorted(g.edges, key=lambda x: (x.kind.value, x.src))],
        },
        "reconciliation": {
            "reconstructed_holds": res_re.containment_holds,
            "hand_drawn_holds": res_hd.containment_holds,
            "reconstructed_reachable": res_re.reachable_critical,
            "hand_drawn_reachable": res_hd.reachable_critical,
            "agreement": "both prove containment FAILS with db-01 reachable",
        },
        "bridge": {
            "patches": [{"kind": type(p).__name__, "action_ref": p.action_ref,
                         "rationale": p.rationale} for p in br.patches],
            "matched": list(br.matched),
            "skipped_knowledge_only": list(br.skipped),
        },
        "outcome": {
            "containment_holds_after": res_after.containment_holds,
            "reachable_after": res_after.reachable_critical,
            "verdict": ("knowledge-driven patches close the same breach "
                        "the Phase 8 plan did — derived purely from "
                        "KB + observation, zero Phase 7 action input"),
        },
        "elapsed_seconds": round(dt, 3),
    }
    out = DL / "phase9_provenance_kb_report.json"
    out.write_text(json.dumps(report, indent=2, ensure_ascii=False))
    print(f"\nreport: {out} ({dt:.3f}s)")


if __name__ == "__main__":
    main()
