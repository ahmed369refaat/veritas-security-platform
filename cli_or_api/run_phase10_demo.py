"""Phase 10 end-to-end demo: alerts close the loop with provenance.

Pipeline (no hand-drawn artifacts; every input is real):
  1. Rule set: 6 Sigma rules covering the intrusion chain (shell spawn,
     nc pivot, DB lateral, lsass access, auth brute force, dead proxy
     rule as a planted audit finding).
  2. Telemetry: the Phase 6 incident stream PLUS a benign 30-day
     baseline sample (the shell rule's filter must NOT fire on it).
  3. Evaluate: scan rules over events; audit dead rules; reconcile KB
     detection-action coverage against the rule set's logsource routing.
  4. Trace: each fired rule's events -> Phase 9 replay -> completed
     causal graph (the alert now carries its blast-radius-ready graph).
  5. Close: the union graph of fired alerts is fed to the SAME blast
     radius engine — it must reproduce the Phase 6/9 breach (entry
     web-01 -> db-01 critical) purely from detection evidence.
"""
import json
import sys
import time
import os
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from cli_or_api.run_phase6_demo import (build_baseline_events,
                                        build_incident_events)
from parsers.firewall_parser import FirewallParser
from parsers.sigma_parser import SigmaParser
from solver_engine.firewall_engine import FirewallVerifier
from zeroday_containment import (BlastRadiusAnalyzer,
                                 firewall_check_from_policy)
from detection_engine import (DetectionToProvenanceBridge, SigmaMatcher,
                              check_kb_detection_coverage,
                              check_rule_reachability)
from provenance_graph import GraphCompleter, ProvenanceReplayer
from zeroday_containment.blast_radius import AttackGraph

DL = Path(os.environ.get("VERITAS_OUT", "reports"))
DL.mkdir(parents=True, exist_ok=True)
DATA = Path(__file__).resolve().parents[1] / "tests" / "data"
T0 = 1_700_000_000.0

RULES_TEXT = """
id: sig-web-shell
title: web server spawns shell
logsource: {category: process_creation}
detection:
    sel:
        Image|re: '/bin/(sh|bash)'
    filter_benign:
        User: nginx-monitor
    condition: sel and not filter_benign
---
id: sig-netcat-pivot
title: shell spawns network pivot tool
logsource: {category: process_creation}
detection:
    sel:
        Image: nc
    condition: sel
---
id: sig-dmz-db-lateral
title: DMZ host connects to DB port
logsource: {category: network_connection}
detection:
    sel:
        DestinationPort: 3306
    condition: sel
---
id: sig-lsass-access
title: process reads lsass
logsource: {category: process_access}
detection:
    sel:
        TargetObject: lsass
    condition: sel
---
id: sig-auth-bruteforce
title: failed authentication
logsource: {category: authentication}
detection:
    sel:
        EventID: '4625'
    condition: sel
---
id: sig-dead-proxy
title: PLANTED dead rule (proxy logsource)
logsource: {category: proxy}
detection:
    sel:
        DestinationHostname|endswith: .evil.com
    condition: sel
"""


def lab_policy():
    text = (DATA / "firewall_test.conf").read_text().replace(
        'edit 2\n        set name "guest-to-core-deny"\n        set srcaddr 172.16.10.0/24\n        set dstaddr 10.0.0.0/8',
        'edit 2\n        set name "guest-to-core-deny"\n        set srcaddr 172.16.10.0/24\n        set dstaddr 10.0.10.0/24')
    return FirewallParser().parse_text(text, device="lab-fw")


def main() -> None:
    t0 = time.perf_counter()
    rules = tuple(SigmaParser().parse_text(t)
                  for t in RULES_TEXT.strip().split("---"))
    events = build_incident_events(T0) + build_baseline_events()
    print(f"[1] {len(rules)} rules x {len(events)} events "
          f"(incident + 30-day baseline)")

    # ---- 2) evaluate -----------------------------------------------------
    matcher = SigmaMatcher(rules)
    scan = matcher.scan(events)
    fired = {rid: evs for rid, evs in scan.items() if evs}
    dead = {rid: evs for rid, evs in scan.items() if not evs}
    print(f"[2] fired: {sorted(fired)} | silent: {sorted(dead)}")
    for rid, evs in sorted(fired.items()):
        print(f"      {rid:20s} {len(evs)} hit(s): "
              f"{[(e.type.value, e.process or e.dst_ip) for e in evs]}")

    # ---- 3) audits -------------------------------------------------------
    rq = check_rule_reachability(rules)
    gaps = check_kb_detection_coverage(rules)
    print(f"[3] dead-rule audit: {[f.rule_id for f in rq]}")
    print(f"    kb coverage gaps: {[(g.pattern_id, g.action) for g in gaps]}")

    # ---- 4) trace fired alerts to provenance -----------------------------
    bridge = DetectionToProvenanceBridge(matcher)
    aps = [ap for ap in bridge.trace(rules, events) if ap.events]
    print(f"[4] alert provenance:")
    for ap in aps:
        print(f"      {ap.summary()}")

    # ---- 5) union graph from detection evidence only ---------------------
    union_nodes, union_edges = {}, []
    for ap in aps:
        for n in ap.completed.nodes:
            union_nodes[n.node_id] = n
        for e in ap.completed.edges:
            if not any((x.src, x.dst, x.kind, x.via_port)
                       == (e.src, e.dst, e.kind, e.via_port)
                       for x in union_edges):
                union_edges.append(e)
    g = AttackGraph(nodes=tuple(union_nodes.values()),
                    edges=tuple(union_edges))
    policy = lab_policy()
    fw = firewall_check_from_policy(policy, FirewallVerifier(policy))
    res = BlastRadiusAnalyzer(g, firewall_check=fw).analyze()
    print(f"[5] union graph {len(g.nodes)}n/{len(g.edges)}e -> "
          f"holds={res.containment_holds} reachable={res.reachable_critical}")
    assert not res.containment_holds and "db-01" in res.reachable_critical, \
        "detection-evidence graph failed to reproduce the known breach"

    dt = time.perf_counter() - t0
    report = {
        "title": "Phase 10 — Detection Engine: Sigma consumed, alerts traced",
        "rules": [{"id": r.rule_id, "title": r.title,
                   "logsource": r.logsource} for r in rules],
        "evaluation": {
            "fired": {rid: len(evs) for rid, evs in sorted(fired.items())},
            "silent": sorted(dead),
            "total_events": len(events),
        },
        "audits": {
            "dead_rules": [{"rule_id": f.rule_id, "reason": f.reason}
                           for f in rq],
            "kb_coverage_gaps": [{"pattern_id": g.pattern_id,
                                  "action": g.action,
                                  "needed_eventtype": g.needed_eventtype}
                                 for g in gaps],
        },
        "alert_provenance": [
            {"rule_id": ap.rule_id,
             "events": [{"type": e.type.value, "ts": e.ts,
                         "host": e.host, "process": e.process,
                         "dst_ip": e.dst_ip} for e in ap.events],
             "graph": {"nodes": sorted(n.node_id for n in ap.completed.nodes),
                       "edges": [{"kind": e.kind.value, "src": e.src,
                                  "dst": e.dst, "port": e.via_port}
                                 for e in ap.completed.edges]}}
            for ap in aps],
        "union_blast_radius": {
            "nodes": len(g.nodes), "edges": len(g.edges),
            "containment_holds": res.containment_holds,
            "reachable_critical": res.reachable_critical,
            "paths": res.unisolated_paths,
            "verdict": ("alerts alone reconstruct the breach graph: "
                        "entry web-01 reaches critical db-01 with zero "
                        "hand-drawn input — detection and provenance are "
                        "now one pipeline"),
        },
        "elapsed_seconds": round(dt, 3),
    }
    out = DL / "phase10_detection_report.json"
    out.write_text(json.dumps(report, indent=2, ensure_ascii=False))
    print(f"\nreport: {out} ({dt:.3f}s)")


if __name__ == "__main__":
    main()
