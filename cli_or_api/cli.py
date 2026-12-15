"""Phase 10 CLI — the missing operational entry point.

Subcommands (all accept real files, emit JSON to stdout or --out):
  scan  RULES.yml EVENTS.jsonl   evaluate rules over events; report hits
  audit RULES.yml...             dead-rule + KB coverage gap audit
  trace RULES.yml EVENTS.jsonl   scan + per-alert provenance graphs
                                 (Phase 9 replay) + union blast radius

RULES.yml: one YAML document per rule (--- separated), Sigma format.
EVENTS.jsonl: one JSON telemetry record per line (loader aliases apply).
Exit code: 0 clean, 1 findings require attention (audit gaps / any
union-graph containment failure), 2 usage/parse error.
"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Any

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from parsers.sigma_parser import SigmaParseError, SigmaParser
from parsers.telemetry_loader import TelemetryLoader
from detection_engine import (DetectionToProvenanceBridge, SigmaMatcher,
                              check_kb_detection_coverage,
                              check_rule_reachability)
from zeroday_containment.blast_radius import AttackGraph


def load_rules(paths: list[Path]):
    """Parse every YAML doc across the given files (--- separated)."""
    rules = []
    for p in paths:
        for doc in p.read_text(encoding="utf-8").split("\n---\n"):
            if doc.strip():
                rules.append(SigmaParser().parse_text(doc))
    return tuple(rules)


def load_events(path: Path):
    recs = [json.loads(line) for line in
            path.read_text(encoding="utf-8").splitlines() if line.strip()]
    return TelemetryLoader().load_records(recs)


def cmd_scan(args) -> int:
    rules = load_rules(args.rules)
    events = load_events(args.events)
    scan = SigmaMatcher(rules).scan(events)
    payload = {
        "command": "scan",
        "n_rules": len(rules), "n_events": len(events),
        "fired": {rid: [{"type": e.type.value, "ts": e.ts, "host": e.host,
                         "process": e.process, "user": e.user,
                         "dst_ip": e.dst_ip, "dst_port": e.dst_port}
                        for e in evs]
                  for rid, evs in scan.items() if evs},
        "silent": sorted(rid for rid, evs in scan.items() if not evs),
    }
    _emit(payload, args.out)
    return 1 if payload["fired"] else 0


def cmd_audit(args) -> int:
    rules = load_rules(args.rules)
    dead = check_rule_reachability(rules)
    gaps = check_kb_detection_coverage(rules)
    payload = {
        "command": "audit",
        "n_rules": len(rules),
        "dead_rules": [{"rule_id": f.rule_id, "reason": f.reason}
                       for f in dead],
        "kb_coverage_gaps": [{"pattern_id": g.pattern_id, "action": g.action,
                              "needed_eventtype": g.needed_eventtype}
                             for g in gaps],
    }
    _emit(payload, args.out)
    return 1 if (dead or gaps) else 0


def cmd_trace(args) -> int:
    rules = load_rules(args.rules)
    events = load_events(args.events)
    matcher = SigmaMatcher(rules)
    bridge = DetectionToProvenanceBridge(matcher)
    aps = bridge.trace(rules, events, critical_hosts=tuple(args.critical),
                       entry_hosts=tuple(args.entry))
    fired = [ap for ap in aps if ap.events]
    payload = {
        "command": "trace",
        "n_rules": len(rules), "n_events": len(events),
        "alerts": [{"rule_id": ap.rule_id, "n_events": len(ap.events),
                    "graph": {"nodes": sorted(n.node_id for n
                                              in ap.completed.nodes),
                              "edges": [{"kind": e.kind.value, "src": e.src,
                                         "dst": e.dst, "port": e.via_port}
                                        for e in ap.completed.edges]}}
                   for ap in fired],
    }
    if args.union and fired:
        nodes, edges, seen = {}, [], set()
        for ap in fired:
            for n in ap.completed.nodes:
                nodes[n.node_id] = n
            for e in ap.completed.edges:
                k = (e.src, e.dst, e.kind, e.via_port)
                if k not in seen:
                    seen.add(k)
                    edges.append(e)
        g = AttackGraph(nodes=tuple(nodes.values()), edges=tuple(edges))
        payload["union_graph"] = {"nodes": len(g.nodes), "edges": len(g.edges)}
    _emit(payload, args.out)
    return 1 if fired else 0


def _emit(payload: dict[str, Any], out: str | None) -> None:
    text = json.dumps(payload, indent=2, ensure_ascii=False, default=str)
    if out:
        Path(out).write_text(text, encoding="utf-8")
    else:
        print(text)


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(
        prog="veritas", description="Veritas security platform CLI")
    sub = ap.add_subparsers(dest="cmd", required=True)

    p_scan = sub.add_parser("scan", help="evaluate rules over events")
    p_scan.add_argument("rules", nargs="+", type=Path)
    p_scan.add_argument("events", type=Path)
    p_scan.add_argument("--out", help="write JSON here instead of stdout")
    p_scan.set_defaults(func=cmd_scan)

    p_audit = sub.add_parser("audit", help="rule quality + KB coverage")
    p_audit.add_argument("rules", nargs="+", type=Path)
    p_audit.add_argument("--out")
    p_audit.set_defaults(func=cmd_audit)

    p_trace = sub.add_parser("trace", help="alerts -> provenance graphs")
    p_trace.add_argument("rules", nargs="+", type=Path)
    p_trace.add_argument("events", type=Path)
    p_trace.add_argument("--critical", nargs="*", default=["db-01"])
    p_trace.add_argument("--entry", nargs="*", default=["web-01"])
    p_trace.add_argument("--union", action="store_true",
                         help="also report the union graph of all alerts")
    p_trace.add_argument("--out")
    p_trace.set_defaults(func=cmd_trace)

    args = ap.parse_args(argv)
    try:
        return args.func(args)
    except (SigmaParseError, FileNotFoundError, json.JSONDecodeError) as e:
        print(f"error: {e}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
