"""Deep Verify demo — the seven DeepVerifier capabilities on the lab policy.

Runs: redundancy sweep (z3 per rule), AllSAT culprit enumeration with the
completeness proof, the proven access map (every ALLOW box re-proven with a
z3 model), the region-algebra shadowing live analysis, and the semantic
policy diff (Δ of a hole-blocking patch and of a redundant-rule deletion) —
all on the same 10-rule policy as run_phase2_demo, into one JSON report.
"""
from __future__ import annotations

import json
import os
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from ast_models.unified_ast import (Action, CIDR, FirewallPolicy,
                                    FirewallRule, PortRange, Protocol)
from parsers.firewall_parser import FirewallParser
from solver_engine.deep_verify import DeepVerifier

DL = Path(os.environ.get("VERITAS_OUT", "reports"))
DL.mkdir(parents=True, exist_ok=True)
DATA = Path(__file__).resolve().parents[1] / "tests" / "data"


def main() -> None:
    text = (DATA / "firewall_test.conf").read_text(encoding="utf-8")
    text = text.replace(
        'edit 2\n        set name "guest-to-core-deny"\n        set srcaddr 172.16.10.0/24\n        set dstaddr 10.0.0.0/8',
        'edit 2\n        set name "guest-to-core-deny"\n        set srcaddr 172.16.10.0/24\n        set dstaddr 10.0.10.0/24')
    policy = FirewallParser().parse_text(text, device="lab-fw")

    t0 = time.perf_counter()
    deep = DeepVerifier(policy)

    # 1) redundancy: z3-confirmed behaviour-preserving removals
    redundant = [{
        "finding_id": f.finding_id,
        "rule_id": f.affected_rules[0],
        "proof": f.proof_obligation,
        "remediation": f.minimal_remediation,
    } for f in deep.find_redundant_rules()]

    # 2) AllSAT culprits for the planted hole + the SMB control
    hole = deep.enumerate_culprits(
        src=CIDR.parse("172.16.10.0/24"), dst=CIDR.parse("10.0.20.0/24"),
        proto=Protocol.TCP, ports=PortRange(lo=3306, hi=3306),
        label="Guest VLAN -> DB MySQL (the planted hole)")
    smb = deep.enumerate_culprits(
        src=CIDR.parse("172.16.10.0/24"), dst=CIDR.parse("10.0.20.0/24"),
        proto=Protocol.TCP, ports=PortRange(lo=445, hi=445),
        label="Guest VLAN -> DB SMB (control: falls to deny)")

    # 3) proven access map (ALLOW boxes re-proven with z3 models)
    amap = deep.proven_access_map(max_boxes=400)

    # 4) region-algebra shadowing live analysis (no SMT)
    live_rows = deep.shadowing_live_analysis()

    # 5) semantic policy diff: what a hole-blocking patch really changes
    deny = FirewallRule(rule_id="block-guest-db", position=1,
                        action=Action.DENY,
                        src=CIDR.parse("172.16.10.0/24"),
                        dst=CIDR.parse("10.0.20.0/24"),
                        proto=Protocol.TCP,
                        dst_ports=PortRange(lo=3306, hi=3306))
    pol_after = FirewallPolicy(device=policy.device,
                               rules=(deny,) + policy.rules,
                               default_action=policy.default_action)
    diff = deep.semantic_diff(pol_after)
    # and what a provably-redundant deletion changes: nothing (Δ = ∅)
    diff_hygiene = None
    if redundant:
        rid = redundant[0]["rule_id"]
        keep = tuple(r for r in policy.rules if r.rule_id != rid)
        pol_hyg = FirewallPolicy(device=policy.device, rules=keep,
                                 default_action=policy.default_action)
        diff_hygiene = deep.semantic_diff(pol_hyg)

    # 6) certified minimal repair: the three-flag certificate for the
    # hole-blocking patch (closed by z3, confined and minimal by grid)
    from solver_engine.region_algebra import Region
    flow = Region.from_flow(CIDR.parse("172.16.10.0/24"),
                            CIDR.parse("10.0.20.0/24"),
                            Protocol.TCP, PortRange(lo=3306, hi=3306))
    cert = deep.certified_minimal_repair(
        pol_after, flow, label="Guest VLAN -> DB MySQL (the planted hole)")
    # ...and how the certificate REFUSES a smuggled collateral change
    smuggle = FirewallRule(rule_id="smuggled-allow", position=2,
                           action=Action.ALLOW,
                           src=CIDR.parse("192.168.1.0/24"),
                           dst=CIDR.parse("10.0.20.0/24"),
                           proto=Protocol.TCP,
                           dst_ports=PortRange(lo=8080, hi=8080))
    pol_bad = FirewallPolicy(device=policy.device,
                             rules=(deny, smuggle) + policy.rules,
                             default_action=policy.default_action)
    cert_bad = deep.certified_minimal_repair(
        pol_bad, flow, label="hole fix WITH smuggled collateral allow")

    # 7) certified compaction: the minimal behaviour-equivalent policy
    comp = deep.certified_compaction()

    dt = time.perf_counter() - t0
    report = {
        "device": policy.device,
        "n_rules": len(policy.rules),
        "engine": "DeepVerifier (region algebra + z3 cross-checks)",
        "elapsed_seconds": round(dt, 3),
        "redundant_rules": redundant,
        "n_redundant": len(redundant),
        "allsat": [hole, smb],
        "access_map": {
            "n_boxes": amap["n_boxes"],
            "n_allow_boxes": amap["n_allow_boxes"],
            "all_allow_boxes_proven": amap["all_allow_boxes_proven"],
            "boxes": amap["boxes"],
        },
        "shadowing_live": live_rows,
        "semantic_diff": {
            "hole_block": diff,
            "redundant_delete": diff_hygiene,
        },
        "minimality": {
            "hole_block": cert,
            "with_smuggled_allow": cert_bad,
        },
        "compaction": comp,
    }
    out = DL / "phase2_deep_report.json"
    out.write_text(json.dumps(report, indent=2, ensure_ascii=False))
    print(f"deep report: {out} ({dt:.3f}s)")
    print(f"  redundant rules : {len(redundant)}")
    print(f"  hole culprits   : {hole['n_culprits']} ({hole['completeness']})")
    print(f"  access map      : {amap['n_boxes']} boxes, "
          f"{amap['n_allow_boxes']} ALLOW, all proven: "
          f"{amap['all_allow_boxes_proven']}")
    print(f"  semantic diff   : {diff['verdict']}")
    if diff_hygiene:
        print(f"  hygiene diff    : {diff_hygiene['verdict']}")
    print(f"  minimality      : closed={cert['closed']} "
          f"confined={cert['confined']} minimal={cert['minimal']}")
    print(f"  smuggle check   : confined={cert_bad['confined']} "
          f"({cert_bad['verdict']})")
    print(f"  compaction      : {comp['n_rules_before']} -> "
          f"{comp['n_rules_after']} rules, {comp['n_witnesses']} z3 "
          f"witnesses ({comp['verdict'].split(' — ')[0]})")


if __name__ == "__main__":
    main()
