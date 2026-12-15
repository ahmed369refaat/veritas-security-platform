"""Deep Verify demo — the four DeepVerifier capabilities on the lab policy.

Runs: redundancy sweep (z3 per rule), AllSAT culprit enumeration with the
completeness proof, the proven access map (every ALLOW box re-proven with a
z3 model), and the region-algebra shadowing live analysis — all on the same
10-rule policy as run_phase2_demo, into one JSON report.
"""
from __future__ import annotations

import json
import os
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from ast_models.unified_ast import Action, CIDR, PortRange, Protocol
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
    }
    out = DL / "phase2_deep_report.json"
    out.write_text(json.dumps(report, indent=2, ensure_ascii=False))
    print(f"deep report: {out} ({dt:.3f}s)")
    print(f"  redundant rules : {len(redundant)}")
    print(f"  hole culprits   : {hole['n_culprits']} ({hole['completeness']})")
    print(f"  access map      : {amap['n_boxes']} boxes, "
          f"{amap['n_allow_boxes']} ALLOW, all proven: "
          f"{amap['all_allow_boxes_proven']}")


if __name__ == "__main__":
    main()
