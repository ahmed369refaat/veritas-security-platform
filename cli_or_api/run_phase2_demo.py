"""End-to-end demo: run the full Phase-2 analysis on the lab firewall
and print findings as JSON (this doubles as the sample output for docs)."""
import json
import sys
import time
import os
from pathlib import Path

DL = Path(os.environ.get("VERITAS_OUT", "reports"))
DL.mkdir(parents=True, exist_ok=True)
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from ast_models.unified_ast import CIDR, PortRange, Protocol
from parsers.firewall_parser import FirewallParser
from solver_engine.firewall_engine import FirewallVerifier

DATA = Path(__file__).resolve().parents[1] / "tests" / "data"
text = (DATA / "firewall_test.conf").read_text(encoding="utf-8")
text = text.replace(
    'edit 2\n        set name "guest-to-core-deny"\n        set srcaddr 172.16.10.0/24\n        set dstaddr 10.0.0.0/8',
    'edit 2\n        set name "guest-to-core-deny"\n        set srcaddr 172.16.10.0/24\n        set dstaddr 10.0.10.0/24')

policy = FirewallParser().parse_text(text, device="lab-fw")
t0 = time.perf_counter()
v = FirewallVerifier(policy, timeout_ms=5000)

findings = []
findings += v.find_shadowed_rules()
for label, src, dst, proto, ports in [
    ("Guest VLAN -> DB MySQL", "172.16.10.0/24", "10.0.20.0/24", Protocol.TCP, (3306, 3306)),
    ("Guest VLAN -> DB SMB",   "172.16.10.0/24", "10.0.20.0/24", Protocol.TCP, (445, 445)),
    ("Guest VLAN -> DB RDP",   "172.16.10.0/24", "10.0.20.0/24", Protocol.TCP, (3389, 3389)),
    ("Internet -> web tier HTTPS", None,         "10.0.30.0/24", Protocol.TCP, (443, 443)),
    ("Guest VLAN -> core",     "172.16.10.0/24", "10.0.10.0/24", None, None),
]:
    findings += v.check_policy_reachability(
        forbidden_src=CIDR.parse(src) if src else None,
        forbidden_dst=CIDR.parse(dst),
        forbidden_proto=proto,
        forbidden_ports=PortRange(lo=ports[0], hi=ports[1]) if ports else None,
        label=label)
dt = time.perf_counter() - t0

report = {
    "device": policy.device,
    "rules_analyzed": len(policy.rules),
    "solver": "z3-5.5.0 BitVec(32)/BitVec(16)/BitVec(8) + incremental push/pop",
    "elapsed_seconds": round(dt, 3),
    "findings_count": len(findings),
    "findings": [f.model_dump(mode="json") for f in findings],
}
out = DL / "phase2_firewall_report.json"
out.parent.mkdir(parents=True, exist_ok=True)
out.write_text(json.dumps(report, indent=2, ensure_ascii=False))
print(f"report written to {out} ({len(findings)} findings in {dt:.3f}s)")
