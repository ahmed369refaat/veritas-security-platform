"""Phase 2 test suite: shadowing + reachability on the 10-rule lab policy.

Ground truth embedded in tests/data/firewall_test.conf:
  * FGT-mgmt-smb-deny   (pos 3)  completely shadowed by mgmt-broad-allow (pos 1)
  * FGT-mgmt-db-deny    (pos 6)  completely shadowed by mgmt-broad-allow (pos 1)
  * FGT-web-blacklist-host (pos 8) completely shadowed by web-publish (pos 7)
  * FGT-guest-to-core-deny (pos 2) partially shadowed (none: src disjoint) — live
  * FGT-users-to-app    (pos 9)  partially shadowed by users-broad (pos 10)?
    — NO: rule 9 is BEFORE rule 10, so 10 cannot shadow 9; inverted by design.
  * HIDDEN HOLE: guest VLAN 172.16.10.0/24 -> DB 10.0.20.0/24 TCP/3306 is
    ALLOWED by it-tools-allow (pos 4) even though pos-2 deny covers TCP/3306
    to 10/8 — wait, pos 2 has src 172.16.10.0/24 dst 10.0.0.0/8 ANY port deny.
    Then pos 4 (same src, narrower dst) is COMPLETELY SHADOWED by pos 2 and the
    hole is CLOSED. To keep the hole real, pos 2's dst is 10.0.10.0/24 (core,
    not DB). We patch that in the fixture via conftest below.
"""
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from ast_models.unified_ast import (Action, CIDR, FirewallPolicy, PortRange,
                                    Protocol, Verdict)
from parsers.firewall_parser import FirewallParser
from solver_engine.firewall_engine import FirewallVerifier

DATA = Path(__file__).parent / "data"
CONF = DATA / "firewall_test.conf"


@pytest.fixture(scope="module")
def policy() -> FirewallPolicy:
    text = CONF.read_text(encoding="utf-8")
    # Close the accidental overlap: pos-2 deny targets the CORE segment only,
    # leaving the DB segment reachable for the hidden-hole scenario.
    text = text.replace(
        'edit 2\n        set name "guest-to-core-deny"\n        set srcaddr 172.16.10.0/24\n        set dstaddr 10.0.0.0/8',
        'edit 2\n        set name "guest-to-core-deny"\n        set srcaddr 172.16.10.0/24\n        set dstaddr 10.0.10.0/24')
    return FirewallParser().parse_text(text, device="lab-fw")


@pytest.fixture(scope="module")
def verifier(policy) -> FirewallVerifier:
    return FirewallVerifier(policy, timeout_ms=5000)


# ------------------------------------------------------------ structural
def test_parses_ten_rules(policy):
    assert len(policy.rules) == 10
    assert policy.default_action == Action.DENY


def test_positions_are_first_match_ordered(policy):
    assert [r.position for r in policy.rules] == list(range(1, 11))


# --------------------------------------------------------------- shadowing
def test_finds_completely_shadowed_rules(verifier):
    findings = verifier.find_shadowed_rules()
    complete = {f.affected_rules[0] for f in findings
                if f.mathematical_verdict == Verdict.UNSAT
                and f.category.value == "SHADOWED_RULE" and f.finding_id.count("-P") == 0
                and not f.finding_id.endswith("-P")}
    assert "FGT-mgmt-smb-deny" in complete, f"complete={complete}"
    assert "FGT-mgmt-db-deny" in complete, f"complete={complete}"
    assert "FGT-web-blacklist-host" in complete, f"complete={complete}"


def test_shadowed_finding_is_unsat_with_proof(verifier):
    findings = verifier.find_shadowed_rules()
    for f in findings:
        if f.finding_id == "SR-lab-fw-FGT-mgmt-db-deny":
            assert f.mathematical_verdict == Verdict.UNSAT
            assert "∃x" in f.proof_obligation or "¬∃x" in f.proof_obligation
            assert "mgmt-broad-allow" in f.minimal_remediation


def test_shadowed_rules_never_fire_z3(verifier):
    """The exact math: ¬∃x : M_k(x) ∧ ¬∨_{i<k} M_i(x)  must be UNSAT."""
    dead = {"FGT-mgmt-smb-deny": 3, "FGT-mgmt-db-deny": 6,
            "FGT-web-blacklist-host": 8}
    for rule_id, pos in dead.items():
        idx = pos - 1
        assert verifier.rules[idx].rule_id == rule_id
        assert verifier._solve_live_witness(idx) == "unsat", rule_id


# ----------------------------------------------------------- reachability
def test_hidden_lateral_movement_hole_guest_to_mysql(verifier):
    """THE planted flaw: Guest VLAN -> DB segment TCP/3306 is ALLOWED."""
    findings = verifier.check_policy_reachability(
        forbidden_src=CIDR.parse("172.16.10.0/24"),
        forbidden_dst=CIDR.parse("10.0.20.0/24"),
        forbidden_proto=Protocol.TCP,
        forbidden_ports=PortRange(lo=3306, hi=3306),
        label="Guest VLAN -> DB MySQL",
    )
    assert len(findings) == 1
    f = findings[0]
    assert f.mathematical_verdict == Verdict.SAT
    cx = f.counterexample
    assert cx["matched_rule"] == "FGT-it-tools-allow"
    assert cx["dst_port"] == 3306
    src = int("".join(f"{int(o):08b}" for o in cx["src_ip"].split(".")), 2)
    dst = int("".join(f"{int(o):08b}" for o in cx["dst_ip"].split(".")), 2)
    assert (src >> 8) == (int.from_bytes(bytes([172, 16, 10, 0]), "big") >> 8)
    assert cx["dst_ip"].startswith("10.0.20.")


def test_guest_to_core_is_blocked(verifier):
    """Control: guest -> core 10.0.10.0/24 must NOT be allowed (pos-2 deny)."""
    findings = verifier.check_policy_reachability(
        forbidden_src=CIDR.parse("172.16.10.0/24"),
        forbidden_dst=CIDR.parse("10.0.10.0/24"),
        label="Guest VLAN -> core",
    )
    assert findings == [], f"unexpected allowance: {findings}"


def test_guest_to_db_smb_blocked(verifier):
    """Control: guest -> DB TCP/445 hits the pos-5 deny -> no finding."""
    findings = verifier.check_policy_reachability(
        forbidden_src=CIDR.parse("172.16.10.0/24"),
        forbidden_dst=CIDR.parse("10.0.20.0/24"),
        forbidden_proto=Protocol.TCP,
        forbidden_ports=PortRange(lo=445, hi=445),
        label="Guest VLAN -> DB SMB",
    )
    assert findings == []


def test_counterexample_packet_actually_allowed(verifier):
    """Replay the counterexample through the policy decision function."""
    findings = verifier.check_policy_reachability(
        forbidden_dst=CIDR.parse("10.0.20.0/24"),
        forbidden_ports=PortRange(lo=3306, hi=3306),
        forbidden_proto=Protocol.TCP,
        label="any -> DB MySQL",
    )
    assert findings
    pkt = findings[0].counterexample
    # replay: walk rules in order
    import ipaddress
    src_net = ipaddress.ip_address(pkt["src_ip"])
    dst_net = ipaddress.ip_address(pkt["dst_ip"])
    fired = None
    for r in verifier.rules:
        if (src_net in r.src.network and dst_net in r.dst.network
                and (r.proto in (Protocol.ANY, Protocol(pkt["dst_port"] and 6))
                     or r.proto == Protocol.ANY)
                and r.dst_ports.lo <= pkt["dst_port"] <= r.dst_ports.hi):
            fired = r
            break
    assert fired is not None and fired.action == Action.ALLOW
    assert fired.rule_id == pkt["matched_rule"]


# ------------------------------------------------------------- performance
def test_incremental_solver_reuse(verifier):
    """Sequential queries reuse one solver: push/pop keeps assertion count flat."""
    before = verifier.solver.num_scopes()
    for _ in range(5):
        verifier.check_policy_reachability(
            forbidden_dst=CIDR.parse("10.0.20.0/24"),
            forbidden_ports=PortRange(lo=3306, hi=3306),
            label="repeat")
    after = verifier.solver.num_scopes()
    assert before == after  # every push got its pop


def test_ten_rule_policy_under_two_seconds(verifier):
    import time
    t0 = time.perf_counter()
    verifier.find_shadowed_rules()
    for ports in (22, 445, 3306, 3389):
        verifier.check_policy_reachability(
            forbidden_src=CIDR.parse("172.16.10.0/24"),
            forbidden_dst=CIDR.parse("10.0.20.0/24"),
            forbidden_ports=PortRange(lo=ports, hi=ports), label=f"p{ports}")
    dt = time.perf_counter() - t0
    assert dt < 2.0, f"too slow: {dt:.2f}s"
