"""Phase 8 tests: closed-loop remediation.

Hand-computable cases over the REAL lab artifacts (the same policy and
attack graph the demos use). The adversarial cases are the point:
  * an ACCEPT-insert must be refused at construction time;
  * a naive 'port-tighten' of a MySQL allow is mathematically WRONG —
    the closed loop must catch it as a regression (the a06 lesson);
  * unclaimed fixable findings must fail-loud;
  * invariant breaches close as CONTROLLED (tripwires), never as unsat
    by rewriting history.
"""
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from ast_models.unified_ast import (Action, CIDR, PortRange, Protocol,
                                    Verdict)
from parsers.firewall_parser import FirewallParser
from cli_or_api.run_phase6_demo import (build_attack_graph,
                                        build_incident_states)
from remediation import (ACTION_PATCH_TABLE, BlockState, DeleteRule,
                         InsertRule, IsolateEdge, PatchBundle,
                         RemediationSynthesizer, TightenRule,
                         ClosedLoopVerifier, finding_key)
from remediation.closed_loop import REACHABILITY_QUERIES

DATA = Path(__file__).resolve().parents[1] / "tests" / "data"


def lab_policy():
    """The exact Phase 2 scene policy (demo's rule-2 dst shrink applied)."""
    text = (DATA / "firewall_test.conf").read_text().replace(
        'edit 2\n        set name "guest-to-core-deny"\n        set srcaddr 172.16.10.0/24\n        set dstaddr 10.0.0.0/8',
        'edit 2\n        set name "guest-to-core-deny"\n        set srcaddr 172.16.10.0/24\n        set dstaddr 10.0.10.0/24')
    return FirewallParser().parse_text(text, device="lab-fw")


@pytest.fixture(scope="module")
def loop():
    return ClosedLoopVerifier(lab_policy(), build_attack_graph(),
                              build_incident_states())


class TestPatches:
    def test_delete_renumbers_positions(self):
        p = DeleteRule(rule_id="FGT-mgmt-smb-deny").apply_on(lab_policy())
        assert len(p.rules) == 9
        assert [r.position for r in p.rules] == list(range(1, 10))

    def test_delete_missing_rule_raises(self):
        with pytest.raises(ValueError):
            DeleteRule(rule_id="NOPE").apply_on(lab_policy())

    def test_tighten_never_widens(self):
        p = TightenRule(rule_id="FGT-it-tools-allow",
                        new_dst_ports=PortRange(lo=3306, hi=3306)).apply_on(lab_policy())
        r = [x for x in p.rules if x.rule_id == "FGT-it-tools-allow"][0]
        # original was MYSQL service (3306-3306): stays, never widens to 0-65535
        assert r.dst_ports.lo >= 3306 and r.dst_ports.hi <= 3306

    def test_tighten_disjoint_keeps_original(self):
        # 172.16.99.0/24 is disjoint from the rule's 172.16.10.0/24 src:
        # must keep original (never invent an intersection, never widen)
        p = TightenRule(rule_id="FGT-it-tools-allow",
                        new_src=CIDR.parse("172.16.99.0/24")).apply_on(lab_policy())
        r = [x for x in p.rules if x.rule_id == "FGT-it-tools-allow"][0]
        assert str(r.src) == "172.16.10.0/24"

    def test_insert_denies_only(self):
        with pytest.raises(Exception):
            InsertRule(position=1, rule_id="X", src=CIDR.parse("0.0.0.0/0"),
                       dst=CIDR.parse("0.0.0.0/0"), action=Action.ALLOW)

    def test_insert_renumbers(self):
        p = InsertRule(position=4, rule_id="PATCH-x",
                       src=CIDR.parse("172.16.10.0/24"), dst=CIDR.parse("10.0.20.0/24"),
                       proto=Protocol.TCP,
                       dst_ports=PortRange(lo=3306, hi=3306)).apply_on(lab_policy())
        assert len(p.rules) == 11
        assert [r.position for r in p.rules] == list(range(1, 12))
        i = [x for x in p.rules if x.rule_id == "PATCH-x"][0]
        assert i.position == 4 and i.action == Action.DENY

    def test_content_id_deterministic(self):
        a = DeleteRule(rule_id="R1"); b = DeleteRule(rule_id="R1")
        c = DeleteRule(rule_id="R2")
        assert a.content_id() == b.content_id() != c.content_id()

    def test_isolate_edge_immutable(self):
        g = build_attack_graph()
        n_before = sum(1 for e in g.edges if e.isolated)
        g2 = IsolateEdge(src="nginx", dst="web-shell").apply_on(g)
        assert sum(1 for e in g2.edges if e.isolated) == n_before + 1
        # original untouched (pure function)
        assert sum(1 for e in g.edges if e.isolated) == n_before


class TestSynthesizer:
    def test_full_plan_covers_all_fixable(self):
        loop_v = ClosedLoopVerifier(lab_policy(), build_attack_graph(),
                                    build_incident_states())
        findings = loop_v.phase2_findings(lab_policy()) + \
                   loop_v.phase6_findings(lab_policy(), build_attack_graph())
        synth = RemediationSynthesizer(findings)
        res = synth.synthesize(
            [a for a in ACTION_PATCH_TABLE if a not in ("a13", "a14")])
        assert not res.residual_fixable, sorted(res.residual_fixable)
        assert not res.true_positive_retained  # CD excluded via monitoring actions

    def test_missing_action_fails_loud(self):
        loop_v = ClosedLoopVerifier(lab_policy(), build_attack_graph(),
                                    build_incident_states())
        findings = loop_v.phase2_findings(lab_policy()) + \
                   loop_v.phase6_findings(lab_policy(), build_attack_graph())
        synth = RemediationSynthesizer(findings)
        # a01 alone fixes one shadow finding; every other finding stays
        # unclaimed -> the synthesizer must refuse, not bundle silently
        with pytest.raises(ValueError):
            synth.bundle(["a01"])

    def test_monitoring_actions_skipped(self):
        res = RemediationSynthesizer([]).synthesize(["a13", "a14", "a01"])
        assert res.monitoring_actions == {"a13", "a14"}
        assert len(res.patches) == 1  # only a01 produced a patch

    def test_cd_is_true_positive_not_fixed(self):
        loop_v = ClosedLoopVerifier(lab_policy(), build_attack_graph(),
                                    build_incident_states())
        findings = loop_v.phase2_findings(lab_policy()) + \
                   loop_v.phase6_findings(lab_policy(), build_attack_graph())
        synth = RemediationSynthesizer(findings)
        res = synth.synthesize(["a13", "a14"])
        # CD-79253 must not be claimed as fixed; it stays an honest residual
        assert "CD-79253" not in res.claimed_findings


class TestClosedLoop:
    def test_full_plan_ten_proofs_zero_regression(self, loop):
        actions = [a for a in ACTION_PATCH_TABLE if a not in ("a13", "a14")]
        result = loop.run(RemediationSynthesizer([]).bundle(actions))
        assert len(result.before_findings) == 10
        assert len(result.proofs) == 10
        assert result.all_closed
        assert result.regression_safe
        assert not result.new_findings
        # packet-shaped findings: real UNSAT
        unsat = [p for p in result.proofs if p.after == "UNSAT"]
        controlled = [p for p in result.proofs if p.after == "CONTROLLED"]
        assert len(unsat) == 6 and len(controlled) == 4

    def test_naive_port_tighten_is_rejected_as_regression(self, loop):
        """The a06 lesson as a regression test: changing it-tools-allow's
        port from MySQL to SMB does NOT fix guest->DB — it re-targets the
        allow onto SMB. The closed loop must name it a regression."""
        bad = PatchBundle(patches=(
            TightenRule(rule_id="FGT-it-tools-allow",
                        new_dst_ports=PortRange(lo=445, hi=445),
                        action_ref="a06-bad",
                        rationale="naive: port-tighten a MySQL allow"),
        ))
        result = loop.run(bad)
        assert not result.regression_safe
        # the new finding must be the SMB violation itself
        kinds = {f.category.name for f in result.new_findings}
        assert "POLICY_VIOLATION" in kinds
        ce = [f.counterexample for f in result.new_findings
              if f.category.name == "POLICY_VIOLATION"]
        assert any(c.get("dst_port") == 445 for c in ce), ce

    def test_invariant_findings_closed_by_control_not_history(self, loop):
        actions = [a for a in ACTION_PATCH_TABLE if a not in ("a13", "a14")]
        result = loop.run(RemediationSynthesizer([]).bundle(actions))
        iv = [p for p in result.proofs
              if p.finding_key[0].name == "INVARIANT_BREACH"]
        assert len(iv) == 4
        assert all(p.after == "CONTROLLED" for p in iv)
        assert all("tripwire" in p.reason for p in iv)

    def test_no_tripwire_leaves_invariant_open(self, loop):
        # only a01..a07 (firewall actions): no tripwires -> IV stays open
        result = loop.run(RemediationSynthesizer([]).bundle(
            [a for a in ("a01", "a02", "a03", "a04", "a05", "a06", "a07")]))
        # a03/a07 tighten web-publish; blast paths still open (no isolation)
        open_ = [p for p in result.proofs if not p.closed]
        assert open_, "expected blast/invariant findings still open"
        kinds = {p.finding_key[0].name for p in open_}
        assert "INVARIANT_BREACH" in kinds
        assert any(p.after == "SAT" for p in open_)

    def test_finding_key_distinguishes_same_state_two_invariants(self):
        loop_v = ClosedLoopVerifier(lab_policy(), build_attack_graph(),
                                    build_incident_states())
        findings = loop_v.phase6_findings(lab_policy(), build_attack_graph())
        ivs = [f for f in findings if f.category.name == "INVARIANT_BREACH"]
        keys = {finding_key(f) for f in ivs}
        assert len(keys) == len(ivs) == 4  # 4 distinct: 2x I1, I2, I3

    def test_patched_policy_is_pure(self, loop):
        """Applying the bundle twice must not double-apply."""
        actions = [a for a in ACTION_PATCH_TABLE if a not in ("a13", "a14")]
        bundle = RemediationSynthesizer([]).bundle(actions)
        r1 = loop.run(bundle)
        r2 = loop.run(bundle)   # same bundle on the SAME baseline
        assert [p.closed for p in r1.proofs] == [p.closed for p in r2.proofs]
        assert r1.regression_safe == r2.regression_safe is True

    def test_queries_match_phase2_scene(self):
        """The loop must replay the exact Phase 2 queries (labels included)."""
        labels = [q[0] for q in REACHABILITY_QUERIES]
        assert labels == [
            "Guest VLAN -> DB MySQL", "Guest VLAN -> DB SMB",
            "Guest VLAN -> DB RDP", "Internet -> web tier HTTPS",
            "Guest VLAN -> core"]
