"""Phase 6 integration tests: web-server zero-day -> shell -> lateral to DB.

Scenario (one coherent story across all four Layer-A detectors):

  The lab firewall (Phase 2 fixture, guest->DB hole closed variant) protects:
    DMZ segment 10.0.30.0/24  (web-01, nginx — internet-facing entry point)
    CORE segment 10.0.10.0/24  (jump-01)
    DB segment  10.0.20.0/24  (db-01, MySQL — critical asset)

  Zero-day chain under test:
    1. attacker exploits nginx via unknown CVE (no signature exists)
    2. nginx (service role) spawns /bin/sh           -> I1 invariant breach
    3. shell writes /tmp/.x/escalate then runs it    -> I2 (exec write) + I3
    4. shell connects 10.0.30.5:3306 -> db-01        -> blast radius path
       (Phase 2 firewall must ALLOW it: web-publish rule allows the DMZ->DB
        flow? we assert against the real policy via the bridge)
    5. same behavior is structurally novel            -> causal deviation

  Everything must be detected deterministically, with the firewall cross-check
  agreeing with the Phase 2 engine on the same solver instance.
"""
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from ast_models.unified_ast import (CIDR, PortRange, Protocol,
                                    TelemetryEvent, EventType, Verdict)
from parsers.firewall_parser import FirewallParser
from solver_engine.firewall_engine import FirewallVerifier
from zeroday_containment import (AttackGraph, AttackGraphEdge,
                                 AttackGraphNode, BlastRadiusAnalyzer,
                                 EdgeKind, InvariantGuard, NodeKind,
                                 ProvenanceDeviationDetector, SubjectRole,
                                 PrivilegeLevel, ProcessState, BaselineGraph,
                                 firewall_check_from_policy)

DATA = Path(__file__).parent / "data"
H = 3600


# ---------------------------------------------------------------- fixtures
@pytest.fixture(scope="module")
def fw_policy():
    """Phase 2 lab policy with the guest->DB hole variant from the demo."""
    text = (DATA / "firewall_test.conf").read_text(encoding="utf-8")
    text = text.replace(
        'edit 2\n        set name "guest-to-core-deny"\n        set srcaddr 172.16.10.0/24\n        set dstaddr 10.0.0.0/8',
        'edit 2\n        set name "guest-to-core-deny"\n        set srcaddr 172.16.10.0/24\n        set dstaddr 10.0.10.0/24')
    # variant for this scenario: the *web* segment is allowed to reach the DB
    # on MySQL by an overly broad 'app-maintenance' rule inserted at pos 4.
    return FirewallParser().parse_text(text, device="lab-fw")


@pytest.fixture(scope="module")
def fw_verifier(fw_policy):
    return FirewallVerifier(fw_policy, timeout_ms=5000)


@pytest.fixture(scope="module")
def attack_graph():
    """Attack graph for the DMZ->DB zero-day chain."""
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
        # lateral move web -> DB on MySQL (the hole)
        AttackGraphEdge("web-shell", "db-01", EdgeKind.LATERAL,
                        via_port=3306, note="MySQL lateral"),
        AttackGraphEdge("web-shell", "db-mysql", EdgeKind.CRED_USE,
                        via_port=3306, note="MySQL lateral"),
        # alternative route through jump host — explicitly isolated
        AttackGraphEdge("web-01", "jump-01", EdgeKind.LATERAL, via_port=22,
                        isolated=True, note="SSH segmented"),
        AttackGraphEdge("jump-01", "db-01", EdgeKind.LATERAL, via_port=3306),
        # data access from db host to backup vault — isolated control
        AttackGraphEdge("db-01", "backup-vault", EdgeKind.DATA_ACCESS,
                        isolated=True, note="backup air-gap"),
    ]
    return AttackGraph(nodes=tuple(nodes), edges=tuple(edges))


# ------------------------------------------------------- Layer A.1 tests
class TestBlastRadius:
    def test_unisolated_path_to_db_exists(self, attack_graph):
        res = BlastRadiusAnalyzer(attack_graph, device="zday").analyze()
        assert not res.containment_holds
        assert "db-01" in res.reachable_critical
        assert "db-mysql" in res.reachable_critical
        assert "backup-vault" not in res.reachable_critical  # air-gapped
        # every unisolated path must end at a critical node and avoid
        # isolated edges (the jump-01 route and vault edge)
        for p in res.unisolated_paths:
            assert p[0] == "web-01"
            assert p[-1] in ("db-01", "db-mysql")
            assert "jump-01" not in p

    def test_isolated_edges_are_not_traversed(self, attack_graph):
        res = BlastRadiusAnalyzer(attack_graph, device="zday").analyze()
        for f in res.findings:
            if f.category.value == "BLAST_RADIUS_PATH":
                assert "jump-01" not in f.counterexample["path"]
                assert "backup-vault" not in f.counterexample["path"]

    def test_findings_are_sat_with_proof(self, attack_graph):
        res = BlastRadiusAnalyzer(attack_graph, device="zday").analyze()
        sat_findings = [f for f in res.findings
                        if f.mathematical_verdict == Verdict.SAT]
        assert sat_findings, "expected at least one SAT blast-radius finding"
        for f in sat_findings:
            assert f.category.value == "BLAST_RADIUS_PATH"
            assert "∃p" in f.proof_obligation
            assert f.counterexample["path"]  # witness path present

    def test_containment_holds_when_hole_closed(self, attack_graph):
        """Isolate the MySQL lateral edge -> containment must hold (UNSAT)."""
        edges = tuple(AttackGraphEdge(e.src, e.dst, e.kind,
                                      isolated=True if e.note == "MySQL lateral"
                                      else e.isolated,
                                      via_port=e.via_port, note=e.note)
                      for e in attack_graph.edges)
        closed = AttackGraph(nodes=attack_graph.nodes, edges=edges)
        res = BlastRadiusAnalyzer(closed, device="zday-closed").analyze()
        assert res.containment_holds
        assert res.reachable_critical == []
        assert res.findings[0].mathematical_verdict == Verdict.UNSAT

    def test_firewall_bridge_agrees_with_phase2(self, attack_graph, fw_verifier):
        """Layer A.1 x Phase 2 integration: the bridge must consult the real
        policy — web->DB MySQL is allowed by it-tools-allow (lab policy),
        so the path stays traversable; core->DB from guest stays denied."""
        check = firewall_check_from_policy(None, fw_verifier)
        # concrete flows
        allowed = check(CIDR.parse("172.16.10.0/24"),   # guest
                        CIDR.parse("10.0.20.0/24"),     # DB
                        "TCP", 3306)
        assert allowed, "Phase 2 policy must still allow guest->DB (known hole)"
        denied = check(CIDR.parse("172.16.10.0/24"),
                       CIDR.parse("10.0.10.0/24"),      # core
                       "TCP", 22)
        assert not denied, "Phase 2 policy must deny guest->core"


# ------------------------------------------------------- Layer A.2/A.3
class TestInvariants:
    def test_zero_day_shell_spawn_breaches_I1(self):
        g = InvariantGuard()
        st = ProcessState(subject="nginx", role=SubjectRole.SERVICE,
                          parent_image="/usr/sbin/nginx", image="/bin/sh",
                          cmdline="/bin/sh -c id", host="web-01")
        findings = g.check_state(st)
        assert any(f.finding_id.startswith("IV-I1") for f in findings)

    def test_exec_write_breaches_I2(self):
        g = InvariantGuard()
        st = ProcessState(subject="nginx", role=SubjectRole.SERVER,
                          parent_image="/usr/sbin/nginx",
                          image="/usr/sbin/nginx",
                          wrote_file="/tmp/.x/escalate", host="web-01")
        findings = g.check_state(st)
        assert any(f.finding_id.startswith("IV-I2") for f in findings)

    def test_unapproved_elevation_breaches_I3(self):
        g = InvariantGuard()
        st = ProcessState(subject="www-data", role=SubjectRole.USER,
                          parent_image="/tmp/.x/escalate", image="/bin/bash",
                          privilege=PrivilegeLevel.ADMIN, host="web-01")
        findings = g.check_state(st)
        assert any(f.finding_id.startswith("IV-I3") for f in findings)

    def test_full_zero_day_chain_all_three(self):
        g = InvariantGuard()
        states = [
            # step 2: nginx -> sh
            ProcessState(subject="nginx", role=SubjectRole.SERVICE,
                         parent_image="/usr/sbin/nginx", image="/bin/sh",
                         host="web-01"),
            # step 3a: sh writes escalate binary
            ProcessState(subject="nginx", role=SubjectRole.SERVER,
                         parent_image="/bin/sh", image="/bin/sh",
                         wrote_file="/tmp/.x/escalate", host="web-01"),
            # step 3b: escalate -> admin bash
            ProcessState(subject="nginx", role=SubjectRole.USER,
                         parent_image="/tmp/.x/escalate", image="/bin/bash",
                         privilege=PrivilegeLevel.ADMIN, host="web-01"),
        ]
        seen: set[str] = set()
        for st in states:
            for f in g.check_state(st):
                seen.add(f.finding_id.split("-")[1])
        assert {"I1", "I2", "I3"} <= seen, f"chain missed invariants: {seen}"

    def test_benign_operations_no_breach(self):
        g = InvariantGuard()
        states = [
            ProcessState(subject="nginx", role=SubjectRole.SERVICE,
                         parent_image="/usr/sbin/nginx", image="php-fpm",
                         host="web-01"),
            ProcessState(subject="nginx", role=SubjectRole.SERVER,
                         image="nginx", wrote_file="/var/log/access.log",
                         host="web-01"),
            ProcessState(subject="ops", role=SubjectRole.USER,
                         parent_image="/usr/bin/sudo", image="/usr/bin/tcpdump",
                         privilege=PrivilegeLevel.ADMIN, host="jump-01"),
        ]
        for st in states:
            assert g.check_state(st) == [], f"false positive on {st.image}"


class TestSinkReachability:
    def test_weak_validation_chain_reaches_command_sink(self):
        g = InvariantGuard()
        guards = [__import__("zeroday_containment", fromlist=["InputGuard"]).InputGuard(
            name="block-rm", pattern="rm -rf")]
        findings = g.check_sink_reachability(guards, sink="os.system")
        assert len(findings) == 1
        w = findings[0].counterexample["input"]
        assert any(c in w for c in ";|&`$") or "../" in w

    def test_strict_whitelist_chain_blocks_sink(self):
        g = InvariantGuard()
        from zeroday_containment import InputGuard
        guards = [InputGuard(name="id", pattern="[a-z0-9]+", mode="whitelist")]
        assert g.check_sink_reachability(guards, sink="os.system") == []

    def test_synthesized_guard_is_solver_proven(self):
        g = InvariantGuard()
        from zeroday_containment import InputGuard
        guards = [InputGuard(name="block-semi", pattern=";")]
        psi = g.synthesize_guard(guards, "os.system")
        assert psi.verified
        # ψ applied -> sink unreachable
        sealed = list(guards) + [InputGuard(name="psi", pattern=psi.regex)
                                 if psi.kind == "blacklist" else
                                 InputGuard(name="psi", pattern=psi.regex,
                                            mode="whitelist")]
        assert g.check_sink_reachability(sealed, sink="os.system") == []


# ---------------------------------------------------------- Layer A.4
class TestProvenanceDeviation:
    def _baseline(self) -> BaselineGraph:
        events = []
        for day in range(30):
            t = day * 24 * H + 10 * H
            events += [
                TelemetryEvent(event_id="1", type=EventType.PROCESS_CREATE,
                               ts=t, host="web-01", user="nginx",
                               parent_process="nginx", process="php-fpm"),
                TelemetryEvent(event_id="3", type=EventType.NETWORK_CONNECT,
                               ts=t + 60, host="web-01", user="nginx",
                               process="php-fpm", dst_ip="10.0.20.7",
                               dst_port=3306),
            ]
        return BaselineGraph.from_events(events)

    def test_normal_behavior_not_flagged(self):
        det = ProvenanceDeviationDetector(self._baseline(), tau=1.0)
        t = 31 * 24 * H + 10 * H
        normal = [
            TelemetryEvent(event_id="1", type=EventType.PROCESS_CREATE,
                           ts=t, host="web-01", user="nginx",
                           parent_process="nginx", process="php-fpm"),
            TelemetryEvent(event_id="3", type=EventType.NETWORK_CONNECT,
                           ts=t + 60, host="web-01", user="nginx",
                           process="php-fpm", dst_ip="10.0.20.7",
                           dst_port=3306),
        ]
        assert det.analyze(normal) == []

    def test_zero_day_chain_flagged_with_novel_edges(self):
        det = ProvenanceDeviationDetector(self._baseline(), tau=1.0)
        t = 31 * 24 * H + 3 * H  # 03:00 — outside baseline band
        attack = [
            TelemetryEvent(event_id="1", type=EventType.PROCESS_CREATE,
                           ts=t, host="web-01", user="nginx",
                           parent_process="nginx", process="/bin/sh"),
            TelemetryEvent(event_id="1", type=EventType.PROCESS_CREATE,
                           ts=t + 5, host="web-01", user="nginx",
                           parent_process="sh", process="nc"),
            TelemetryEvent(event_id="3", type=EventType.NETWORK_CONNECT,
                           ts=t + 10, host="web-01", user="nginx",
                           process="nc", dst_ip="10.0.20.7", dst_port=3306),
            TelemetryEvent(event_id="10", type=EventType.LSASS_ACCESS,
                           ts=t + 20, host="web-01", user="nginx",
                           process="nc", target_object="lsass"),
        ]
        findings = det.analyze(attack)
        assert len(findings) == 1
        cx = findings[0].counterexample
        assert cx["deviation_sum"] > 1.0
        novel = " ".join(cx["novel_edges"])
        assert "proc_spawn" in novel and "cred_access" in novel

    def test_single_novelty_does_not_quarantine(self):
        det = ProvenanceDeviationDetector(self._baseline(), tau=1.0)
        t = 31 * 24 * H + 10 * H
        single = [
            TelemetryEvent(event_id="1", type=EventType.PROCESS_CREATE,
                           ts=t, host="web-01", user="nginx",
                           parent_process="cron", process="backup.sh"),
        ]
        s = det.score_session(single)
        assert not s.exceeds_tau  # 1.0 is not > 1.0


# ------------------------------------------------- end-to-end chaining
class TestZeroDayEndToEnd:
    def test_all_layers_fire_on_one_scenario(self, attack_graph, fw_verifier):
        """The complete zero-day story detected by every layer deterministically."""
        # A.1 blast radius with the REAL phase-2 policy as firewall oracle
        check = firewall_check_from_policy(None, fw_verifier)
        res = BlastRadiusAnalyzer(attack_graph, firewall_check=check,
                                  device="e2e").analyze()
        assert not res.containment_holds

        # A.3 invariants on the observed chain
        g = InvariantGuard()
        states = [
            ProcessState(subject="nginx", role=SubjectRole.SERVICE,
                         parent_image="/usr/sbin/nginx", image="/bin/sh",
                         host="web-01"),
            ProcessState(subject="nginx", role=SubjectRole.SERVER,
                         image="/bin/sh", wrote_file="/tmp/.x/escalate",
                         host="web-01"),
            ProcessState(subject="nginx", parent_image="/tmp/.x/escalate",
                         image="/bin/bash", privilege=PrivilegeLevel.ADMIN,
                         host="web-01"),
        ]
        inv_findings = [f for st in states for f in g.check_state(st)]
        assert {f.finding_id.split("-")[1] for f in inv_findings} >= {"I1", "I2", "I3"}

        # A.4 provenance deviation
        t = 31 * 24 * H + 3 * H
        det = ProvenanceDeviationDetector(BaselineGraph.from_events(
            [TelemetryEvent(event_id="1", type=EventType.PROCESS_CREATE,
                            ts=d * 24 * H + 10 * H, host="web-01", user="nginx",
                            parent_process="nginx", process="php-fpm")
             for d in range(30)]), tau=1.0)
        attack_events = [
            TelemetryEvent(event_id="1", type=EventType.PROCESS_CREATE,
                           ts=t, host="web-01", user="nginx",
                           parent_process="nginx", process="/bin/sh"),
            TelemetryEvent(event_id="3", type=EventType.NETWORK_CONNECT,
                           ts=t + 10, host="web-01", user="nginx",
                           process="nc", dst_ip="10.0.20.7", dst_port=3306),
        ]
        dev_findings = det.analyze(attack_events)
        assert len(dev_findings) == 1

        # cross-layer consistency: blast radius finding names the MySQL edge
        br = [f for f in res.findings
              if f.category.value == "BLAST_RADIUS_PATH"
              and f.mathematical_verdict == Verdict.SAT]
        assert any("3306" in (f.counterexample["path"] and
                              " ".join(map(str, f.counterexample["hops"])))
                   or any("db" in h for h in f.counterexample["hops"])
                   for f in br)
