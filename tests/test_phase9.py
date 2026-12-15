"""Phase 9 tests: knowledge base, bridge, replay, completion.

All cases are hand-computable over the REAL lab artifacts. The
reconciliation test is the core one: the automatically reconstructed
graph must prove the SAME containment failure the Phase 6 hand-drawn
scene was built to show (entry -> shell chain -> db critical).
"""
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from ast_models.unified_ast import EventType, TelemetryEvent
from cli_or_api.run_phase6_demo import (build_attack_graph,
                                        build_incident_events)
from parsers.firewall_parser import FirewallParser
from solver_engine.firewall_engine import FirewallVerifier
from zeroday_containment import (BlastRadiusAnalyzer,
                                 firewall_check_from_policy)
from zeroday_containment.blast_radius import EdgeKind
from attack_kb import AttackKB, KnowledgeBridge
from provenance_graph import (GraphCompleter, ProvenanceReplayer,
                               HOST_ALIASES)

DATA = Path(__file__).resolve().parents[1] / "tests" / "data"
T0 = 1_700_000_000.0


def lab_policy():
    text = (DATA / "firewall_test.conf").read_text().replace(
        'edit 2\n        set name "guest-to-core-deny"\n        set srcaddr 172.16.10.0/24\n        set dstaddr 10.0.0.0/8',
        'edit 2\n        set name "guest-to-core-deny"\n        set srcaddr 172.16.10.0/24\n        set dstaddr 10.0.10.0/24')
    return FirewallParser().parse_text(text, device="lab-fw")


def oracle(policy):
    return firewall_check_from_policy(policy, FirewallVerifier(policy))


def reconstructed():
    g = ProvenanceReplayer().replay(build_incident_events(T0))
    return GraphCompleter().complete(g)


class TestAttackKB:
    def test_every_pattern_maps_to_real_edge_kind(self):
        kb = AttackKB()
        # no dead knowledge: every entry's kinds are traversable edge kinds
        valid = {EdgeKind.EXPLOIT, EdgeKind.PROC_SPAWN, EdgeKind.CRED_USE,
                 EdgeKind.LATERAL, EdgeKind.DATA_ACCESS}
        for p in kb.all_ids():
            pat = kb.by_id(p)
            assert pat and set(pat.edge_kinds) <= valid
        # and every kind in the enum is covered by >=1 pattern
        covered = set()
        for p in kb.all_ids():
            covered |= set(kb.by_id(p).edge_kinds)
        assert covered == valid

    def test_port_specific_patterns_dont_match_other_ports(self):
        kb = AttackKB()
        ap06 = kb.by_id("AP-06")     # MySQL lateral, via_port=3306
        assert ap06.matches_edge(EdgeKind.LATERAL, 3306)
        assert not ap06.matches_edge(EdgeKind.LATERAL, 22)   # SSH is AP-07
        assert not ap06.matches_edge(EdgeKind.DATA_ACCESS, 3306)

    def test_match_edges_on_reconstructed_graph(self):
        kb = AttackKB()
        g = reconstructed()
        lateral3306 = [e for e in g.edges
                       if e.kind is EdgeKind.LATERAL and e.via_port == 3306]
        assert lateral3306, "reconstructed graph lost the MySQL lateral"
        hits = kb.match_edges(EdgeKind.LATERAL, 3306)
        assert {p.pattern_id for p in hits} == {"AP-06"}


class TestBridge:
    def test_bridge_patches_reference_existing_edges_only(self):
        kb = AttackKB()
        bridge = KnowledgeBridge(kb)
        g = reconstructed()
        res = bridge.patches_for_graph(g)
        edge_pairs = {(e.src, e.dst) for e in g.edges}
        for p in res.patches:
            if hasattr(p, "src") and hasattr(p, "dst") and not hasattr(p, "rule_id"):
                assert (p.src, p.dst) in edge_pairs, \
                    f"patch invents edge {p.src}->{p.dst}"
        # MySQL lateral must yield an IsolateEdge patch (AP-06)
        iso = [p for p in res.patches
               if hasattr(p, "via_port") is False  # IsolateEdge has no port
               and hasattr(p, "rule_id") is False
               and getattr(p, "src", "") == "nc[667]@web-01"
               and getattr(p, "dst", "") == "db-01"]
        assert iso, "AP-06 did not isolate the nc->db-01 lateral"

    def test_bridge_idempotent(self):
        bridge = KnowledgeBridge(AttackKB())
        g = reconstructed()
        r1 = bridge.patches_for_graph(g)
        # applying the patches then re-asking must not duplicate: the
        # patched graph has those edges isolated, so the bridge skips them
        g2 = g
        for p in r1.patches:
            if hasattr(p, "src") and hasattr(p, "dst") and not hasattr(p, "rule_id"):
                g2 = p.apply_on(g2)
        r2 = KnowledgeBridge(AttackKB()).patches_for_graph(g2)
        assert not r2.matched, f"re-ask produced patches: {r2.matched}"

    def test_knowledge_only_patterns_are_skipped_not_patched(self):
        bridge = KnowledgeBridge(AttackKB())
        g = reconstructed()
        res = bridge.patches_for_graph(g)
        # AP-07 (SSH) has no control class; no edge matches it here anyway,
        # but AP-01 (exploit) also yields nothing — verify no patch carries
        # an AP-01/AP-07 ref
        refs = {p.action_ref.split(":")[0] for p in res.patches}
        assert "AP-01" not in refs and "AP-07" not in refs


class TestReplay:
    def test_causal_order_no_fabricated_parent(self):
        # a ProcessCreate whose parent was never seen: node added,
        # parent spawn edge NOT fabricated beyond the observed chain
        evs = [TelemetryEvent(event_id="1", type=EventType.PROCESS_CREATE,
                              ts=10.0, host="web-01", user="nginx",
                              parent_process="never-seen",
                              process="/bin/auditd", pid=1, ppid=2)]
        g = ProvenanceReplayer().replay(evs)
        edges = {(e.src, e.dst) for e in g.edges}
        # auditd node exists; edge from 'never-seen@web-01' IS derived from
        # the event itself (the event asserts the parent) — but there is no
        # edge from web-01 host to auditd unless host spawned it (it did:
        # touch emits host->proc for first process on host)
        assert any(d == "auditd[1]@web-01" for _, d in edges)
        assert ("never-seen@web-01", "auditd[1]@web-01") in edges

    def test_dedup_same_edge_shape(self):
        # two identical NetworkConnects -> one lateral edge
        evs = build_incident_events(T0)
        evs = evs + [TelemetryEvent(
            event_id="dup", type=EventType.NETWORK_CONNECT, ts=T0 + 99,
            host="web-01", user="nginx", process="nc",
            dst_ip="10.0.20.7", dst_port=3306)]
        g = ProvenanceReplayer().replay(evs)
        laterals = [e for e in g.edges if e.kind is EdgeKind.LATERAL]
        assert len(laterals) == 1

    def test_events_out_of_order_are_sorted_by_ts(self):
        evs = build_incident_events(T0)
        g1 = ProvenanceReplayer().replay(evs)
        g2 = ProvenanceReplayer().replay(sorted(evs, key=lambda e: -e.ts))
        # dedup by (src,dst,kind,port) is order-independent for the SET
        s1 = {(e.src, e.dst, e.kind, e.via_port) for e in g1.edges}
        s2 = {(e.src, e.dst, e.kind, e.via_port) for e in g2.edges}
        assert s1 == s2


class TestCompletion:
    def test_alias_resolution_retires_alias_node(self):
        g = reconstructed()
        ids = {n.node_id for n in g.nodes}
        assert "10.0.20.7" not in ids, "alias node still present"
        assert "db-01" in ids

    def test_segments_from_naming_convention(self):
        g = reconstructed()
        seg = {n.node_id: n.segment for n in g.nodes}
        assert str(seg["db-01"]) == "10.0.20.0/24"
        assert str(seg["web-01"]) == "10.0.30.0/24"

    def test_service_node_behind_lateral_port(self):
        g = reconstructed()
        assert "svc-mysql@db-01" in {n.node_id for n in g.nodes}
        # and the implicit host->service edge exists
        assert any(e.src == "db-01" and e.dst == "svc-mysql@db-01"
                   for e in g.edges)

    def test_data_access_only_for_declared_critical(self):
        g = reconstructed()
        # db-01 is critical -> backup-vault edge completed
        assert any(e.src == "db-01" and e.dst == "backup-vault"
                   and e.kind is EdgeKind.DATA_ACCESS for e in g.edges)
        # a non-critical host never gets asset edges: craft a graph where
        # db-01 is not critical (replay with empty critical set)
        g_nc = ProvenanceReplayer().replay(build_incident_events(T0),
                                           critical_hosts=()).edges if False else None
        g2 = GraphCompleter().complete(
            ProvenanceReplayer().replay(build_incident_events(T0),
                                        critical_hosts=()))
        assert not any(e.kind is EdgeKind.DATA_ACCESS for e in g2.edges)

    def test_completion_never_invents_hosts(self):
        # asset_map referencing an unknown host adds nothing
        g = reconstructed()
        ids_before = {n.node_id for n in g.nodes}
        g2 = GraphCompleter().complete(g, critical_asset_map=(("ghost", "x"),))
        ids_after = {n.node_id for n in g2.nodes}
        assert "ghost" not in ids_after and "x" not in ids_after


class TestReconciliation:
    """The core claim: auto-reconstruction proves the same containment
    failure the Phase 6 hand-drawn scene was built to demonstrate."""

    def test_same_breach_reconstructed_from_telemetry(self):
        g = reconstructed()
        hand = build_attack_graph()
        policy = lab_policy()
        fw = oracle(policy)
        res_re = BlastRadiusAnalyzer(g, firewall_check=fw).analyze()
        res_hd = BlastRadiusAnalyzer(hand, firewall_check=fw).analyze()
        # both prove containment FAILS with db-01 reachable from entry
        assert not res_re.containment_holds
        assert not res_hd.containment_holds
        assert "db-01" in res_re.reachable_critical
        assert "db-01" in res_hd.reachable_critical
        # and every reconstructed path routes through the shell chain
        # into the db segment, same as the hand-drawn chains
        for p in res_re.unisolated_paths:
            assert p[0] == "web-01" and "db-01" in p

    def test_bridge_patches_close_the_reconstructed_breach(self):
        """End-to-end: bridge patches (from KB knowledge alone) applied to
        the reconstructed graph must make containment HOLD."""
        g = reconstructed()
        policy = lab_policy()
        fw = oracle(policy)
        res0 = BlastRadiusAnalyzer(g, firewall_check=fw).analyze()
        assert not res0.containment_holds
        # knowledge-driven patches
        res = KnowledgeBridge(AttackKB()).patches_for_graph(g)
        for p in res.patches:
            if hasattr(p, "src") and hasattr(p, "dst") and not hasattr(p, "rule_id"):
                g = p.apply_on(g)
        res1 = BlastRadiusAnalyzer(g, firewall_check=fw).analyze()
        assert res1.containment_holds, res1.unisolated_paths


class TestReplayRegression:
    """Edges whose process node was only seen via NetworkConnect /
    LsassAccess (no ProcessCreate) must still materialize the node —
    a dangling edge breaks blast radius with KeyError (found by the
    Phase 10 union-graph exercise, fixed same day)."""

    def test_connect_only_process_materializes_node(self):
        evs = [TelemetryEvent(
            event_id="3", type=EventType.NETWORK_CONNECT, ts=5.0,
            host="web-01", user="www", process="curl",
            dst_ip="10.0.20.7", dst_port=3306)]
        g = ProvenanceReplayer().replay(evs)
        ids = {n.node_id for n in g.nodes}
        assert "curl@web-01" in ids, "process node not materialized"
        # no dangling edges: every endpoint is a declared node
        for e in g.edges:
            assert e.src in ids and e.dst in ids, f"dangling {e.src}->{e.dst}"

    def test_lsass_only_process_materializes_node(self):
        evs = [TelemetryEvent(
            event_id="10", type=EventType.LSASS_ACCESS, ts=5.0,
            host="web-01", user="www", process="procdump")]
        g = ProvenanceReplayer().replay(evs)
        ids = {n.node_id for n in g.nodes}
        assert "procdump@web-01" in ids
        for e in g.edges:
            assert e.src in ids and e.dst in ids
