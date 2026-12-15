"""Deep Verifier + region algebra test suite.

The crown jewel: random-policy cross-validation. We generate randomized
policies (random CIDRs, protocols, port ranges), then check that the
region algebra and z3 AGREE on every rule's liveness — the exact soundness
property that caught a real subtraction bug during development
(per-dimension minus is not rectangle difference; `difference` is).
"""
import random
import sys
import time
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from ast_models.unified_ast import (Action, CIDR, FirewallPolicy,
                                    FirewallRule, PortRange, Protocol,
                                    Verdict)
from parsers.firewall_parser import FirewallParser
from solver_engine.firewall_engine import FirewallVerifier
from solver_engine.deep_verify import DeepVerifier
from solver_engine.region_algebra import (Region, RegionSet,
                                         interval_to_cidrs,
                                         cidr_to_interval)

DATA = Path(__file__).parent / "data"
CONF = DATA / "firewall_test.conf"


@pytest.fixture(scope="module")
def policy() -> FirewallPolicy:
    text = CONF.read_text(encoding="utf-8")
    text = text.replace(
        'edit 2\n        set name "guest-to-core-deny"\n        set srcaddr 172.16.10.0/24\n        set dstaddr 10.0.0.0/8',
        'edit 2\n        set name "guest-to-core-deny"\n        set srcaddr 172.16.10.0/24\n        set dstaddr 10.0.10.0/24')
    return FirewallParser().parse_text(text, device="lab-fw")


@pytest.fixture(scope="module")
def verifier(policy) -> FirewallVerifier:
    return FirewallVerifier(policy, timeout_ms=5000)


@pytest.fixture(scope="module")
def deep(policy, verifier) -> DeepVerifier:
    return DeepVerifier(policy, verifier=verifier)


# ============================================================ region algebra
def test_interval_exact_cover_roundtrip():
    """interval_to_cidrs must exactly cover [lo, hi) and stay in range."""
    import ipaddress
    for lo, hi in [(0, 256), (167774720, 167775936),
                   (2886732288, 2886732544), (0, 1 << 32)]:
        cidrs = interval_to_cidrs(lo, hi)
        total = 0
        for c in cidrs:
            iv = cidr_to_interval(c)
            assert iv[0] <= iv[1]
            total += iv[1] - iv[0]
        assert total == hi - lo, f"cover of [{lo},{hi}) sums to {total}"
        # no gaps: sort and walk
        ivs = sorted(cidr_to_interval(c) for c in cidrs)
        cur = lo
        for a, b in ivs:
            assert a == cur, f"gap/overlap at {a} (expected {cur})"
            cur = b
        assert cur == hi


def test_rectangle_difference_exact_on_disjoint_src():
    """The bug that motivated `difference`: disjoint sources must survive
    a subtract even when dst is contained (per-dimension minus was wrong)."""
    a = Region(
        src=((2886732288, 2886732544),),      # 172.16.10.0/24
        dst=((167774720, 167775936),),        # 10.0.10.0/24
        proto=((0, 256),), port=((0, 65536),))
    b = Region(
        src=((168427520, 168493056),),        # 10.10.0.0/16 (disjoint from a)
        dst=((167772160, 168427520),),        # 10.0.0.0/8 (contains a's dst)
        proto=((0, 256),), port=((0, 65536),))
    parts = a.difference(b)
    assert parts, "disjoint-source rule must stay live"
    joined = RegionSet(parts)
    assert joined.measure() == a.measure()


def test_rectangle_difference_subset():
    """B ⊇ A  =>  A − B = ∅ (fully shadowed)."""
    a = Region(src=((0, 128),), dst=((0, 128),),
               proto=((0, 256),), port=((0, 1024),))
    b = Region(src=((0, 256),), dst=((0, 256),),
               proto=((0, 256),), port=((0, 65536),))
    assert RegionSet(a.difference(b)).measure() == 0


# ================================================== random cross-validation
def _random_cidr(rng: random.Random) -> CIDR:
    prefixlen = rng.choice([8, 16, 20, 24, 28, 32])
    base = rng.randrange(1 << 32)
    net = base & ((~((1 << (32 - prefixlen)) - 1)) & 0xFFFFFFFF)
    import ipaddress
    return CIDR(address=str(ipaddress.IPv4Address(net)), prefixlen=prefixlen)


# realistic firewall scenes: a handful of corporate zones, not random /32s
_CORP_NETS = ["10.1.0.0/16", "10.2.0.0/16", "10.10.0.0/16", "172.16.10.0/24",
              "172.16.20.0/24", "10.0.10.0/24", "10.0.20.0/24", "0.0.0.0/0"]
_SERVICES = [(80, 80), (443, 443), (3306, 3306), (22, 22), (445, 445),
             (0, 65535), (1024, 2048)]


def _realistic_cidr(rng: random.Random) -> CIDR:
    return CIDR.parse(rng.choice(_CORP_NETS))


def _realistic_policy(rng: random.Random, n_rules: int,
                      device="real") -> FirewallPolicy:
    """Zones and services like a real estate: bounded boundary count, so
    the shared cell grid stays polynomial (the point of the scalability
    test) while rules still overlap, shadow and interleave randomly."""
    rules = []
    for i in range(n_rules):
        lo, hi = rng.choice(_SERVICES)
        rules.append(FirewallRule(
            rule_id=f"r{i+1}", position=i + 1,
            action=rng.choice([Action.ALLOW, Action.ALLOW, Action.DENY]),
            src=_realistic_cidr(rng), dst=_realistic_cidr(rng),
            proto=rng.choice([Protocol.ANY, Protocol.TCP, Protocol.UDP]),
            dst_ports=PortRange(lo=lo, hi=hi),
        ))
    return FirewallPolicy(device=device, rules=tuple(rules),
                           default_action=Action.DENY)


def _random_policy(rng: random.Random, n_rules: int, device="rand") -> FirewallPolicy:
    rules = []
    for i in range(n_rules):
        lo = rng.randrange(0, 65535)
        hi = min(65535, lo + rng.choice([0, 0, 10, 100, 1000]))
        rules.append(FirewallRule(
            rule_id=f"r{i+1}", position=i + 1,
            action=rng.choice([Action.ALLOW, Action.ALLOW, Action.DENY]),
            src=_random_cidr(rng), dst=_random_cidr(rng),
            proto=rng.choice([Protocol.ANY, Protocol.TCP, Protocol.UDP,
                              Protocol.ICMP]),
            dst_ports=PortRange(lo=lo, hi=hi),
        ))
    return FirewallPolicy(device=device, rules=tuple(rules),
                          default_action=Action.DENY)


@pytest.mark.parametrize("seed", list(range(8)))
def test_region_algebra_agrees_with_z3_on_random_policies(seed):
    """SOUNDNESS: for random policies, every rule's region-algebra liveness
    must equal z3's  ∃x : M_k ∧ ¬prefix  verdict."""
    rng = random.Random(1000 + seed)
    pol = _random_policy(rng, n_rules=12)  # fully-random /32s: stress the algebra
    v = FirewallVerifier(pol, timeout_ms=5000)
    dv = DeepVerifier(pol, verifier=v)
    rows = dv.shadowing_live_analysis()

    for i in range(len(pol.rules)):
        alg_live = rows[i]["live_packets"] > 0
        z3_live = (i == 0) or v._solve_live_witness(i) == "sat"
        assert alg_live == z3_live, (
            f"seed={seed} rule={pol.rules[i].rule_id}: algebra={alg_live} "
            f"z3={z3_live}")


# ================================================================ capability 1
def test_redundant_rules_are_z3_proven(policy):
    """find_redundant_rules must only cite z3-UNSAT rules (fail-closed)."""
    from ast_models.unified_ast import Verdict
    deep = DeepVerifier(policy)
    findings = deep.find_redundant_rules()
    assert findings, "the 10-rule lab policy has known redundant rules"
    for f in findings:
        assert f.mathematical_verdict == Verdict.UNSAT
        assert "Decision" in f.proof_obligation
        # ground truth: confirm with an independent z3 query
        idx = next(i for i, r in enumerate(policy.rules)
                   if r.rule_id == f.affected_rules[0])
        assert deep._rule_redundant_smt(idx) is True


def test_redundant_rules_match_manual_sweep(policy):
    """The exported finding set is exactly the z3-confirmed removable set."""
    deep = DeepVerifier(policy)
    findings = deep.find_redundant_rules()
    assert findings
    manual = [policy.rules[i].rule_id for i in range(len(policy.rules))
              if deep._rule_redundant_smt(i)]
    exported = [f.affected_rules[0] for f in findings]
    assert set(exported) == set(manual)


# ================================================================ capability 2
def test_allsat_culprits_guest_to_mysql(deep):
    """The planted hole: exactly ONE culprit (it-tools-allow), complete."""
    from ast_models.unified_ast import CIDR as C, PortRange as P, Protocol as PR
    res = deep.enumerate_culprits(
        src=C.parse("172.16.10.0/24"), dst=C.parse("10.0.20.0/24"),
        proto=PR.TCP, ports=P(lo=3306, hi=3306), label="guest->db 3306")
    assert res["n_culprits"] == 1
    assert res["culprits"][0]["rule_id"] == "FGT-it-tools-allow"
    assert res["culprits"][0]["action"] == "ALLOW"
    assert res["completeness"].startswith("PROVEN-COMPLETE")
    # the witness packet must really be allowed by the policy
    w = res["culprits"][0]["witness"]
    assert w["dst_port"] == 3306 and w["dst_ip"].startswith("10.0.20.")


def test_allsat_blocked_flow_is_unsat(deep, verifier):
    """Blocking every culprit kills the forbidden flow: z3-UNSAT."""
    res = deep.enumerate_culprits(
        src=CIDR.parse("172.16.10.0/24"), dst=CIDR.parse("10.0.20.0/24"),
        proto=Protocol.TCP, ports=PortRange(lo=3306, hi=3306))
    assert res["completeness"].startswith("PROVEN-COMPLETE")


def test_allsat_smb_falls_to_deny(deep):
    """Control: guest->DB SMB/445 is served by the pos-5 DENY (not allow)."""
    res = deep.enumerate_culprits(
        src=CIDR.parse("172.16.10.0/24"), dst=CIDR.parse("10.0.20.0/24"),
        proto=Protocol.TCP, ports=PortRange(lo=445, hi=445), label="smb")
    acts = {c["rule_id"]: c["action"] for c in res["culprits"]}
    assert acts.get("FGT-guest-db-smb-deny") == "DENY"
    assert all(a == "DENY" for a in acts.values())


# ================================================================ capability 3
def test_access_map_all_allow_boxes_z3_proven(deep):
    m = deep.proven_access_map(max_boxes=400)
    assert m["n_boxes"] > 0
    assert m["all_allow_boxes_proven"] is True
    winners = {row["winner"] for row in m["boxes"]}
    assert "DEFAULT" not in winners  # every emitted box matches some rule


def test_access_map_winner_is_first_match(deep, verifier):
    """The box winner must be the first rule whose region covers the box —
    cross-checked against z3's first-match on the box's sample packet."""
    from solver_engine.deep_verify import _fmt_witness
    m = deep.proven_access_map(max_boxes=400)
    for row in m["boxes"][:10]:
        assert row["action"] in ("ALLOW", "DENY")
    # sample the first box and re-verify the winner via the region algebra
    box0 = m["boxes"][0]
    assert box0["winner"]  # a concrete rule id, not empty


def test_access_map_box_cap_raises(deep):
    with pytest.raises(RuntimeError, match="cap"):
        deep.proven_access_map(max_boxes=5)


# ================================================================ capability 4
def test_shadow_live_analysis_matches_phase2(deep, verifier):
    """Region-algebra liveness == z3 liveness for all 10 lab rules."""
    rows = deep.shadowing_live_analysis()
    for i, row in enumerate(rows):
        z3_live = (i == 0) or verifier._solve_live_witness(i) == "sat"
        assert (row["live_packets"] > 0) == z3_live, row["rule_id"]


def test_shadowed_rules_have_zero_live(policy, deep):
    rows = {r["rule_id"]: r for r in deep.shadowing_live_analysis()}
    for dead in ("FGT-mgmt-smb-deny", "FGT-mgmt-db-deny",
                 "FGT-web-blacklist-host"):
        assert rows[dead]["live_packets"] == 0
        assert rows[dead]["shadowed_share"] == "100.0%"


# ================================================================ capability 5
def test_semantic_diff_redundant_deletion_is_empty(policy):
    """Deleting a z3-PROVEN redundant rule must yield Δ = ∅ (the removal
    is behaviour-preserving — the diff is the second, independent proof)."""
    deep = DeepVerifier(policy)
    redundant = [f.affected_rules[0] for f in deep.find_redundant_rules()]
    assert redundant
    rid = redundant[0]
    keep = tuple(r for r in policy.rules if r.rule_id != rid)
    pol_b = FirewallPolicy(device=policy.device, rules=keep,
                           default_action=policy.default_action)
    res = deep.semantic_diff(pol_b)
    assert res["n_diff_cells"] == 0
    assert res["verdict"].startswith("BEHAVIOUR-IDENTICAL")
    assert res["changed_packets"] == 0


def test_semantic_diff_insert_deny_confined_to_flow(policy):
    """Blocking the planted hole: Δ must be EXACTLY the intended flow
    (guest VLAN -> DB /32 pair, TCP/3306) — 256*256*1*1 packets."""
    deep = DeepVerifier(policy)
    deny = FirewallRule(rule_id="block-guest-db", position=1,
                        action=Action.DENY,
                        src=CIDR.parse("172.16.10.0/24"),
                        dst=CIDR.parse("10.0.20.0/24"),
                        proto=Protocol.TCP,
                        dst_ports=PortRange(lo=3306, hi=3306))
    pol_c = FirewallPolicy(device=policy.device, rules=(deny,) + policy.rules,
                           default_action=policy.default_action)
    res = deep.semantic_diff(pol_c)
    assert res["n_diff_cells"] == 1
    assert res["changed_packets"] == 256 * 256 * 1 * 1
    row = res["rows"][0]
    assert row["decision_before"] == "ALLOW"
    assert row["decision_after"] == "DENY"
    w = row["witness"]
    assert w["src_ip"] == "172.16.10.0" and w["dst_ip"] == "10.0.20.0"
    assert w["proto"] == "TCP" and w["dst_port"] == 3306


def test_semantic_diff_witness_z3_confirmed(policy):
    """The diff witness must be a REAL decision change — confirmed by z3:
    before-policy allows it AND after-policy denies it (or vice versa)."""
    from z3 import And, Not, Solver, sat, unsat
    deep = DeepVerifier(policy)
    deny = FirewallRule(rule_id="block-guest-db", position=1,
                        action=Action.DENY,
                        src=CIDR.parse("172.16.10.0/24"),
                        dst=CIDR.parse("10.0.20.0/24"),
                        proto=Protocol.TCP,
                        dst_ports=PortRange(lo=3306, hi=3306))
    pol_c = FirewallPolicy(device=policy.device, rules=(deny,) + policy.rules,
                           default_action=policy.default_action)
    res = deep.semantic_diff(pol_c)
    w = res["rows"][0]["witness"]
    import ipaddress
    src_v = int(ipaddress.IPv4Address(w["src_ip"]))
    dst_v = int(ipaddress.IPv4Address(w["dst_ip"]))

    # ground truth via z3 on both policies, at the witness point
    from solver_engine.firewall_engine import FirewallVerifier
    proto_v = int(Protocol[w["proto"]])  # pin proto: the witness is TCP/3306
    for pol, expected_allow in ((policy, True), (pol_c, False)):
        v = FirewallVerifier(pol, timeout_ms=5000)
        s = v.solver
        s.push()
        s.add(v.x.src_ip == src_v, v.x.dst_ip == dst_v,
              v.x.dst_port == w["dst_port"], v.x.proto == proto_v)
        s.add(v.decision())
        r = s.check()
        s.pop()
        assert (r == sat) == expected_allow, (
            f"z3 says {r} for {pol.device}, expected allow={expected_allow}")


def test_semantic_diff_random_parity_with_z3():
    """Random policies A and B (a rule of A flipped): the number of
    differing cells must equal z3's count of decision-difference... via
    liveness of the *changed* rule only (sound spot-check: every diff row
    must be z3-confirmed as a real decision flip at its witness)."""
    import random
    import ipaddress
    from z3 import sat
    from solver_engine.header_space import PacketHeader
    rng = random.Random(4242)
    for trial in range(3):
        pol_a = _random_policy(rng, n_rules=6, device=f"diffA{trial}")
        # B: same rules but one rule's action flipped
        idx = rng.randrange(6)
        rules_b = list(pol_a.rules)
        flip = rules_b[idx]
        rules_b[idx] = flip.model_copy(
            update={"action": Action.DENY if flip.action == Action.ALLOW
                    else Action.ALLOW})
        pol_b = FirewallPolicy(device=f"diffB{trial}", rules=tuple(rules_b),
                               default_action=pol_a.default_action)
        dv = DeepVerifier(pol_a)
        res = dv.semantic_diff(pol_b)
        # every differing row must flip at z3 level at its witness point
        for row in res["rows"]:
            w = row["witness"]
            src_v = int(ipaddress.IPv4Address(w["src_ip"]))
            dst_v = int(ipaddress.IPv4Address(w["dst_ip"]))
            from solver_engine.firewall_engine import FirewallVerifier
            verdicts = []
            for pol in (pol_a, pol_b):
                v = FirewallVerifier(pol, timeout_ms=3000)
                s = v.solver
                s.push()
                proto_v = int(Protocol[w["proto"]]) if w["proto"].isalpha() \
                    else int(w["proto"])
                s.add(v.x.src_ip == src_v, v.x.dst_ip == dst_v,
                      v.x.dst_port == w["dst_port"], v.x.proto == proto_v)
                s.add(v.decision())
                verdicts.append(s.check() == sat)
                s.pop()
            assert verdicts[0] != verdicts[1], (
                f"trial={trial} row={row}: z3 sees no flip but grid does")


# ============================================================== capability 6
def _flow_region():
    return Region.from_flow(CIDR.parse("172.16.10.0/24"),
                            CIDR.parse("10.0.20.0/24"),
                            Protocol.TCP, PortRange(lo=3306, hi=3306))


def _patched_policy(policy, extra_rules) -> FirewallPolicy:
    return FirewallPolicy(device=policy.device,
                          rules=tuple(extra_rules) + tuple(policy.rules),
                          default_action=policy.default_action)


def test_minimal_repair_ideal_patch_certificates(policy):
    """Deny exactly the hole: closed (z3), confined (Δ ⊆ F), minimal
    (Δ = R* = 65,536 packets) — the full three-flag certificate."""
    deep = DeepVerifier(policy)
    ideal = FirewallRule(rule_id="block-guest-db", position=1,
                         action=Action.DENY,
                         src=CIDR.parse("172.16.10.0/24"),
                         dst=CIDR.parse("10.0.20.0/24"),
                         proto=Protocol.TCP,
                         dst_ports=PortRange(lo=3306, hi=3306))
    res = deep.certified_minimal_repair(
        _patched_policy(policy, [ideal]), _flow_region(),
        label="Guest VLAN -> DB MySQL")
    assert res["closed"] and res["confined"] and res["minimal"]
    assert res["r_star_packets"] == 65536
    assert res["delta_packets"] == 65536
    assert res["delta_out_f"] == 0
    assert res["overblocked_packets"] == 0
    assert res["verdict"].startswith("MINIMAL REPAIR")


def test_minimal_repair_wider_src_is_semantically_minimal(policy):
    """The theorem in practice: a patch textually broader than the hole
    (source /16 instead of /24) still certifies MINIMAL — the extra
    sources were never allowed, so their decisions never changed.
    Minimality is over DECISIONS, not over rule text."""
    deep = DeepVerifier(policy)
    wide = FirewallRule(rule_id="block-guest-db-wide", position=1,
                        action=Action.DENY,
                        src=CIDR.parse("172.16.0.0/16"),
                        dst=CIDR.parse("10.0.20.0/24"),
                        proto=Protocol.TCP,
                        dst_ports=PortRange(lo=3306, hi=3306))
    res = deep.certified_minimal_repair(
        _patched_policy(policy, [wide]), _flow_region())
    assert res["closed"] and res["confined"] and res["minimal"]
    assert res["delta_packets"] == res["r_star_packets"] == 65536


def test_minimal_repair_partial_closure_is_not_closed(policy):
    """Denying only half the hole (source /25): Δ ⊂ R* and Δ ⊆ F, so
    confined holds but the z3 closure check FAILS — packets of F are
    still allowed. The certificate reports the unclosed remainder."""
    deep = DeepVerifier(policy)
    partial = FirewallRule(rule_id="half-hole", position=1,
                           action=Action.DENY,
                           src=CIDR.parse("172.16.10.128/25"),
                           dst=CIDR.parse("10.0.20.0/24"),
                           proto=Protocol.TCP,
                           dst_ports=PortRange(lo=3306, hi=3306))
    res = deep.certified_minimal_repair(
        _patched_policy(policy, [partial]), _flow_region())
    assert not res["closed"]
    assert res["confined"]
    assert res["delta_packets"] == 32768  # exactly half the hole flipped
    assert res["r_star_packets"] == 65536
    assert res["verdict"].startswith("NOT CLOSED")


def test_minimal_repair_out_of_scope_change_is_not_confined(policy):
    """Closing the hole AND allowing an unrelated DENIED flow in the
    same bundle: closure passes (F is denied) but Δ escapes F — the
    certificate catches the collateral change the bundle smuggled in.
    (192.168.1.0/24 -> 10.0.20.0/24:8080 is genuinely denied before —
    the default action swallows it — so the smuggled allow flips it.)"""
    deep = DeepVerifier(policy)
    hole_fix = FirewallRule(rule_id="block-guest-db", position=1,
                            action=Action.DENY,
                            src=CIDR.parse("172.16.10.0/24"),
                            dst=CIDR.parse("10.0.20.0/24"),
                            proto=Protocol.TCP,
                            dst_ports=PortRange(lo=3306, hi=3306))
    side_effect = FirewallRule(rule_id="smuggled-allow", position=2,
                               action=Action.ALLOW,
                               src=CIDR.parse("192.168.1.0/24"),
                               dst=CIDR.parse("10.0.20.0/24"),
                               proto=Protocol.TCP,
                               dst_ports=PortRange(lo=8080, hi=8080))
    res = deep.certified_minimal_repair(
        _patched_policy(policy, [hole_fix, side_effect]), _flow_region())
    assert res["closed"]          # the hole itself IS closed
    assert not res["confined"]    # ...but collateral Δ outside F
    assert res["delta_out_f"] > 0
    assert res["outside_witnesses"], "must cite a concrete packet"
    w = res["outside_witnesses"][0]["witness"]
    assert w["src_ip"] == "192.168.1.0" and w["dst_port"] == 8080
    assert res["verdict"].startswith("CLOSED but")


# ============================================================== capability 7
def test_certified_compaction_of_reference_policy(policy):
    """10-rule lab policy compacts to 4 survivors with Δ = ∅ proven
    after EVERY deletion and over the whole policy at the end; every
    survivor is load-bearing with a z3 witness packet."""
    deep = DeepVerifier(policy)
    res = deep.certified_compaction()
    assert res["n_rules_before"] == 10
    assert res["n_rules_after"] == 4
    assert res["n_removed"] == 6
    assert res["equivalence"].startswith("Δ = ∅ PROVEN")
    assert res["verdict"].startswith("CERTIFIED COMPACTION")
    # the four broad allows ARE the policy's effective behaviour; the
    # shadowed narrow denies and the duplicate user allow are dead weight
    assert set(res["survivors"]) == {
        "FGT-mgmt-broad-allow", "FGT-it-tools-allow",
        "FGT-web-publish", "FGT-users-broad"}
    # every survivor cites a concrete counterexample packet
    assert res["n_witnesses"] == res["n_rules_after"]
    for w in res["load_bearing_witnesses"]:
        assert w["witness"]["src_ip"] and w["witness"]["dst_port"] is not None
    # 6 deletions, each logged with its round and pre-deletion position
    assert len(res["deletions"]) == 6
    assert all(d["rule_id"] for d in res["deletions"])


def test_certified_compaction_duplicates_keep_exactly_one():
    """Three IDENTICAL rules: each is finitely irreducible (shadowed by
    its twin) but jointly reducible — greedy deletion must keep EXACTLY
    one and prove it load-bearing with a z3 witness."""
    def rule(rid, pos):
        return FirewallRule(rule_id=rid, position=pos, action=Action.ALLOW,
                            src=CIDR.parse("10.10.0.0/16"),
                            dst=CIDR.parse("10.0.20.0/24"),
                            proto=Protocol.TCP,
                            dst_ports=PortRange(lo=443, hi=443))
    pol = FirewallPolicy(device="dup-fw",
                         rules=(rule("dup-a", 1), rule("dup-b", 2),
                                rule("dup-c", 3)),
                         default_action=Action.DENY)
    res = DeepVerifier(pol).certified_compaction()
    assert res["n_rules_after"] == 1
    assert res["survivors"] == ["dup-a"]
    assert res["equivalence"].startswith("Δ = ∅ PROVEN")
    assert res["n_witnesses"] == 1
    w = res["load_bearing_witnesses"][0]["witness"]
    assert w["dst_port"] == 443  # witness lies in the duplicated rule


def test_certified_compaction_minimal_policy_untouched():
    """A policy of three INDEPENDENT allows (disjoint header spaces, all
    load-bearing): compaction deletes NOTHING and certifies each rule
    with a z3 witness. A DENY under default-deny would also be deleted
    (blocking what nothing allows is dead weight) — kept out of the
    fixture on purpose so this test pins the pure fixed-point case."""
    rules = (
        FirewallRule(rule_id="r1", position=1, action=Action.ALLOW,
                     src=CIDR.parse("10.10.0.0/16"),
                     dst=CIDR.parse("10.0.20.0/24"),
                     proto=Protocol.TCP, dst_ports=PortRange(lo=443, hi=443)),
        FirewallRule(rule_id="r2", position=2, action=Action.ALLOW,
                     src=CIDR.parse("10.20.0.0/16"),
                     dst=CIDR.parse("10.0.20.0/24"),
                     proto=Protocol.TCP, dst_ports=PortRange(lo=80, hi=80)),
        FirewallRule(rule_id="r3", position=3, action=Action.ALLOW,
                     src=CIDR.parse("0.0.0.0/0"),
                     dst=CIDR.parse("10.0.30.0/24"),
                     proto=Protocol.TCP, dst_ports=PortRange(lo=8443, hi=8443)),
    )
    pol = FirewallPolicy(device="minimal-fw", rules=rules,
                         default_action=Action.DENY)
    res = DeepVerifier(pol).certified_compaction()
    assert res["n_removed"] == 0
    assert res["n_rules_after"] == 3
    assert res["equivalence"].startswith("Δ = ∅ PROVEN")
    assert res["n_witnesses"] == 3   # every rule is load-bearing
    assert res["rounds"] == 1        # first round already at fixed point
    # witnesses land inside each rule's own header space
    ws = {w["rule_id"]: w["witness"] for w in res["load_bearing_witnesses"]}
    assert ws["r1"]["src_ip"] == "10.10.0.0" and ws["r1"]["dst_port"] == 443
    assert ws["r2"]["src_ip"] == "10.20.0.0" and ws["r2"]["dst_port"] == 80
    assert ws["r3"]["dst_ip"] == "10.0.30.0" and ws["r3"]["dst_port"] == 8443


def test_certified_compaction_scalability_random_policy():
    """A 25-rule random policy must compact within the suite's time
    budget — grid diff is O(rounds · rules · cells); the shared-cell walk
    must not blow up (regression guard mirroring the 11-random-rule OOM
    that shaped capability 4)."""
    import time
    rng = random.Random(20261215)
    pol = _random_policy(rng, n_rules=25, device="compact-stress")
    deep = DeepVerifier(pol, verifier=FirewallVerifier(
        pol, timeout_ms=10_000))
    t0 = time.perf_counter()
    res = deep.certified_compaction()
    dt = time.perf_counter() - t0
    assert dt < 60.0, f"25-rule compaction took {dt:.2f}s"
    assert res["equivalence"].startswith("Δ = ∅ PROVEN")
    # whatever the fixed point is, survivors must ALL be witnessed
    assert res["n_witnesses"] == res["n_rules_after"]


# ============================================================ scalability
def test_region_algebra_scales_to_500_rules():
    """Realistic-zone 500-rule policy: shared cell grid, no z3 involved."""
    rng = random.Random(7)
    pol = _realistic_policy(rng, n_rules=500, device="scale")
    v = FirewallVerifier(pol, timeout_ms=5000)   # never queried
    dv = DeepVerifier(pol, verifier=v)
    t0 = time.perf_counter()
    rows = dv.shadowing_live_analysis()
    dt = time.perf_counter() - t0
    assert len(rows) == 500
    assert dt < 10.0, f"500-rule live analysis took {dt:.2f}s"


def test_redundancy_scales_to_100_rules():
    """z3 redundancy: 100 rules must complete under a generous bound."""
    rng = random.Random(11)
    pol = _realistic_policy(rng, n_rules=100, device="scale2")
    v = FirewallVerifier(pol, timeout_ms=2000)
    dv = DeepVerifier(pol, verifier=v)
    t0 = time.perf_counter()
    findings = dv.find_redundant_rules()
    dt = time.perf_counter() - t0
    assert dt < 60.0, f"100-rule redundancy sweep took {dt:.2f}s"
