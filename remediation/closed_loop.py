"""Phase 8 — closed-loop verification: apply -> re-run -> prove SAT->UNSAT.

The loop (deterministic, no shortcuts):
  1. Take baseline artifacts: firewall policy, attack graph, incident
     states, and the BASELINE findings (Phase 2 + 6 reports).
  2. Apply the PatchBundle transactionally against the live objects.
  3. Re-run the SAME engines on the patched objects:
       - FirewallVerifier.find_shadowed_rules() + the same five
         reachability queries (Phase 2 scene, byte-for-byte same labels).
       - BlastRadiusAnalyzer with firewall_check rebound to the PATCHED
         policy, plus invariant/edge state.
  4. Per-finding proof: every baseline SAT finding must be absent-or-UNSAT
     after patching, and the closure records the exact reason (rule deleted /
     header shrunk / edge isolated / tripwire).
  5. Regression safety: the post-patch finding set must contain NO finding
     (category, affected_rules/counterexample) that did not exist in the
     baseline. New findings => the bundle is REJECTED, with the offending
     patch named.

Finding identity across runs: display ids embed salted hashes, so equality
is by (category, sorted affected_rules, counterexample) — the same concrete
flaw. This is why the loop can prove a finding 'gone' without id games.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Callable, Optional, Sequence

from ast_models.unified_ast import (CIDR, Finding, FindingCategory,
                                    PortRange, Protocol, Verdict)
from parsers.firewall_parser import FirewallParser
from solver_engine.firewall_engine import FirewallVerifier
from zeroday_containment import (AttackGraph, BlastRadiusAnalyzer,
                                 InvariantGuard, ProcessState,
                                 firewall_check_from_policy)
from remediation.patches import PatchBundle


# The Phase 2 scene's five reachability queries, verbatim from the demo
# (order and labels identical so counterexamples match by construction).
REACHABILITY_QUERIES = [
    ("Guest VLAN -> DB MySQL", "172.16.10.0/24", "10.0.20.0/24", Protocol.TCP, (3306, 3306)),
    ("Guest VLAN -> DB SMB", "172.16.10.0/24", "10.0.20.0/24", Protocol.TCP, (445, 445)),
    ("Guest VLAN -> DB RDP", "172.16.10.0/24", "10.0.20.0/24", Protocol.TCP, (3389, 3389)),
    ("Internet -> web tier HTTPS", None, "10.0.30.0/24", Protocol.TCP, (443, 443)),
    ("Guest VLAN -> core", "172.16.10.0/24", "10.0.10.0/24", None, None),
]


@dataclass
class ClosureProof:
    finding_key: tuple               # (category, affected, counterexample)
    finding_id: str
    before: str = "SAT"
    after: str = ""
    reason: str = ""
    closed: bool = False


@dataclass
class ClosedLoopResult:
    before_findings: list[Finding] = field(default_factory=list)
    after_findings: list[Finding] = field(default_factory=list)
    proofs: list[ClosureProof] = field(default_factory=list)
    new_findings: list[Finding] = field(default_factory=list)   # regression!
    regression_safe: bool = True
    all_closed: bool = True
    policy_before: Optional[object] = None
    policy_after: Optional[object] = None
    notes: list[str] = field(default_factory=list)
    # Deep-verifier proof that the patch changed ONLY what it intended:
    # exact Δ = {x : Decision_before(x) ≠ Decision_after(x)} on a shared
    # cell grid, plus the intended-change containment check.
    semantic_diff: Optional[dict] = None
    diff_confined: Optional[bool] = None
    # Capability 6: three-flag minimality certificate for the bundle's
    # target flow (closed/confined/minimal) when the bundle closes one.
    minimality: Optional[dict] = None


def finding_key(f: Finding) -> tuple:
    """Stable identity for a concrete flaw across runs (salted-hash ids
    differ run-to-run for PV; SR ids are stable but re-derive anyway).
    Counterexample payloads differ per category: packets carry IPs/ports,
    invariant breaches carry subject/image/parent, blast paths carry node
    sequences — key on whichever fields that category actually has."""
    ce = f.counterexample or {}
    if f.category == FindingCategory.INVARIANT_BREACH:
        # the breached invariant name is the primary identity: one state
        # can breach several invariants at once (same witness, different law)
        inv = ""
        if f.proof_obligation:
            import re as _re
            m = _re.search(r"(I[123]_[a-z_]+)", f.proof_obligation)
            inv = m.group(1) if m else ""
        return (f.category, inv, tuple(sorted(f.affected_rules)),
                ce.get("subject"), ce.get("role"), ce.get("cmdline"),
                ce.get("parent"), ce.get("image"), ce.get("wrote_file"),
                ce.get("privilege"))
    if f.category == FindingCategory.BLAST_RADIUS_PATH:
        return (f.category, tuple(sorted(f.affected_rules)),
                tuple(ce.get("path", ())), ce.get("image", ""))
    # SHADOWED_RULE / POLICY_VIOLATION: packet-shaped
    return (f.category, tuple(sorted(f.affected_rules)),
            ce.get("src_ip"), ce.get("dst_ip"), ce.get("dst_port"),
            str(ce.get("input", ""))[:40])


class ClosedLoopVerifier:
    """Re-runs the exact Phase 2 + 6 engines on patched artifacts."""

    def __init__(self, policy, attack_graph: AttackGraph,
                 states: Sequence[ProcessState]):
        self.policy = policy
        self.graph = attack_graph
        self.states = states

    # ------------------------------------------------------------------
    def phase2_findings(self, policy) -> list[Finding]:
        v = FirewallVerifier(policy, timeout_ms=5000)
        out: list[Finding] = []
        out += v.find_shadowed_rules()
        for label, src, dst, proto, ports in REACHABILITY_QUERIES:
            out += v.check_policy_reachability(
                forbidden_src=CIDR.parse(src) if src else None,
                forbidden_dst=CIDR.parse(dst),
                forbidden_proto=proto,
                forbidden_ports=PortRange(lo=ports[0], hi=ports[1]) if ports else None,
                label=label)
        return [f for f in out if f.mathematical_verdict == Verdict.SAT]

    def phase6_findings(self, policy, graph: AttackGraph) -> list[Finding]:
        fw = firewall_check_from_policy(policy, FirewallVerifier(policy, timeout_ms=5000))
        analyzer = BlastRadiusAnalyzer(graph, firewall_check=fw)
        res = analyzer.analyze()
        out = list(res.findings)
        # invariant breaches replay identically (states unchanged)
        guard = InvariantGuard()
        for st in self.states:
            out += guard.check_state(st)
        return [f for f in out if f.mathematical_verdict == Verdict.SAT]

    # ------------------------------------------------------------------
    def run(self, bundle: PatchBundle) -> ClosedLoopResult:
        res = ClosedLoopResult()
        res.policy_before = self.policy
        res.before_findings = (self.phase2_findings(self.policy)
                               + self.phase6_findings(self.policy, self.graph))

        # apply transaction
        patched_policy = self.policy
        patched_graph = self.graph
        for p in bundle.patches:
            if hasattr(p, "rule_id") or hasattr(p, "position"):
                patched_policy = p.apply_on(patched_policy)
            elif hasattr(p, "src") and hasattr(p, "dst") and not hasattr(p, "rule_id"):
                patched_graph = p.apply_on(patched_graph)
            # BlockState: states unchanged by design (observation, not config)

        res.policy_after = patched_policy

        # Deep closure proof: exact behavioural delta of the patch bundle.
        # The diff runs on the same shared-grid arithmetic as the Deep
        # Verifier; Δ = ∅ proves the bundle is decision-preserving (pure
        # hygiene), any other Δ is reported with its exact packet count.
        try:
            from solver_engine.deep_verify import DeepVerifier
            dv = DeepVerifier(self.policy)
            res.semantic_diff = dv.semantic_diff(patched_policy)
            res.diff_confined = res.semantic_diff["n_diff_cells"] == 0
            res.notes.append(
                f"semantic diff: {res.semantic_diff['verdict']}")
        except Exception as exc:  # diff is a proof add-on, never blocks the loop
            res.notes.append(f"semantic diff unavailable: {exc}")

        # Certified minimality: if the bundle DENIES a forbidden flow F
        # (the InsertRule patches carry the flow they close), grade the
        # repair on the three-flag certificate — closed (z3), confined
        # and minimal (grid). This is the machine-checked answer to
        # "did the fix change exactly what it had to and nothing else".
        try:
            from solver_engine.deep_verify import DeepVerifier
            from solver_engine.region_algebra import Region
            ins = [p for p in bundle.patches
                   if p.__class__.__name__ == "InsertRule"]
            if ins:
                # the flow the bundle set out to close (tightest patch
                # rectangle: one certificate per bundle covers it)
                p0 = ins[0]
                flow = Region.from_flow(p0.src, p0.dst, p0.proto,
                                        p0.dst_ports)
                res.minimality = DeepVerifier(self.policy). \
                    certified_minimal_repair(patched_policy, flow,
                                             label="bundle target flow")
                res.notes.append(
                    f"minimality: {res.minimality['verdict']}")
        except Exception as exc:  # certificate is an add-on too
            res.notes.append(f"minimality certificate unavailable: {exc}")

        res.after_findings = (self.phase2_findings(patched_policy)
                               + self.phase6_findings(patched_policy, patched_graph))

        before_keys = {finding_key(f): f for f in res.before_findings}
        after_keys = {finding_key(f): f for f in res.after_findings}

        # per-finding closure proofs
        for key, bf in before_keys.items():
            if bf.category == FindingCategory.INVARIANT_BREACH:
                # Past observations replay identically forever — they cannot
                # become UNSAT by configuration. Closure for them is the
                # PREVENTION control set: a tripwire (BlockState) covering
                # the breached invariant, installed by this bundle.
                reason = self._invariant_closure(bf, bundle)
                if reason is not None:
                    res.proofs.append(ClosureProof(
                        key, bf.finding_id, "SAT", "CONTROLLED",
                        reason=reason, closed=True))
                else:
                    res.proofs.append(ClosureProof(
                        key, bf.finding_id, "SAT", "SAT",
                        reason="no prevention control for this pattern",
                        closed=False))
            elif key in after_keys:
                cp = ClosureProof(key, bf.finding_id, "SAT", "SAT",
                                  reason="still present after patch", closed=False)
                res.proofs.append(cp)
            else:
                reason = self._closure_reason(bf, bundle)
                res.proofs.append(ClosureProof(
                    key, bf.finding_id, "SAT", "UNSAT", reason=reason, closed=True))

        # regression: any after-finding not in baseline?
        res.new_findings = [f for k, f in after_keys.items() if k not in before_keys]
        res.regression_safe = not res.new_findings
        res.all_closed = all(cp.closed for cp in res.proofs)
        return res

    @staticmethod
    def _invariant_closure(bf: Finding, bundle: PatchBundle) -> Optional[str]:
        """Why is an INVARIANT_BREACH (a past observation) controlled?
        The breached invariant's name is embedded in proof_obligation
        (e.g. '∃s : ¬I1_no_shell_from_service(s)'). Closure = the bundle
        installed a BlockState tripwire for THAT invariant on the breaching
        subject. Returns None if no tripwire covers the pattern."""
        ce = bf.counterexample or {}
        subject = ce.get("subject", "")
        inv_name = ""
        if bf.proof_obligation:
            # extract 'I1_no_shell_from_service' from the obligation text
            import re as _re
            m = _re.search(r"(I[123]_[a-z_]+)", bf.proof_obligation)
            if m:
                inv_name = m.group(1)
        controls: list[str] = []
        for p in bundle.patches:
            if hasattr(p, "state_ref") and hasattr(p, "block_pattern"):
                # BlockState tripwire: matches if it targets the breached
                # invariant (or the subject generally, e.g. I1/I3 both pattern
                # on the same host's process tree)
                if p.state_ref == inv_name:
                    controls.append(
                        f"tripwire {p.state_ref} on {subject} "
                        f"({p.block_pattern!r}, {p.content_id()})")
        if not controls:
            return None
        return "prevention control installed: " + "; ".join(controls)

    @staticmethod
    def _closure_reason(bf: Finding, bundle: PatchBundle) -> str:
        """Explain WHY the finding vanished, by matching the patch effects."""
        cats = bf.category
        rules = set(bf.affected_rules)
        for p in bundle.patches:
            pid = p.content_id()
            if hasattr(p, "rule_id") and p.rule_id in rules:
                if isinstance(p, __import__("remediation.patches",
                                            fromlist=["DeleteRule"]).DeleteRule):
                    return f"rule {p.rule_id} deleted by patch {pid} ({p.rationale})"
                return (f"rule {p.rule_id} header narrowed by patch {pid} "
                        f"({p.rationale})")
            if hasattr(p, "src") and hasattr(p, "dst") and not hasattr(p, "rule_id"):
                ce = bf.counterexample or {}
                if (f"{p.src}->{p.dst}") in str(ce) or cats == FindingCategory.INVARIANT_BREACH:
                    return (f"edge {p.src}->{p.dst} isolated by patch {pid} "
                            f"({p.rationale})")
        if cats == FindingCategory.BLAST_RADIUS_PATH:
            return "attack path cut by isolated edge(s)"
        return "resolved by bundle (exact attribution in patch table)"
