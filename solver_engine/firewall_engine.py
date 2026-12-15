"""Firewall formal verification engine (Phase 2 core).

Implements, 1-to-1 with the math:

  Decision(x) = ITE(M_1(x), A_1, ITE(M_2(x), A_2, ... A_default))

  Shadowing: rule k dead  <=>  ¬∃x : M_k(x) ∧ ¬(∨_{i<k} M_i(x))   [UNSAT]
  Violation:  ∃x : F_forbidden(x) ∧ Decision(x) = ALLOW            [SAT]

Scalability:
  * One Solver instance, constraints for M_i built once, reused across all
    queries with push()/pop() (incremental requirement #2).
  * Per-query timeout (requirement #3), default 5 s.
  * Header-space slicing pre-pass (requirement #1): shadowing is decided
    per equivalence class with set arithmetic first; Z3 only synthesizes
    the counterexample packet. For policies with b boxes and n rules this
    is O(b·n) set ops + one SAT call per dead rule, instead of n full
    SMT queries over 88-bit vectors.
  * Counterexample extraction: model values -> dotted quad / proto / port.
"""
from __future__ import annotations

import ipaddress
import time
import zlib
from dataclasses import dataclass, field
from typing import Optional, Sequence

from z3 import (And, BoolRef, BoolVal, Implies, Not, Or, Solver, sat, unsat,
                unknown, BitVecVal, ModelRef, simplify)

from ast_models.unified_ast import (Action, CIDR, Finding, FindingCategory,
                                    FirewallPolicy, FirewallRule, PortRange,
                                    Protocol, Verdict)
from .header_space import (PacketHeader, cidr_constraint, header_space_slices,
                           ip_to_bv, port_constraint, proto_constraint,
                           rule_match, slice_match, Slice)

DEFAULT_TIMEOUT_MS = 5000


@dataclass
class PacketModel:
    """Concrete packet extracted from a z3 model (the counterexample)."""
    src_ip: str
    dst_ip: str
    proto: str
    dst_port: int
    matched_rule: str = ""

    def to_dict(self) -> dict:
        return {"src_ip": self.src_ip, "dst_ip": self.dst_ip,
                "proto": self.proto, "dst_port": self.dst_port,
                "matched_rule": self.matched_rule}


def _proto_name(pv: int) -> str:
    try:
        return Protocol(pv).name
    except ValueError:
        return f"IPPROTO-{pv}"


class FirewallVerifier:
    """Incremental Z3 verifier over one FirewallPolicy."""

    def __init__(self, policy: FirewallPolicy,
                 timeout_ms: int = DEFAULT_TIMEOUT_MS):
        self.policy = policy
        self.rules: list[FirewallRule] = policy.active_rules()
        self.timeout_ms = timeout_ms
        self.solver = Solver()
        self.solver.set("timeout", timeout_ms)
        self.x = PacketHeader.fresh("x")
        # M_i(x) cached once; every later query reuses these AST nodes.
        self._match: list[BoolRef] = [rule_match(r, self.x) for r in self.rules]
        # _covered_by_prefix[k] = M_1 ∨ ... ∨ M_k   (prefix disjunction)
        self._prefix: list[BoolRef] = []
        acc: list[BoolRef] = []
        for m in self._match:
            acc.append(m)
            self._prefix.append(Or(*acc) if len(acc) > 1 else acc[0])

    # ------------------------------------------------------------------ API
    def decision(self) -> BoolRef:
        """Decision(x) = ITE(M_1, A_1, ITE(M_2, A_2, ... A_default)).

        Encoded as a pure boolean: TRUE iff the policy allows packet x.
        """
        from z3 import If
        expr: BoolRef = BoolVal(bool(self.policy.default_action == Action.ALLOW))
        for r, m in zip(reversed(self.rules), reversed(self._match)):
            expr = If(m, BoolVal(r.action == Action.ALLOW), expr)
        return simplify(expr)

    def _extract_packet(self, model: ModelRef, matched_rule: str = "") -> PacketModel:
        def ip_str(bv) -> str:
            v = model.eval(bv, model_completion=True).as_long()
            return str(ipaddress.IPv4Address(v & 0xFFFFFFFF))
        proto_v = model.eval(self.x.proto, model_completion=True).as_long()
        port_v = model.eval(self.x.dst_port, model_completion=True).as_long()
        return PacketModel(src_ip=ip_str(self.x.src_ip), dst_ip=ip_str(self.x.dst_ip),
                           proto=_proto_name(proto_v), dst_port=port_v,
                           matched_rule=matched_rule)

    # -------------------------------------------------- shadowing (Phase 2)
    def find_shadowed_rules(self) -> list[Finding]:
        """Dead-rule detection:  ∃x : M_k(x) ∧ ¬∨_{i<k} M_i(x) ?

        Slice-based fast path: rule k is dead iff no atomic box is fully
        covered by k and untouched by every earlier rule. Z3 is used to
        double-check boxes where set arithmetic is inconclusive and to
        synthesize a witness packet for partial (not complete) shadowing.
        """
        findings: list[Finding] = []
        slices = header_space_slices(self.rules)
        for idx, r in enumerate(self.rules):
            if idx == 0:
                continue  # first rule can never be shadowed
            earlier = self.rules[:idx]

            # Count every box fully covered by r (dead_boxes) and every box
            # that escapes all earlier rules (live_boxes). A rule is fully
            # shadowed iff live_boxes is empty. Both counters must scan the
            # whole partition — an early break loses shadowed regions.
            dead_boxes: list[Slice] = []
            live_boxes: int = 0
            for s in slices:
                if not slice_match(r, s):
                    continue
                if any(slice_match(e, s) for e in earlier):
                    dead_boxes.append(s)
                else:
                    live_boxes += 1

            if live_boxes == 0:
                # Complete shadowing suggested by set arithmetic; confirm with
                # the exact SMT query  ¬∃x : M_k(x) ∧ ¬∨_{i<k} M_i(x).
                verdict = self._solve_live_witness(idx)
                if verdict == "unsat":
                    findings.append(self._shadowed_finding(r, earlier, dead_boxes))
                elif verdict == "unknown":
                    findings.append(self._partial_finding_timeout(r, earlier))
                else:
                    # SAT: the rule has a live region; report the shadowed part.
                    findings.append(self._partial_shadowed_finding(r, earlier, dead_boxes))
            elif dead_boxes:
                # Rule alive but some of its boxes never reach it.
                findings.append(self._partial_shadowed_finding(r, earlier, dead_boxes))
        return findings

    def _solve_live_witness(self, idx: int) -> Optional[str]:
        """Returns 'sat', 'unsat' or 'unknown' for ∃x: M_k ∧ ¬prefix."""
        s = self.solver
        s.push()
        s.add(And(self._match[idx], Not(self._prefix[idx - 1])))
        res = s.check()
        s.pop()
        if res == sat:
            return "sat"
        if res == unsat:
            return "unsat"
        return "unknown"

    # ---------------------------------------------- reachability (Phase 2)
    def check_policy_reachability(
            self,
            forbidden_src: CIDR | None = None,
            forbidden_dst: CIDR | None = None,
            forbidden_proto: Protocol | None = None,
            forbidden_ports: PortRange | None = None,
            label: str = "forbidden traffic",
    ) -> list[Finding]:
        """∃x : F_forbidden(x) ∧ Decision(x) = ALLOW  ->  counterexample."""
        s = self.solver
        s.push()
        constraints: list[BoolRef] = []
        if forbidden_src and not forbidden_src.is_any:
            constraints.append(cidr_constraint(self.x.src_ip, forbidden_src))
        if forbidden_dst and not forbidden_dst.is_any:
            constraints.append(cidr_constraint(self.x.dst_ip, forbidden_dst))
        if forbidden_proto and forbidden_proto != Protocol.ANY:
            constraints.append(proto_constraint(self.x.proto, forbidden_proto))
        if forbidden_ports and not forbidden_ports.is_any:
            constraints.append(port_constraint(self.x.dst_port, forbidden_ports))
        s.add(And(*constraints) if constraints else
              BitVecVal(1, 1) == BitVecVal(1, 1))
        s.add(self.decision())  # Decision(x) = ALLOW

        res = s.check()
        finding: Optional[Finding] = None
        if res == sat:
            pkt = self._extract_packet(s.model(), self._first_match_rule(s.model()))
            finding = Finding(
                finding_id=f"PV-{self.policy.device}-{zlib.crc32(str((label, pkt.src_ip, pkt.dst_ip, pkt.dst_port)).encode()) % 100000}",
                severity="critical",
                category=FindingCategory.POLICY_VIOLATION,
                mathematical_verdict=Verdict.SAT,
                summary=(f"FORBIDDEN PATH PROVEN: {label} is ALLOWED on {self.policy.device}. "
                         f"Packet {pkt.src_ip} -> {pkt.dst_ip}:{pkt.dst_port}/{pkt.proto} "
                         f"matches {pkt.matched_rule} (ALLOW)."),
                counterexample=pkt.to_dict(),
                affected_rules=[pkt.matched_rule],
                minimal_remediation=self._violation_remediation(pkt),
                proof_obligation=("∃x : F_forbidden(x) ∧ Decision(x) = ALLOW  [SAT]")
            )
        elif res == unknown:
            finding = Finding(
                finding_id=f"PV-{self.policy.device}-TO",
                severity="low",
                category=FindingCategory.POLICY_VIOLATION,
                mathematical_verdict=Verdict.UNSAT,
                summary=f"reachability query for {label!r} timed out at {self.timeout_ms} ms",
                proof_obligation="solver timeout")
        s.pop()
        return [finding] if finding else []

    # ------------------------------------------------------------- helpers
    def _first_match_rule(self, model: ModelRef) -> str:
        """Which rule actually matched in the model (for remediation text)."""
        for r, m in zip(self.rules, self._match):
            if is_true_expr(model.eval(m, model_completion=True)):
                return r.rule_id
        return "DEFAULT"

    def _violation_remediation(self, pkt: PacketModel) -> str:
        idx = next((i for i, rid in enumerate(
            r.rule_id for r in self.rules) if rid == pkt.matched_rule), None)
        if idx is None:
            return ("Add an explicit DENY rule ahead of all ALLOW rules for the "
                    "forbidden zone; currently the policy default action allows it.")
        r = self.rules[idx]
        return (f"Insert before {r.rule_id} (position {r.position}): "
                f"DENY {pkt.src_ip}/32 -> {pkt.dst_ip}/32 {pkt.proto} port {pkt.dst_port}; "
                f"or tighten {r.rule_id} by excluding "
                f"{pkt.dst_ip}:{pkt.dst_port} from its destination/service match.")

    def _shadowed_finding(self, r: FirewallRule, earlier: list[FirewallRule],
                          dead_boxes: list[Slice]) -> Finding:
        shadowers = [e.rule_id for e in earlier]
        return Finding(
            finding_id=f"SR-{self.policy.device}-{r.rule_id}",
            severity="medium",
            category=FindingCategory.SHADOWED_RULE,
            mathematical_verdict=Verdict.UNSAT,
            summary=(f"Rule {r.rule_id} (position {r.position}) is COMPLETELY SHADOWED: "
                     f"every packet it matches is already claimed by earlier rule(s) "
                     f"{', '.join(shadowers)}. It can never fire — dead configuration weight "
                     f"that hides the true intent of the policy."),
            counterexample={},
            affected_rules=[r.rule_id] + shadowers,
            minimal_remediation=(
                f"Delete rule {r.rule_id}, or if its action differs from the shadowing "
                f"rule(s), reorder it before {shadowers[0]} to restore intent. "
                f"Dead rules: {len(dead_boxes)} header-space boxes fully covered upstream."),
            proof_obligation=(f"¬∃x : M_{r.rule_id}(x) ∧ ¬(∨ M_i(x), i<{r.position})  [UNSAT]")
        )

    def _partial_shadowed_finding(self, r: FirewallRule,
                                  earlier: list[FirewallRule],
                                  dead_boxes: list[Slice]) -> Finding:
        # find a witness inside one dead box for a concrete counterexample
        s = self.solver
        s.push()
        box = dead_boxes[0]
        s.add(And(self._match[self.rules.index(r)],
                  Not(self._prefix[self.rules.index(r) - 1])))
        # constrain x into the box to show a *shadowed* region witness
        s.add(cidr_constraint(self.x.src_ip, box.src),
              cidr_constraint(self.x.dst_ip, box.dst),
              port_constraint(self.x.dst_port, box.ports))
        if box.proto != Protocol.ANY:
            s.add(proto_constraint(self.x.proto, box.proto))
        res = s.check()
        cx: dict = {}
        if res == sat:
            pkt = self._extract_packet(s.model(), "")
            cx = {"shadowed_region_witness": pkt.to_dict(),
                  "dead_boxes": [str(b) for b in dead_boxes[:8]]}
        s.pop()
        shadower_ids = self._shadower_ids(r, dead_boxes, earlier)
        return Finding(
            finding_id=f"SR-{self.policy.device}-{r.rule_id}-P",
            severity="low",
            category=FindingCategory.SHADOWED_RULE,
            mathematical_verdict=Verdict.SAT,
            summary=(f"Rule {r.rule_id} (position {r.position}) is PARTIALLY SHADOWED: "
                     f"{len(dead_boxes)} of its header-space boxes are fully claimed by "
                     f"earlier rules ({', '.join(shadower_ids)}); the remainder still fires."),
            counterexample=cx,
            affected_rules=[r.rule_id] + shadower_ids,
            minimal_remediation=(
                f"Tighten or reorder: the sub-ranges {', '.join(str(b) for b in dead_boxes[:3])} "
                f"never reach rule {r.rule_id}. Remove them from its match or move the "
                f"distinctive parts above {shadower_ids[0]}."),
            proof_obligation=(f"∃x : M_{r.rule_id}(x) ∧ ¬(∨ M_i(x), i<{r.position})  [SAT, "
                              f"partial domain only]"))

    def _partial_finding_timeout(self, r: FirewallRule,
                                 earlier: list[FirewallRule]) -> Finding:
        return Finding(
            finding_id=f"SR-{self.policy.device}-{r.rule_id}-TO",
            severity="low",
            category=FindingCategory.SHADOWED_RULE,
            mathematical_verdict=Verdict.UNSAT,
            summary=(f"Rule {r.rule_id}: solver timeout on the liveness query; "
                     f"slice analysis suggests full shadowing by {earlier[0].rule_id} "
                     f"but this could not be confirmed within {self.timeout_ms} ms."),
            proof_obligation="solver timeout")

    def _shadower_ids(self, r: FirewallRule, dead_boxes: list[Slice],
                      earlier: list[FirewallRule]) -> list[str]:
        ids: list[str] = []
        for e in earlier:
            if any(slice_match(e, b) for b in dead_boxes):
                ids.append(e.rule_id)
        return ids or [earlier[0].rule_id]


def is_true_expr(e) -> bool:
    from z3 import is_true
    return is_true(e)
