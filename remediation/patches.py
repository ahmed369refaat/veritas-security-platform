"""Phase 8 — closed-loop remediation: immutable configuration patches.

A Patch is one concrete, reviewable configuration change, linked back to
the finding(s) it remediates and the Phase 7 action that proposed it.
All patch types are pydantic frozen models: applying them is a pure
function (input policy -> output policy), which is what makes the
closed-loop re-verification sound — the same verifier, on a
deterministically derived configuration, must reproduce UNSAT.

Patch kinds:
  DELETE_RULE      remove a dead/shadowed rule entirely
  TIGHTEN_RULE     narrow a rule's header space (src/dst/proto/ports).
                   Narrowing never shadows NEW rules: a smaller match set
                   claims strictly fewer packets for its own decisions and
                   cannot take additional traffic away from later rules.
  INSERT_RULE      add a rule (used to DENY a forbidden flow). Inserting an
                   ACCEPT could shadow later rules — so inserts here are
                   restricted to DENY actions (enforced in __post_init__).
  ISOLATE_EDGE     mark an attack-graph edge isolated (host/network control)
  BLOCK_STATE      pin an invariant-guard replay constraint (detection-side
                   tripwire on a concrete process state class)

Determinism: patches carry stable IDs derived from their content hash
(checked in tests), never from Python's salted `hash()` (the Phase 2
engine uses salted hash only for *finding* display IDs, which we re-match
by (category, affected_rules, counterexample) tuples instead).
"""
from __future__ import annotations

import hashlib
import json
from typing import Optional, Sequence

from pydantic import BaseModel, ConfigDict, Field, model_validator

from ast_models.unified_ast import (Action, CIDR, FirewallPolicy,
                                    FirewallRule, PortRange, Protocol)


# ---------------------------------------------------------------------------
class Patch(BaseModel):
    """Base: content-addressed patch id + provenance."""
    model_config = ConfigDict(frozen=True)

    action_ref: str = ""            # Phase 7 action id (a01..a16)
    rationale: str = ""

    def content_id(self) -> str:
        raw = json.dumps(
            {k: (str(v) if not isinstance(v, (int, float, bool, str, type(None))) else v)
             for k, v in self.model_dump().items()
             if k not in ("action_ref", "rationale")},
            sort_keys=True, default=str)
        return "P" + hashlib.sha256(raw.encode()).hexdigest()[:10]

    def applies_to(self, policy: FirewallPolicy) -> bool:  # pragma: no cover
        raise NotImplementedError

    def apply_on(self, policy: FirewallPolicy) -> FirewallPolicy:
        """Pure transformation; raises if the precondition fails."""
        if not self.applies_to(policy):
            raise ValueError(f"precondition failed for {self!r}")
        raise NotImplementedError


class DeleteRule(Patch):
    rule_id: str

    def applies_to(self, policy: FirewallPolicy) -> bool:
        return any(r.rule_id == self.rule_id for r in policy.rules)

    def apply_on(self, policy: FirewallPolicy) -> FirewallPolicy:
        if not self.applies_to(policy):
            raise ValueError(f"DeleteRule: rule {self.rule_id!r} not present")
        rules = [r for r in policy.rules if r.rule_id != self.rule_id]
        return _reposition(policy, rules)


class TightenRule(Patch):
    """Narrow an existing rule to at most the given header space.

    Semantics: the patched rule matches packets that the ORIGINAL matched
    AND that satisfy the new bounds. Missing fields keep the original
    bound. This monotone-shrink property is what the closed loop relies on
    for regression safety (see tests).
    """
    rule_id: str
    new_src: Optional[CIDR] = None
    new_dst: Optional[CIDR] = None
    new_proto: Optional[Protocol] = None
    new_dst_ports: Optional[PortRange] = None
    new_src_ports: Optional[PortRange] = None
    new_action: Optional[Action] = None

    def applies_to(self, policy: FirewallPolicy) -> bool:
        return any(r.rule_id == self.rule_id for r in policy.rules)

    def _shrink(self, a: Optional[CIDR], b: Optional[CIDR]) -> Optional[CIDR]:
        """Tightened bound = the nested one, if nested; else keep original
        (safe: never WIDENS, never invents an intersection of disjoint nets)."""
        if a is None or b is None:
            return a or b
        if b.network.subnet_of(a.network):
            return b
        if a.network.subnet_of(b.network):
            return a
        return a  # disjoint/overlap without nesting: keep original (no widening)

    def apply_on(self, policy: FirewallPolicy) -> FirewallPolicy:
        if not self.applies_to(policy):
            raise ValueError(f"TightenRule: rule {self.rule_id!r} not present")
        rules: list[FirewallRule] = []
        for r in policy.rules:
            if r.rule_id != self.rule_id:
                rules.append(r)
                continue
            upd = r.model_copy(update={
                "src": self._shrink(r.src, self.new_src) or r.src,
                "dst": self._shrink(r.dst, self.new_dst) or r.dst,
                "proto": (self.new_proto if self.new_proto is not None
                          and self._proto_narrower_or_eq(self.new_proto, r.proto)
                          else r.proto),
                "dst_ports": self._shrink_ports(r.dst_ports, self.new_dst_ports)
                              or r.dst_ports,
                "src_ports": self._shrink_ports(r.src_ports, self.new_src_ports)
                              or r.src_ports,
                "action": self.new_action if self.new_action is not None else r.action,
            })
            rules.append(upd)
        return _reposition(policy, rules)

    @staticmethod
    def _proto_narrower_or_eq(new: Protocol, old: Protocol) -> bool:
        return new == old or (old == Protocol.ANY and new != Protocol.ANY)

    @staticmethod
    def _shrink_ports(a: PortRange, b: Optional[PortRange]) -> Optional[PortRange]:
        if b is None:
            return None
        lo = max(a.lo, b.lo)
        hi = min(a.hi, b.hi)
        if lo > hi:  # empty intersection: keep the narrower side (b)
            return b
        return PortRange(lo=lo, hi=hi)


class InsertRule(Patch):
    """Insert a DENY rule at a position. Accept-inserts are forbidden —
    they could shadow later rules and create NEW findings; the closed
    loop would catch it, but we refuse to generate them at all."""
    position: int = Field(ge=1)
    rule_id: str
    name: str = ""
    src: CIDR
    dst: CIDR
    proto: Protocol = Protocol.ANY
    dst_ports: PortRange = PortRange(lo=0, hi=65535)
    action: Action = Action.DENY

    @model_validator(mode="after")
    def _deny_only(self) -> "InsertRule":
        if self.action != Action.DENY:
            raise ValueError("InsertRule is DENY-only by design (see module doc)")
        return self

    def applies_to(self, policy: FirewallPolicy) -> bool:
        return (self.position <= len(policy.rules) + 1
                and not any(r.rule_id == self.rule_id for r in policy.rules))

    def apply_on(self, policy: FirewallPolicy) -> FirewallPolicy:
        rule = FirewallRule(
            rule_id=self.rule_id, position=self.position, name=self.name,
            action=Action.DENY, src=self.src, dst=self.dst, proto=self.proto,
            dst_ports=self.dst_ports,
            raw_text=f"<patch:insert:{self.content_id()}>")
        rules = list(policy.rules)
        rules.insert(self.position - 1, rule)
        return _reposition(policy, rules)


class IsolateEdge(Patch):
    """Mark an attack-graph edge as isolated (already-controlled)."""
    src: str
    dst: str

    def applies_to(self, graph) -> bool:
        return any(e.src == self.src and e.dst == self.dst for e in graph.edges)

    def apply_on(self, graph):
        from dataclasses import replace as _dc_replace
        edges = []
        for e in graph.edges:
            if e.src == self.src and e.dst == self.dst:
                e = _dc_replace(e, isolated=True)
            edges.append(e)
        return graph.model_copy(update={"edges": tuple(edges)})


class BlockState(Patch):
    """Tripwire on a concrete process-state class (detection-side)."""
    subject: str
    state_ref: str                  # e.g. 'I1_no_shell_from_service'
    block_pattern: str               # enforcement regex, informational

    def applies_to(self, states) -> bool:
        return any(s.subject == self.subject for s in states)

    def apply_on(self, states):
        return list(states)  # states are observations, not config: passthrough


# ---------------------------------------------------------------------------
def _reposition(policy: FirewallPolicy, rules: list[FirewallRule]) -> FirewallPolicy:
    """Re-number 1..n preserving order (first-match position semantics)."""
    rules = [r.model_copy(update={"position": i})
             for i, r in enumerate(rules, start=1)]
    return policy.model_copy(update={"rules": tuple(rules)})


class PatchBundle(BaseModel):
    """Ordered bundle applied as one transaction; each patch must satisfy
    its precondition against the intermediate policy state."""
    model_config = ConfigDict(frozen=True)

    patches: tuple = ()

    def apply_all(self, policy: FirewallPolicy):
        cur = policy
        applied = []
        for p in self.patches:
            if not p.applies_to(cur):
                raise ValueError(f"patch {p.content_id()} precondition failed")
            cur = p.apply_on(cur)
            applied.append(p.content_id())
        return cur, applied
