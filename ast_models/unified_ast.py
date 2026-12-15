"""
Unified AST Schema (Phase 1)
============================
Single intermediate representation normalizing three input families:

1. Firewall ACL rules (FortiGate / Palo Alto style: CIDR, ports, protocols, actions, NAT)
2. Detection rules (Sigma YAML: selection / filter / condition + modifiers)
3. Telemetry events (ProcessCreate / AuthLogon / NetworkConnect)

Design trade-off: pydantic v2 models give us runtime validation *and* a stable
schema for JSON (de)serialization, which the report exporter (Phase 5) needs.
BitVec semantics are deferred to the solver engine; the AST stays symbolic-free
so parsers can emit it without depending on z3.
"""
from __future__ import annotations

import ipaddress
import json
import re
from enum import Enum
from functools import total_ordering
from typing import Any, Iterable, Optional, Union

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator


# ---------------------------------------------------------------------------
# Shared primitives
# ---------------------------------------------------------------------------
class Action(str, Enum):
    ALLOW = "ALLOW"
    DENY = "DENY"


class Protocol(int, Enum):
    HOPOPT = 0
    ICMP = 1
    IGMP = 2
    TCP = 6
    UDP = 17
    GRE = 47
    ESP = 50
    AH = 51
    ICMPV6 = 58
    ANY = 254  # sentinel: matches every protocol


@total_ordering
class CIDR(BaseModel):
    """IPv4 network with canonical form; `is_any` marks 0.0.0.0/0."""
    model_config = ConfigDict(frozen=True)

    address: str
    prefixlen: int = Field(ge=0, le=32)

    @field_validator("address")
    @classmethod
    def _valid_ip(cls, v: str) -> str:
        ipaddress.IPv4Address(v)  # raises on invalid
        return v

    @property
    def network(self) -> ipaddress.IPv4Network:
        return ipaddress.IPv4Network(f"{self.address}/{self.prefixlen}", strict=False)

    @property
    def is_any(self) -> bool:
        return self.address == "0.0.0.0" and self.prefixlen == 0

    @classmethod
    def parse(cls, text: str) -> "CIDR":
        net = ipaddress.IPv4Network(text, strict=False)
        return cls(address=str(net.network_address), prefixlen=net.prefixlen)

    def __lt__(self, other: "CIDR") -> bool:
        if not isinstance(other, CIDR):
            return NotImplemented
        return (int(self.network.network_address), self.prefixlen) < (
            int(other.network.network_address), other.prefixlen)

    def __str__(self) -> str:
        return f"{self.address}/{self.prefixlen}"


class PortRange(BaseModel):
    """Inclusive port range [lo, hi]; ANY is 0..65535."""
    model_config = ConfigDict(frozen=True)

    lo: int = Field(ge=0, le=65535)
    hi: int = Field(ge=0, le=65535)

    @model_validator(mode="after")
    def _ordered(self) -> "PortRange":
        if self.lo > self.hi:
            raise ValueError(f"invalid port range {self.lo}..{self.hi}")
        return self

    @property
    def is_any(self) -> bool:
        return self.lo == 0 and self.hi == 65535

    @classmethod
    def parse(cls, text: str) -> "PortRange":
        t = text.strip()
        if t in ("any", "ANY", "*", ""):
            return cls(lo=0, hi=65535)
        if "-" in t or ":" in t:
            sep = "-" if "-" in t else ":"
            lo, hi = t.split(sep, 1)
            return cls(lo=int(lo), hi=int(hi))
        if t.upper() == "ALL":
            return cls(lo=0, hi=65535)
        return cls(lo=int(t), hi=int(t))

    def __str__(self) -> str:
        return "any" if self.is_any else (str(self.lo) if self.lo == self.hi else f"{self.lo}-{self.hi}")


# ---------------------------------------------------------------------------
# 1) Firewall ACL AST
# ---------------------------------------------------------------------------
class NATRule(BaseModel):
    """One NAT xlate: after matching this rule the packet tuple is rewritten.

    Mapping of FortiGate/Palo semantics onto the packet variables we track:
      - DNAT: dst_ip := mapped_ip, dst_port := mapped_port
      - SNAT: src_ip := mapped_ip (hide-behind / interface PAT)
    """
    kind: str = Field(pattern="^(DNAT|SNAT)$")
    mapped_ip: str
    mapped_port: Optional[int] = Field(default=None, ge=1, le=65535)

    @field_validator("mapped_ip")
    @classmethod
    def _valid_ip(cls, v: str) -> str:
        ipaddress.IPv4Address(v)
        return v


class FirewallRule(BaseModel):
    """Ordered ACL entry. `position` is 1-based first-match priority."""
    model_config = ConfigDict(frozen=True)

    rule_id: str
    position: int = Field(ge=1)
    name: str = ""
    action: Action
    src: CIDR
    dst: CIDR
    proto: Protocol = Protocol.ANY
    src_ports: PortRange = Field(default_factory=lambda: PortRange(lo=0, hi=65535))
    dst_ports: PortRange = Field(default_factory=lambda: PortRange(lo=0, hi=65535))
    nat: Optional[NATRule] = None
    enabled: bool = True
    raw_text: str = ""  # original CLI line, for remediation pointers

    def match_fields(self) -> dict[str, Any]:
        return {
            "src": str(self.src), "dst": str(self.dst), "proto": self.proto.name,
            "src_ports": str(self.src_ports), "dst_ports": str(self.dst_ports),
        }


class FirewallPolicy(BaseModel):
    """An ordered policy on one device; default action applies after last rule."""
    device: str
    rules: tuple[FirewallRule, ...] = ()
    default_action: Action = Action.DENY

    def active_rules(self) -> list[FirewallRule]:
        return [r for r in self.rules if r.enabled]

    def __str__(self) -> str:
        return f"FirewallPolicy(device={self.device!r}, n_rules={len(self.rules)})"


# ---------------------------------------------------------------------------
# 2) Detection-rule AST (Sigma-style)
# ---------------------------------------------------------------------------
class Modifier(str, Enum):
    CONTAINS = "contains"
    STARTSWITH = "startswith"
    ENDSWITH = "endswith"
    RE = "re"           # full regular expression
    BASE64URL = "base64offset"
    ALL = "all"         # value-LIST conjunction modifier (`field|all: [..]`)


class FieldMatch(BaseModel):
    """One field constraint: value plus optional modifier.

    The empty modifier means strict equality; `contains/startswith/endswith`
    map onto z3 String prefix/suffix/contains; `re` is compiled to a
    bounded-length string abstraction (see Phase 3 solver).

    Value-list semantics (Phase A fix): a LIST of values under one field
    key is OR by default (the term holds if ANY value matches) and AND
    only with the explicit `|all` modifier. `values` carries the list;
    `value` keeps the first member so legacy single-value consumers keep
    working.
    """
    model_config = ConfigDict(frozen=True)

    field: str
    value: str
    modifier: Optional[Modifier] = None
    negate: bool = False  # Sigma `field|not contains ...`
    #: list-of-values mode: OR (default) or AND with `|all`; empty for
    #: scalar matches (backwards compatible: value stays authoritative)
    values: tuple[str, ...] = ()
    all_mode: bool = False  # True only for `field|all: [v1, v2, ...]`

    def value_list(self) -> tuple[str, ...]:
        """The values this term matches against (1-tuple for scalars)."""
        return self.values if self.values else (self.value,)

    def __str__(self) -> str:
        mod = f"|{self.modifier.value}" if self.modifier else ""
        neg = "not " if self.negate else ""
        vs = list(self.value_list())
        return f"{self.field}{mod} {neg}{vs!r}"


class Selection(BaseModel):
    """Conjunction (AND) of FieldMatches, or a disjunction of such groups."""
    model_config = ConfigDict(frozen=True)

    and_terms: tuple[FieldMatch, ...] = ()

    def is_empty(self) -> bool:
        return not self.and_terms


class DetectionRule(BaseModel):
    """Normalized Sigma rule: selections AND-ed, filters OR-ed then negated.

    Sigma condition forms supported: `selection`, `selection and not filter`,
    `selection1 and selection2`, `1 of selection*`, `all of them`.

    `block_names` preserves the ORIGINAL YAML block names in the order the
    condition references them, so the matcher never has to guess which
    Selection belongs to which name (a list-valued block — Sigma any-of
    semantics — yields ONE name with MULTIPLE groups in `block_groups`).
    """
    model_config = ConfigDict(frozen=True)

    rule_id: str
    title: str
    description: str = ""
    selections: tuple[Selection, ...] = ()
    filters: tuple[Selection, ...] = ()
    condition: str = "selection"
    logsource: dict[str, str] = Field(default_factory=dict)
    level: str = "medium"
    raw_text: str = ""
    # block name -> tuple of (is_filter, index into filters/selections);
    # None for rules parsed before Phase 10 (legacy fallback in matcher)
    block_names: tuple[tuple[str, bool, int], ...] = ()

    def detection_formula(self) -> str:
        sel = " AND ".join(f"D_{self.rule_id}.sel[{i}]" for i in range(len(self.selections)))
        filt = " OR ".join(f"D_{self.rule_id}.flt[{i}]" for i in range(len(self.filters)))
        if filt:
            return f"({sel}) AND NOT ({filt})"
        return sel or "FALSE"


# ---------------------------------------------------------------------------
# 3) Telemetry event AST
# ---------------------------------------------------------------------------
class EventType(str, Enum):
    PROCESS_CREATE = "ProcessCreate"      # Sysmon EID 1 / 4688
    AUTH_LOGON = "AuthLogon"              # 4624 success / 4625 failure
    NETWORK_CONNECT = "NetworkConnect"    # Sysmon EID 3
    LSASS_ACCESS = "LsassAccess"          # Sysmon EID 10 / 4656 on lsass
    FILE_CREATE = "FileCreate"


class TelemetryEvent(BaseModel):
    """Causal node in the provenance graph (Phase 4 keys: pid/ppid/logonid/host/ts)."""
    model_config = ConfigDict(frozen=True)

    event_id: str
    type: EventType
    ts: float                                  # unix epoch seconds
    host: str = ""
    user: str = ""
    process: str = ""                          # image path or exe name
    parent_process: str = ""
    pid: Optional[int] = None
    ppid: Optional[int] = None
    logon_id: str = ""
    command_line: str = ""
    target_object: str = ""                    # file / registry / dest host
    src_ip: str = ""
    dst_ip: str = ""
    dst_port: Optional[int] = None
    success: Optional[bool] = None             # auth success flag

    def json_payload(self) -> str:
        return json.dumps(self.model_dump(exclude_none=True), sort_keys=True)


# ---------------------------------------------------------------------------
# Findings (shared by every engine phase)
# ---------------------------------------------------------------------------
class FindingCategory(str, Enum):
    SHADOWED_RULE = "SHADOWED_RULE"
    POLICY_VIOLATION = "POLICY_VIOLATION"
    DETECTION_BYPASS = "DETECTION_BYPASS"
    TEMPORAL_BLIND_SPOT = "TEMPORAL_BLIND_SPOT"
    UNREACHABLE_RULE = "UNREACHABLE_RULE"
    # Phase 6 (zero-day containment) categories — appended, never reordered,
    # so serialized Phase 2-5 findings stay valid.
    BLAST_RADIUS_PATH = "BLAST_RADIUS_PATH"
    INVARIANT_BREACH = "INVARIANT_BREACH"
    CAUSAL_DEVIATION = "CAUSAL_DEVIATION"


class Verdict(str, Enum):
    SAT = "SAT"   # flaw proven: counterexample exists
    UNSAT = "UNSAT"  # property holds
    # Phase A separation-of-concerns labels — a rule-match or a statistical
    # score is NOT a proof, and must never be reported as SAT/UNSAT:
    PROVEN = "PROVEN"                  # formal/symbolic proof (z3, grid walk)
    MATCHED = "MATCHED"                # event matched a rule (detection)
    STATISTICAL = "STATISTICAL"        # scored above threshold (heuristic)


class Finding(BaseModel):
    finding_id: str
    severity: str                      # critical / high / medium / low / info
    category: FindingCategory
    mathematical_verdict: Verdict
    summary: str
    counterexample: dict[str, Any] = Field(default_factory=dict)
    affected_rules: list[str] = Field(default_factory=list)
    minimal_remediation: str = ""
    proof_obligation: str = ""         # human-readable SMT query


def load_json(path: str) -> dict[str, Any]:
    with open(path, "r", encoding="utf-8") as fh:
        return json.load(fh)


__all__ = [
    "Action", "Protocol", "CIDR", "PortRange", "NATRule", "FirewallRule",
    "FirewallPolicy", "Modifier", "FieldMatch", "Selection", "DetectionRule",
    "EventType", "TelemetryEvent", "FindingCategory", "Verdict", "Finding",
    "load_json",
]
