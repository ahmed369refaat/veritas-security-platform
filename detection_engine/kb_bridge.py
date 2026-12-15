"""Phase 10 — reverse bridge: Sigma detections -> provenance & KB.

Closes the last loop of the platform: a fired rule's events are not just
an alert, they are EVIDENCE — feed them to the Phase 9 replayer and the
alert gets a causal graph (which process chain produced it, what it can
reach). Plus the KB reconciliation: every attack pattern that claims
detection actions (PATTERN_DETECTION_ACTIONS) must be covered by at
least one rule whose logsource watches that action's event type —
otherwise the KB promises a detection the rule set does not deliver
(a DETECTION_BYPASS finding for the knowledge plane).
"""
from __future__ import annotations

from dataclasses import dataclass
from typing import Optional

from ast_models.unified_ast import (DetectionRule, EventType,
                                    TelemetryEvent)
from attack_kb import AttackKB
from attack_kb.kb import PATTERN_DETECTION_ACTIONS
from detection_engine.matcher import (SigmaMatcher, _LOGSOURCE_EVENTTYPES,
                                      check_rule_reachability)
from provenance_graph import GraphCompleter, ProvenanceReplayer
from zeroday_containment.blast_radius import AttackGraph

# Phase 4 causal-edge action -> the event type that surfaces it
_ACTION_EVENTTYPE: dict[str, EventType] = {
    "proc_spawn": EventType.PROCESS_CREATE,
    "file_write": EventType.FILE_CREATE,
    "net_connect": EventType.NETWORK_CONNECT,
    "cred_access": EventType.LSASS_ACCESS,
    "auth": EventType.AUTH_LOGON,
}


@dataclass
class AlertProvenance:
    """One fired rule, traced to its causal graph."""
    rule_id: str
    events: tuple[TelemetryEvent, ...]
    graph: Optional[AttackGraph] = None
    completed: Optional[AttackGraph] = None

    def summary(self) -> str:
        g = self.completed or self.graph
        if not g or not self.events:
            return f"{self.rule_id}: {len(self.events)} events, no graph"
        return (f"{self.rule_id}: {len(self.events)} events -> "
                f"{len(g.nodes)} nodes / {len(g.edges)} edges")


@dataclass
class KBCoverageGap:
    """The KB promises detection of a pattern; no rule delivers it."""
    pattern_id: str
    action: str
    needed_eventtype: str


def rules_by_eventtype(rules: tuple[DetectionRule, ...]
                       ) -> dict[EventType, list[DetectionRule]]:
    """Which rules can ever see each event type (logsource routing)?"""
    out: dict[EventType, list[DetectionRule]] = {t: [] for t in EventType}
    for r in rules:
        cat = (r.logsource or {}).get("category", "")
        for t in _LOGSOURCE_EVENTTYPES.get(cat, ()):
            out[t].append(r)
    return out


def check_kb_detection_coverage(rules: tuple[DetectionRule, ...]
                                ) -> list[KBCoverageGap]:
    """Every KB pattern's claimed detection actions must be watchable:
    at least one rule must have a logsource routing to the event type
    that surfaces the action. Otherwise: knowledge-plane detection gap."""
    kb = AttackKB()
    routing = rules_by_eventtype(rules)
    gaps: list[KBCoverageGap] = []
    for pid in kb.all_ids():
        pat = kb.by_id(pid)
        for action in kb.detection_actions(pat):
            t = _ACTION_EVENTTYPE[action]
            if not routing[t]:
                gaps.append(KBCoverageGap(
                    pattern_id=pid, action=action,
                    needed_eventtype=t.value))
    return gaps


class DetectionToProvenanceBridge:
    """Fired-rule events -> replayed causal graph (Phase 9 reuse)."""

    def __init__(self, matcher: SigmaMatcher,
                 replayer: Optional[ProvenanceReplayer] = None,
                 completer: Optional[GraphCompleter] = None):
        self.matcher = matcher
        self.replayer = replayer or ProvenanceReplayer()
        self.completer = completer or GraphCompleter()

    def trace(self, rules: tuple[DetectionRule, ...],
              events: list[TelemetryEvent],
              critical_hosts: tuple[str, ...] = ("db-01", "backup-vault"),
              entry_hosts: tuple[str, ...] = ("web-01",)
              ) -> list[AlertProvenance]:
        """For each rule, the events it fired on and their causal graph."""
        out: list[AlertProvenance] = []
        for r in rules:
            fired = [ev for ev in sorted(events, key=lambda e: e.ts)
                     if self.matcher.matches(r, ev)]
            ap = AlertProvenance(rule_id=r.rule_id, events=tuple(fired))
            if fired:
                g = self.replayer.replay(fired, critical_hosts,
                                         entry_hosts)
                ap.graph = g
                ap.completed = self.completer.complete(g)
            out.append(ap)
        return out
