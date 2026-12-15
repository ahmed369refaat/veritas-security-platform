"""Phase 9 — knowledge-to-patch bridge.

The KB knows control CLASSES (IsolateEdge on 'the right kind of edge');
this module instantiates concrete Phase 8 patches against a live attack
graph, so KB matching plugs straight into the Phase 8 closed loop:

    live graph -> KB query -> concrete patches -> ClosedLoopVerifier

Rules the bridge enforces (tested):
  * One patch per (pattern, matched edge) — idempotent under re-ask.
  * Patches are only generated for edges that actually exist in the
    graph; the KB's `via_port` hint never invents edges.
  * The bridge NEVER reuses Phase 7's action ids — bridge patches carry
    `action_ref='AP-xx:edge'` so provenance stays distinct.
"""
from __future__ import annotations

from dataclasses import dataclass
from typing import Optional

from zeroday_containment.blast_radius import AttackGraph, AttackGraphEdge, EdgeKind
from remediation.patches import BlockState, IsolateEdge, Patch


@dataclass(frozen=True)
class BridgeResult:
    patches: tuple[Patch, ...]
    matched: tuple[str, ...]        # "AP-xx src->dst" descriptors
    skipped: tuple[str, ...]        # knowledge-only (no control class)


class KnowledgeBridge:
    """Instantiate KB prevention classes against live graph edges."""

    def __init__(self, kb):
        self.kb = kb

    def patches_for_graph(self, graph: AttackGraph) -> BridgeResult:
        patches: list[Patch] = []
        matched: list[str] = []
        skipped: list[str] = []

        seen: set[tuple] = set()
        for e in sorted(graph.edges, key=lambda x: (x.src, x.dst, x.kind.value)):
            if e.isolated:
                continue  # already controlled — do not duplicate
            # KB query for this edge shape
            for pat in self.kb.match_edges(e.kind, e.via_port):
                classes = self.kb.prevention_classes(pat)
                if not classes:
                    skipped.append(f"{pat.pattern_id} {e.src}->{e.dst}")
                    continue
                for cls, note in classes:
                    key = (pat.pattern_id, e.src, e.dst, cls.__name__)
                    if key in seen:
                        continue  # idempotent per (pattern, edge, class)
                    seen.add(key)
                    if cls is IsolateEdge:
                        patches.append(IsolateEdge(
                            src=e.src, dst=e.dst,
                            action_ref=f"{pat.pattern_id}:{e.src}->{e.dst}",
                            rationale=f"{pat.title} — {note}"))
                        matched.append(f"{pat.pattern_id} {e.src}->{e.dst}")
                    elif cls is BlockState:
                        # BlockState needs a subject host; use the edge src
                        # node (process/host id) as the tripwire subject
                        patches.append(BlockState(
                            subject=e.src,
                            state_ref="I3_elevation_only_via_approved",
                            block_pattern=note,
                            action_ref=f"{pat.pattern_id}:{e.src}->{e.dst}",
                            rationale=f"{pat.title} — {note}"))
                        matched.append(f"{pat.pattern_id} {e.src}->{e.dst}")
        return BridgeResult(patches=tuple(patches),
                            matched=tuple(matched),
                            skipped=tuple(skipped))
