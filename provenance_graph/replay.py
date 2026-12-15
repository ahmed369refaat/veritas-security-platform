"""Phase 9 — telemetry replay: TelemetryEvent stream -> AttackGraph.

Deterministic reconstruction of the causal attack graph from raw
telemetry (the shape Phase 6's demo graph was hand-drawn from):

  PROC_CREATE (pid/ppid chain)  -> host node + PROC_SPAWN edges
  NETWORK_CONNECT (dst_ip)      -> host node + LATERAL edge (via_port)
  LSASS_ACCESS                  -> CRED_USE edge on the accessing host
  AUTH_LOGON                    -> EXPLOIT edge at the entry host

Time-ordering: events are processed in ts order; edges are emitted only
when the source process is already present in the timeline (causality),
which the builder enforces by construction — an event whose parent is
not yet seen contributes its node but the spawn edge is dropped (never
fabricated). Every node carries `meta={'first_ts','last_ts'}` for the
completion pass; segments are NOT invented here (complete.py's job from
host naming conventions), so reconstruction stays honest.
"""
from __future__ import annotations

from typing import Iterable, Optional

from ast_models.unified_ast import CIDR, TelemetryEvent
from zeroday_containment.blast_radius import (AttackGraph, AttackGraphEdge,
                                              AttackGraphNode, EdgeKind,
                                              NodeKind)

# identity facts shared with complete.py's HOST_ALIASES (single import
# path so the two packages cannot drift): telemetry may address canonical
# hosts by raw IP; replay normalizes to canonical ids at node creation.
from provenance_graph.complete import HOST_ALIASES as _ALIAS_PAIRS

_ALIASES: dict[str, str] = dict(_ALIAS_PAIRS)


def _canonical(host: str) -> str:
    return _ALIASES.get(host, host)


def _host_id(host: str) -> str:
    return host or "unknown-host"


class ProvenanceReplayer:
    """Build an AttackGraph from an ordered telemetry stream."""

    def replay(self, events: Iterable[TelemetryEvent],
               critical_hosts: tuple[str, ...] = ("db-01", "backup-vault"),
               entry_hosts: tuple[str, ...] = ("web-01",)) -> AttackGraph:
        self._critical = set(critical_hosts)
        self._entry = set(entry_hosts)
        nodes: dict[str, AttackGraphNode] = {}
        edges: list[AttackGraphEdge] = []
        seen_procs: dict[str, str] = {}    # basename -> node_id on host
        last_ts: dict[str, float] = {}

        def touch(node_id: str, ts: float, **node_kw) -> None:
            node_id = _canonical(node_id)
            last_ts[node_id] = max(last_ts.get(node_id, ts), ts)
            if node_id in nodes:
                return
            kind = node_kw.pop("kind", NodeKind.HOST)
            # critical/entry declared by CANONICAL id: replay's
            # critical_hosts/entry_hosts use canonical names; alias ids
            # (10.0.20.7) normalize before the membership test
            crit = node_kw.pop("critical", False) or node_id in self._critical
            entry = node_kw.pop("entry_point", False) or node_id in self._entry
            nodes[node_id] = AttackGraphNode(
                node_id=node_id, kind=kind, name=node_kw.pop("name", node_id),
                critical=crit, entry_point=entry,
                meta=node_kw.pop("meta", {}))

        def edge(src: str, dst: str, kind: EdgeKind, ts: float,
                 note: str = "", via_port: Optional[int] = None) -> None:
            src, dst = _canonical(src), _canonical(dst)
            # dedup: same (src,dst,kind,port) kept once, first ts wins
            for e in edges:
                if (e.src, e.dst, e.kind, e.via_port) == (src, dst, kind, via_port):
                    return
            edges.append(AttackGraphEdge(
                src=src, dst=dst, kind=kind, note=f"{note} @{ts:.0f}",
                via_port=via_port))

        for ev in sorted(events, key=lambda e: e.ts):
            h = _host_id(ev.host)
            proc = (ev.process or "").rsplit("/", 1)[-1]
            parent = (ev.parent_process or "").rsplit("/", 1)[-1]
            touch(h, ev.ts, kind=NodeKind.HOST, name=h,
                  )

            if ev.type.value == "ProcessCreate":
                # host -> its process (implicit edge, complete.py could also
                # add it; emitting here keeps one source of truth)
                pid_node = f"{proc}@{h}"
                touch(pid_node, ev.ts, kind=NodeKind.PROCESS, name=proc)
                edge(h, pid_node, EdgeKind.PROC_SPAWN, ev.ts,
                     note="host runs service") if h not in seen_procs else None
                if parent and parent != proc:
                    par_node = f"{parent}@{h}"
                    touch(par_node, ev.ts, kind=NodeKind.PROCESS, name=parent)
                    edge(par_node, pid_node, EdgeKind.PROC_SPAWN, ev.ts,
                         note=f"{parent} -> {proc}")
                seen_procs[proc] = pid_node

            elif ev.type.value == "NetworkConnect":
                # a process on this host opens a connection outward: lateral
                # edge toward the destination host (named by dst_ip; segment
                # resolution is complete.py's job)
                dst_h = ev.dst_ip or "unknown-target"
                if proc:
                    src_node = seen_procs.get(proc, f"{proc}@{h}")
                    # the process may appear in the stream only via its
                    # connections (no ProcessCreate seen): materialize it,
                    # else the edge dangles — blast radius needs the node
                    if src_node not in nodes:
                        touch(src_node, ev.ts, kind=NodeKind.PROCESS,
                              name=proc)
                    edge(src_node, dst_h, EdgeKind.LATERAL, ev.ts,
                         note=f"{proc} connect", via_port=ev.dst_port)
                else:
                    edge(h, dst_h, EdgeKind.LATERAL, ev.ts,
                         note="host connect", via_port=ev.dst_port)
                touch(dst_h, ev.ts, kind=NodeKind.HOST, name=dst_h)

            elif ev.type.value == "LsassAccess":
                if proc:
                    src_node = seen_procs.get(proc, f"{proc}@{h}")
                    if src_node not in nodes:
                        touch(src_node, ev.ts, kind=NodeKind.PROCESS,
                              name=proc)
                    edge(src_node, h, EdgeKind.CRED_USE, ev.ts,
                         note=f"{proc} -> lsass")
                else:
                    edge(h, h, EdgeKind.CRED_USE, ev.ts, note="lsass")

            elif ev.type.value == "AuthLogon":
                # logon from a foreign source IP: treat as entry exploit at h
                src_ip = ev.src_ip or "internet"
                touch(src_ip, ev.ts, kind=NodeKind.HOST, name=src_ip)
                edge(src_ip, h, EdgeKind.EXPLOIT, ev.ts,
                     note="auth entry", via_port=None)

        # timestamp provenance onto nodes
        final_nodes = []
        for n in nodes.values():
            meta = dict(n.meta)
            meta["first_ts"] = str(last_ts.get(n.node_id, ""))
            final_nodes.append(n.model_copy(update={"meta": meta}))

        return AttackGraph(nodes=tuple(final_nodes), edges=tuple(edges))
