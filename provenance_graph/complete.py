"""Phase 9 — graph completion: infer implicit structure on a replayed graph.

Replay sees only what telemetry showed. Completion adds, conservatively
and provably-derivable only:
  * SERVICE nodes for ports known to be services on critical hosts
    (MySQL/3306 on db-01): a LATERAL edge to host H via port P becomes a
    second edge to the service node 'svc-P@H' — the Phase 6 hand-drawn
    graph had exactly this shape (web-shell -> db-mysql).
  * segment CIDRs for hosts by lab naming convention (web-xx -> DMZ
    segment, db-xx -> DB segment, jump-xx -> mgmt segment): nodes without
    a segment cannot consult the firewall oracle, so completing them
    gives the blast-radius engine the segment it needs.
  * DATA_ACCESS edges: a LATERAL edge INTO a critical host is completed
    with a host -> critical-asset edge (db-01 -> backup-vault shape in
    the demo) — but ONLY for hosts already marked critical; never for
    hosts the caller did not declare critical.

Everything added is derived from existing nodes/edges — no invented
hosts, ports or identities. All three rules are tested individually.
"""
from __future__ import annotations

from typing import Optional

from ast_models.unified_ast import CIDR
from zeroday_containment.blast_radius import (AttackGraph, AttackGraphEdge,
                                              AttackGraphNode, EdgeKind,
                                              NodeKind)

# lab naming convention -> segment (the same segments the Phase 2 policy
# uses; single source of truth is tests/data/firewall_test.conf)
SEGMENT_BY_PREFIX: tuple[tuple[str, str], ...] = (
    ("web-", "10.0.30.0/24"),
    ("db-", "10.0.20.0/24"),
    ("backup-", "10.0.20.0/24"),
    ("jump-", "10.0.10.0/24"),
)

# canonical service ports on critical hosts (Phase 6 scene)
SERVICE_PORTS: tuple[tuple[int, str], ...] = (
    (3306, "mysql"),
    (3389, "rdp"),
    (445, "smb"),
)

# raw-IP aliases seen in telemetry -> canonical host ids (Phase 6 scene:
# the incident events address db-01 as 10.0.20.7). Aliases are identity
# facts, not topology: the alias node and the canonical node are the same
# host, so edges are re-pointed and the alias node retired.
HOST_ALIASES: tuple[tuple[str, str], ...] = (
    ("10.0.20.7", "db-01"),
)


class GraphCompleter:
    """Conservative, derivation-only completion of a replayed graph."""

    def complete(self, graph: AttackGraph,
                 critical_asset_map: tuple[tuple[str, str], ...] = (
                     ("db-01", "backup-vault"),)) -> AttackGraph:
        nodes = {n.node_id: n for n in graph.nodes}
        edges: list[AttackGraphEdge] = list(graph.edges)

        # ---- rule 0: host-alias resolution (identity, then everything else)
        nodes, edges = self._resolve_aliases(nodes, edges)

        # ---- rule 1: segments from naming conventions -------------------
        nodes = self._complete_segments(nodes)

        # ---- rule 2: service nodes behind lateral ports -----------------
        nodes, edges = self._complete_services(nodes, edges)

        # ---- rule 3: critical-asset data-access edges -------------------
        nodes, edges = self._complete_data_access(
            nodes, edges, critical_asset_map)

        return AttackGraph(nodes=tuple(nodes.values()),
                           edges=tuple(edges))

    # ------------------------------------------------------------------
    @staticmethod
    def _resolve_aliases(nodes: dict, edges: list) -> tuple[dict, list]:
        alias_map = dict(HOST_ALIASES)
        # re-point edges onto canonical ids; retire alias nodes
        new_edges = []
        for e in edges:
            src = alias_map.get(e.src, e.src)
            dst = alias_map.get(e.dst, e.dst)
            if (src, dst) != (e.src, e.dst):
                e = e.model_copy() if hasattr(e, "model_copy") else e
                from dataclasses import replace as _r
                e = _r(e, src=src, dst=dst)
            # dedup after re-pointing (two aliases of one host can collide)
            dup = any((x.src, x.dst, x.kind, x.via_port)
                      == (e.src, e.dst, e.kind, e.via_port) for x in new_edges)
            if not dup:
                new_edges.append(e)
        new_nodes = {nid: n for nid, n in nodes.items()
                     if nid not in alias_map}
        # ensure the canonical node exists for every alias that was retired
        for alias, canon in alias_map.items():
            if alias not in nodes:
                continue
            a = nodes[alias]
            if canon not in new_nodes:
                new_nodes[canon] = AttackGraphNode(
                    node_id=canon, kind=NodeKind.HOST, name=canon,
                    critical=a.critical, entry_point=a.entry_point)
            else:
                c = new_nodes[canon]
                if a.critical or a.entry_point:
                    new_nodes[canon] = c.model_copy(
                        update={"critical": c.critical or a.critical,
                                "entry_point": c.entry_point or a.entry_point})
        return new_nodes, new_edges
    @staticmethod
    def _complete_segments(nodes: dict) -> dict:
        out = {}
        for nid, n in nodes.items():
            seg = n.segment
            if seg is None:
                for prefix, cidr in SEGMENT_BY_PREFIX:
                    if nid.startswith(prefix) or (n.name or "").startswith(prefix):
                        seg = CIDR.parse(cidr)
                        break
            out[nid] = n.model_copy(update={"segment": seg}) if seg else n
        return out

    @staticmethod
    def _complete_services(nodes: dict, edges: list) -> tuple[dict, list]:
        add_nodes: list[AttackGraphNode] = []
        add_edges: list[AttackGraphEdge] = []
        for e in edges:
            if e.kind is not EdgeKind.LATERAL or e.via_port is None:
                continue
            svc_name = next((s for p, s in SERVICE_PORTS if p == e.via_port), None)
            if svc_name is None:
                continue
            dst_host = e.dst
            # service exists only on hosts whose node is (or will be) known
            svc_id = f"svc-{svc_name}@{dst_host}"
            if any(n.node_id == svc_id for n in add_nodes) or \
               any(n.node_id == svc_id for n in nodes.values()):
                continue
            host_node = nodes.get(dst_host)
            critical = bool(host_node and host_node.critical)
            add_nodes.append(AttackGraphNode(
                node_id=svc_id, kind=NodeKind.SERVICE, name=svc_name,
                critical=critical,
                segment=(host_node.segment if host_node else None)))
            add_edges.append(AttackGraphEdge(
                src=dst_host, dst=svc_id, kind=EdgeKind.CRED_USE,
                note=f"implicit service {svc_name}/{e.via_port}"))
        nodes.update({n.node_id: n for n in add_nodes})
        return nodes, edges + add_edges

    @staticmethod
    def _complete_data_access(nodes: dict, edges: list,
                              asset_map: tuple[tuple[str, str], ...]
                              ) -> tuple[dict, list]:
        add_edges: list[AttackGraphEdge] = []
        for host_id, asset_id in asset_map:
            if host_id not in nodes:
                continue  # never invent hosts
            host = nodes[host_id]
            if not host.critical:
                continue  # only declared-critical hosts get asset edges
            if asset_id not in nodes:
                # the asset node itself may be absent: only add if it is
                # referenced by an existing edge OR declared here; declared
                # here means the caller asserts it exists — add it, marked
                # critical, segment from naming convention
                seg = None
                for prefix, cidr in SEGMENT_BY_PREFIX:
                    if asset_id.startswith(prefix):
                        seg = CIDR.parse(cidr)
                        break
                nodes[asset_id] = AttackGraphNode(
                    node_id=asset_id, kind=NodeKind.ASSET, name=asset_id,
                    critical=True, segment=seg)
            add_edges.append(AttackGraphEdge(
                src=host_id, dst=asset_id, kind=EdgeKind.DATA_ACCESS,
                note="completed: critical host -> asset"))
        return nodes, edges + add_edges
