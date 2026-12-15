"""Phase 9 — attack-pattern knowledge base.

A small, declarative KB (ATT&CK-style, hand-auditable) whose entries are
keyed by attack stage and map onto the platform's own formal objects:

  pattern       -> EdgeKind + (optional) port/protocol   [graph matching]
  prevention    -> the Phase 8 patch shape (control class, not instance)
  detection     -> CausalEdgeKey action mapping (Phase 4 provenance edges)

Design constraints, all enforced by tests:
  * Every entry maps to at least one EdgeKind the blast-radius engine
    actually traverses (no dead knowledge).
  * `prevention` refers to a control CLASS; the concrete patch instance
    is built by bridge.py against the live graph — the KB never invents
    positions or CIDRs.
  * Deterministic: sorted tuples, no dict-order dependence.
"""
from __future__ import annotations

from dataclasses import dataclass
from typing import Optional

from zeroday_containment.blast_radius import EdgeKind


@dataclass(frozen=True)
class AttackPattern:
    """One KB entry: a stage of the intrusion chain."""
    pattern_id: str                    # e.g. 'AP-01'
    stage: str                         # 'initial-access' | 'execution' | ...
    title: str
    edge_kinds: tuple[EdgeKind, ...]   # graph shapes it manifests as
    via_port: Optional[int] = None     # dominant port when network-bound
    notes: str = ""

    def matches_edge(self, kind: EdgeKind, port: Optional[int]) -> bool:
        """Does an observed graph edge exhibit this pattern?"""
        if kind not in self.edge_kinds:
            return False
        if self.via_port is None:
            return True
        return port == self.via_port or port is None


# The KB proper. Stages follow the intrusion chain of the Phase 6 scene
# (zero-day RCE -> shell -> escalation -> lateral -> data), which is also
# the canonical chain of the lab.
KB: tuple[AttackPattern, ...] = (
    AttackPattern(
        pattern_id="AP-01", stage="initial-access", title="零日漏洞利用取得立足点",
        edge_kinds=(EdgeKind.EXPLOIT,),
        notes="entry_point 主机被未知漏洞攻陷；无签名，只能靠不变量遏制"),
    AttackPattern(
        pattern_id="AP-02", stage="execution", title="服务角色派生 shell",
        edge_kinds=(EdgeKind.PROC_SPAWN,),
        notes="I1 违规模式：service/server 角色进程树里出现交互 shell"),
    AttackPattern(
        pattern_id="AP-03", stage="persistence", title="落地可执行文件",
        edge_kinds=(EdgeKind.PROC_SPAWN,),
        notes="I2 违规模式：server 写出隐藏路径可执行文件（无扩展名落地）"),
    AttackPattern(
        pattern_id="AP-04", stage="privilege-escalation", title="非白名单提权",
        edge_kinds=(EdgeKind.PROC_SPAWN,),
        notes="I3 违规模式：admin 权限的 parent 不在 sudo/su/sshd 白名单"),
    AttackPattern(
        pattern_id="AP-05", stage="credential-access", title="凭据/会话窃取",
        edge_kinds=(EdgeKind.CRED_USE,),
        notes="lsass 访问或凭据复用；其后续横向移动由 AP-06/07 的 lateral 形态覆盖"),
    AttackPattern(
        pattern_id="AP-06", stage="lateral-movement", title="跨段数据库横向",
        edge_kinds=(EdgeKind.LATERAL,),
        via_port=3306,
        notes="DMZ -> DB 段 MySQL 通道；Phase 2 防火墙规则 4 是其允许源"),
    AttackPattern(
        pattern_id="AP-07", stage="lateral-movement", title="SSH 跨段横向",
        edge_kinds=(EdgeKind.LATERAL,),
        via_port=22,
        notes="隔离标记的既有控制；KB 仅识别，不生成增量"),
    AttackPattern(
        pattern_id="AP-08", stage="impact", title="关键资产数据访问",
        edge_kinds=(EdgeKind.DATA_ACCESS,),
        notes="到达 backup-vault 级资产；blast radius 证明的核心目标"),
)

# Detection-side mapping: which Phase 4 causal-edge actions does each
# pattern surface in telemetry (used for deviation-scoring context)?
PATTERN_DETECTION_ACTIONS: dict[str, tuple[str, ...]] = {
    # pattern_id -> CausalEdgeKey action values
    "AP-01": ("auth",),
    "AP-02": ("proc_spawn",),
    "AP-03": ("file_write",),
    "AP-04": ("proc_spawn",),
    "AP-05": ("cred_access", "net_connect"),
    "AP-06": ("net_connect",),
    "AP-07": ("net_connect",),
    "AP-08": ("net_connect", "file_write"),
}

# Prevention-control class per pattern: the Phase 8 patch KIND that the
# bridge instantiates. None means: knowledge-only (no config control
# exists or is appropriate — e.g. the entry is a detection/recon matter).
from remediation.patches import BlockState, IsolateEdge  # noqa: E402

PATTERN_PREVENTION: dict[str, tuple] = {
    # pattern_id -> (patch-class, control-note) pairs; bridge instantiates
    "AP-01": (),  # zero-day exploit: no patch class (entry hardening is infra)
    "AP-02": ((IsolateEdge, "seccomp: service 角色禁止 spawn shell"),),
    "AP-03": ((IsolateEdge, "noexec: 可写目录禁止执行"),),
    "AP-04": ((BlockState, "提权白名单 tripwire"),),
    "AP-05": ((IsolateEdge, "凭据访问面收敛"),),
    "AP-06": ((IsolateEdge, "DMZ->DB 段网络隔离"),),
    "AP-07": (),  # already-isolated edges: knowledge only
    "AP-08": ((IsolateEdge, "备份库 air-gap"),),
}


class AttackKB:
    """Query interface over the frozen KB (pure functions)."""

    def by_stage(self, stage: str) -> tuple[AttackPattern, ...]:
        return tuple(p for p in KB if p.stage == stage)

    def by_id(self, pattern_id: str) -> Optional[AttackPattern]:
        for p in KB:
            if p.pattern_id == pattern_id:
                return p
        return None

    def match_edges(self, kind: EdgeKind,
                    port: Optional[int] = None) -> tuple[AttackPattern, ...]:
        """Which patterns can manifest as this edge shape?"""
        return tuple(p for p in KB if p.matches_edge(kind, port))

    def prevention_classes(self, pattern: AttackPattern) -> tuple:
        """The control classes for this pattern (to be instantiated by the
        bridge against the live graph — never at KB level)."""
        return tuple(PATTERN_PREVENTION.get(pattern.pattern_id, ()))

    def detection_actions(self, pattern: AttackPattern) -> tuple[str, ...]:
        """Phase 4 causal actions this pattern surfaces in telemetry."""
        return tuple(PATTERN_DETECTION_ACTIONS.get(pattern.pattern_id, ()))

    def all_ids(self) -> tuple[str, ...]:
        return tuple(p.pattern_id for p in KB)
