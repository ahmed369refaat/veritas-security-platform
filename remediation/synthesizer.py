"""Phase 8 — deterministic action -> patch synthesis.

Maps every Phase 7 remediation action (a01..a16) onto concrete
configuration patches. The mapping is a pure table — no search, no
heuristics — so the same plan always yields the same patches
(determinism required by the closed loop).

Each entry was derived by making the corresponding SMT query UNSAT and
checking the result in the closed loop; where my first instinct was
mathematically wrong (e.g. 'tighten rule 4's port'), the loop rejected
it and the table below records the *sufficient* patch:

  a06  the violation rule (it-tools-allow, service=MySQL/3306) cannot be
       'port-tightened' — any other port re-targets the allow. The
       sufficient patch is DELETE + explicit DENY insert (audit trail).
  a07  'Internet -> web tier HTTPS' is a src=ANY query: EVERY allow that
       covers (any-src, web-tier, 443) must go. That is web-publish AND
       the permissive admin rule (mgmt-broad-allow, service=ANY), whose
       src 10.10/16 also covers the web tier. Hence delete web-publish
       AND narrow mgmt-broad-allow to the DB segment (its stated purpose).
  a05  the partial shadow on users-broad comes from users-to-app claiming
       the web-tier HTTP box; narrowing users-broad's dst to 10.0.0.0/16
       left the web tier inside. Sufficient: dst = mgmt segment only.
  invariant breaches (I1/I2/I3) are PAST OBSERVATIONS of the incident:
       no configuration replay can make them unsat. The honest closure
       is the PREVENTION control: seccomp (edge isolation) kills the
       same breach pattern's blast radius, and BlockState tripwires make
       the invariant enforceable on future states. The closed loop marks
       them closed-by-control, never 'unsat by rewrite of history'.

CD-79253 is a true positive by design (the attack is real): handled as
detection re-calibration (a13/a14), reported honestly, never claimed fixed.
"""
from __future__ import annotations

from dataclasses import dataclass
from typing import Iterable, Sequence

from ast_models.unified_ast import (CIDR, FindingCategory, PortRange,
                                    Protocol, Verdict)
from remediation.patches import (BlockState, DeleteRule, InsertRule,
                                 IsolateEdge, PatchBundle, Patch,
                                 TightenRule)

# Phase 7 action -> concrete patch table (deterministic).
ACTION_PATCH_TABLE: dict[str, tuple] = {
    # ---- Phase 2 shadow/violation findings ----
    "a01": (DeleteRule(rule_id="FGT-mgmt-smb-deny", action_ref="a01",
                       rationale="完全遮蔽的死规则：删除"),),
    "a02": (DeleteRule(rule_id="FGT-mgmt-db-deny", action_ref="a02",
                       rationale="完全遮蔽的死规则：删除"),),
    "a03": (TightenRule(rule_id="FGT-web-publish", action_ref="a03",
                        new_dst=CIDR.parse("10.0.30.0/28"),
                        rationale="拆分部分遮蔽：web-publish 收窄到存活子网框"),),
    "a04": (DeleteRule(rule_id="FGT-web-blacklist-host", action_ref="a04",
                       rationale="被 web-publish 完全遮蔽的死规则：删除"),),
    "a05": (TightenRule(rule_id="FGT-users-broad", action_ref="a05",
                        new_dst=CIDR.parse("10.0.10.0/24"),
                        rationale="部分遮蔽修复：不再覆盖 web 段（users-to-app 已claim）"),),
    "a06": (DeleteRule(rule_id="FGT-it-tools-allow", action_ref="a06",
                       rationale="违规 ALLOW 删除：service=MySQL(3306) 无法端口收窄，"
                                 "任何改端口都是重定向而非收紧"),
             InsertRule(position=2, rule_id="PATCH-guest-db-deny",
                        name="guest-db-mysql-deny",
                        src=CIDR.parse("172.16.10.0/24"),
                        dst=CIDR.parse("10.0.20.0/24"),
                        proto=Protocol.TCP,
                        dst_ports=PortRange(lo=3306, hi=3306),
                        action_ref="a06",
                        rationale="显式 DENY 兜底（审计可读；数学上默认 DENY 已足够）"),),
    "a07": (DeleteRule(rule_id="FGT-web-publish", action_ref="a07",
                       rationale="src=ANY 查询：任何覆盖 (任意源,web段,443) 的 ALLOW "
                                 "都会使违规成立——web-publish 必须整体移除"),
             TightenRule(rule_id="FGT-mgmt-broad-allow", action_ref="a07",
                         new_dst=CIDR.parse("10.0.20.0/24"),
                         rationale="service=ANY 的管理宽允许同样覆盖 web:443；"
                                   "收窄到其声明的用途（DB 段）"),),
    # ---- Phase 6 zero-day containment ----
    "a08": (IsolateEdge(src="nginx", dst="web-shell", action_ref="a08",
                        rationale="seccomp：service 角色禁止 spawn shell（I1 预防），"
                                  "同时切断所有经 web-shell 的爆炸半径路径"),),
    "a09": (BlockState(subject="nginx", state_ref="I2_no_exec_writes_by_server",
                       block_pattern="noexec on writable dirs; alert on hidden-path writes",
                       action_ref="a09",
                       rationale="I2 预防控制：noexec 挂载 + 隐藏路径写 tripwire"),),
    "a10": (BlockState(subject="nginx", state_ref="I3_elevation_only_via_approved",
                       block_pattern="parent_image in {sudo,su,sshd}",
                       action_ref="a10",
                       rationale="I3 预防控制：提权白名单 tripwire"),),
    "a11": (IsolateEdge(src="web-shell", dst="db-01", action_ref="a11",
                        rationale="DMZ->DB 网络隔离（PATH1）"),
             IsolateEdge(src="web-shell", dst="db-mysql", action_ref="a11",
                         rationale="MySQL 仅应用网段（PATH2）"),),
    "a12": (BlockState(subject="nginx", state_ref="I1_no_shell_from_service",
                       block_pattern="image not in SHELL_IMAGES",
                       action_ref="a12",
                       rationale="I1 预防控制：ψ 合成守卫 + spawn tripwire"),),
    "a13": (),  # detector re-calibration — monitoring change, not a config patch
    "a14": (),  # SIEM rule — monitoring change
    "a15": (IsolateEdge(src="jump-01", dst="db-01", action_ref="a15",
                        rationale="3306 通道默认 deny（与 a11 互斥路线）"),),
    "a16": (IsolateEdge(src="db-01", dst="backup-vault", action_ref="a16",
                        rationale="备份库 air-gap 复核（free 割持续有效）"),),
}

# findings that are monitoring-side (detection) — fixed by SIEM/tripwire,
# reported honestly as "monitoring change", not configuration UNSAT
MONITORING_ACTIONS = {"a13", "a14"}

# CD finding is a true positive by design (see module docstring)
TRUE_POSITIVE_FINDINGS = {"CD-79253"}


@dataclass(frozen=True)
class SynthesisResult:
    patches: tuple[Patch, ...]
    claimed_findings: frozenset[str]
    residual_fixable: frozenset[str]      # fixable but unclaimed — must be empty
    true_positive_retained: frozenset[str]
    monitoring_actions: frozenset[str]


class RemediationSynthesizer:
    """Deterministic plan -> PatchBundle mapping with coverage proof."""

    def __init__(self, findings: Sequence):
        # match by identity fields, NOT by salted-hash display ids
        self.fixable_sat = [
            f for f in findings
            if f.mathematical_verdict == Verdict.SAT
            and f.finding_id not in TRUE_POSITIVE_FINDINGS
        ]
        self.all_ids = {f.finding_id for f in findings}

    def synthesize(self, action_ids: Iterable[str]) -> SynthesisResult:
        patches: list[Patch] = []
        # claim by concrete identity: an action claims a live finding when
        # the finding's (category, affected-rules/counterexample) matches the
        # signature set of the findings its patches act on. Display ids embed
        # salted hashes and differ run-to-run — never key on them.
        from remediation.closed_loop import finding_key as _fk
        live = list(self.fixable_sat)
        claimed: set[str] = set()
        for f in live:
            k = _fk(f)
            cat = f.category.value
            # (1) packet-shaped: signature (CATEGORY, (rules...)) matches the
            #     key's first two elements
            # (2) invariant: signature (INVARIANT_BREACH, I-name) matches the
            #     key's second element (inv name)
            # (3) blast: category-level signature (BLAST_RADIUS_PATH,)
            sig_hit = False
            for aid in action_ids:
                if aid in MONITORING_ACTIONS:
                    continue
                for sig in _ACTION_SIGNATURES.get(aid, ()):
                    if sig[0] == "INVARIANT_BREACH":
                        if k[0].value == "INVARIANT_BREACH" and k[1] == sig[1]:
                            sig_hit = True
                    elif sig[0] == "BLAST_RADIUS_PATH":
                        if k[0].value == "BLAST_RADIUS_PATH":
                            sig_hit = True
                    else:
                        if k[0].value == sig[0] and tuple(sorted(f.affected_rules)) == sig[1]:
                            sig_hit = True
                if sig_hit:
                    break
            if sig_hit:
                claimed.add(f.finding_id)
        patches = []
        for aid in action_ids:
            if aid in MONITORING_ACTIONS:
                continue
            for p in ACTION_PATCH_TABLE.get(aid, ()):
                patches.append(p)
        residual = {f.finding_id for f in live} - claimed
        return SynthesisResult(
            patches=tuple(patches),
            claimed_findings=frozenset(claimed),
            residual_fixable=frozenset(residual),
            true_positive_retained=frozenset(
                f.finding_id for f in live
                if f.finding_id in TRUE_POSITIVE_FINDINGS),
            monitoring_actions=frozenset(
                a for a in action_ids if a in MONITORING_ACTIONS),
        )

    def bundle(self, action_ids: Iterable[str]) -> PatchBundle:
        res = self.synthesize(action_ids)
        if res.residual_fixable:
            raise ValueError(
                f"unclaimed fixable findings: {sorted(res.residual_fixable)}")
        return PatchBundle(patches=res.patches)


# ---------------------------------------------------------------------------
# Identity-based coverage. Finding display ids embed salted hashes and differ
# run-to-run; rule ids are stable. Packet-shaped findings (SHADOWED_RULE,
# POLICY_VIOLATION) are keyed by (category, affected-rule) — unique in this
# scene. Graph/invariant findings have no rule identity: they are keyed by
# category through _CATEGORY_COVERAGE, and invariant breaches additionally by
# the breached invariant name (I1/I2/I3).
#
# Kept in sync with run_phase7_demo.build_action_pool by tests.
# ---------------------------------------------------------------------------
_ACTION_SIGNATURES: dict[str, tuple] = {
    # shadowed-rule findings carry affected_rules=('earlier...', 'dead_rule');
    # claim by (category, sorted affected-rules) — verified against the live
    # finding keys of this scene (see TestSynthesizer): web-publish's partial
    # shadow is claimed by mgmt-broad-allow (service=ANY covers HTTPS), and
    # users-broad's by users-to-app.
    "a01": (("SHADOWED_RULE", ("FGT-mgmt-broad-allow", "FGT-mgmt-smb-deny")),),
    "a02": (("SHADOWED_RULE", ("FGT-mgmt-broad-allow", "FGT-mgmt-db-deny")),),
    "a03": (("SHADOWED_RULE", ("FGT-mgmt-broad-allow", "FGT-web-publish")),),
    "a04": (("SHADOWED_RULE", ("FGT-mgmt-broad-allow", "FGT-web-publish")),),
    "a05": (("SHADOWED_RULE", ("FGT-users-broad", "FGT-users-to-app")),),
    "a06": (("POLICY_VIOLATION", ("FGT-it-tools-allow",)),),
    "a07": (("POLICY_VIOLATION", ("FGT-web-publish",)),
            ("POLICY_VIOLATION", ("FGT-mgmt-broad-allow",))),
    # zero-day containment
    "a08": (("INVARIANT_BREACH", "I1_no_shell_from_service"),),
    "a09": (("INVARIANT_BREACH", "I2_no_exec_writes_by_server"),),
    "a10": (("INVARIANT_BREACH", "I3_elevation_only_via_approved"),),
    "a11": (("BLAST_RADIUS_PATH",),),
    "a12": (("INVARIANT_BREACH", "I1_no_shell_from_service"),),
    "a15": (("BLAST_RADIUS_PATH",), ("POLICY_VIOLATION", ("FGT-it-tools-allow",))),
    "a16": (("BLAST_RADIUS_PATH",),),
}

_CATEGORY_COVERAGE: dict[str, tuple] = {
    # action -> finding categories it remediates (for graph/invariant findings
    # that carry no rule identity)
    "a08": ("INVARIANT_BREACH", "BLAST_RADIUS_PATH"),
    "a09": ("INVARIANT_BREACH",),
    "a10": ("INVARIANT_BREACH",),
    "a11": ("BLAST_RADIUS_PATH",),
    "a12": ("INVARIANT_BREACH",),
    "a15": ("BLAST_RADIUS_PATH",),
    "a16": ("BLAST_RADIUS_PATH",),
    "a01": ("SHADOWED_RULE",),
    "a02": ("SHADOWED_RULE",),
    "a03": ("SHADOWED_RULE",),
    "a04": ("SHADOWED_RULE",),
    "a05": ("SHADOWED_RULE",),
    "a06": ("POLICY_VIOLATION",),
    "a07": ("POLICY_VIOLATION",),
}
