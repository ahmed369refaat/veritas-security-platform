"""Phase 10 — Sigma rule evaluation against telemetry events.

The parser (Phase 1) yields DetectionRule ASTs; this module finally
consumes them: match rules against TelemetryEvent streams.

Semantics (all hand-computable, all tested):
  field access      normalized through the SAME alias table the telemetry
                    loader uses, so rules written for Windows/Sysmon field
                    names (Image, ParentImage, CommandLine...) match the
                    normalized AST fields — no second alias table to drift.
  modifiers         none = equality (case-insensitive, Sigma default);
                    contains/startswith/endswith = substring ops;
                    re = FULLMATCH (mirrors regex_compiler's contract:
                    `compile_re` yields the fullmatch language, so `re`
                    modifier here uses re.fullmatch for exact agreement
                    with what the z3 encoding would accept);
                    negate inverts the final verdict.
  condition tree    the parsed condition string is evaluated as a Boolean
                    expression over selection/filter block names: a rule
                    FIRES on an event iff condition(block-held(event)).
                    Filters are ordinary blocks (they appear negated in
                    the condition text the parser produced).
  rule quality      a rule whose logsource cannot match ANY event type is
                    reported as UNREACHABLE_RULE (dead detection), reusing
                    the existing finding category — detection has its own
                    shadowing problem, same math as Phase 2 firewalls.
"""
from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Any, Optional

from ast_models.unified_ast import (DetectionRule, EventType, FieldMatch,
                                    Modifier, Selection, TelemetryEvent)
from parsers.telemetry_loader import _ALIASES

# TelemetryEvent field candidates per alias key, tried in order
_EVENT_FIELDS: tuple[str, ...] = (
    "process", "parent_process", "command_line", "user", "host",
    "target_object", "src_ip", "dst_ip", "logon_id", "event_id", "type",
    "pid", "ppid", "dst_port", "success",
)

_LOGSOURCE_EVENTTYPES: dict[str, tuple[EventType, ...]] = {
    # logsource category/product -> the event types it can carry
    "process_creation": (EventType.PROCESS_CREATE,),
    "network_connection": (EventType.NETWORK_CONNECT,),
    "file_event": (EventType.FILE_CREATE,),
    "authentication": (EventType.AUTH_LOGON,),
    "credential_access": (EventType.LSASS_ACCESS,),
    "process_access": (EventType.LSASS_ACCESS,),
}


def _field_values(ev: TelemetryEvent, name: str) -> list[str]:
    """All string values an event offers under a (possibly aliased) name."""
    key = _ALIASES.get(name, name)          # Sysmon name -> AST field
    if key not in TelemetryEvent.model_fields:
        # case-insensitive fallback (Sigma writes `User`, the AST field is
        # `user`); the loader's alias table covers EventID/Image-style
        # names, this covers the plain-cased remainder
        lower = {f.lower(): f for f in TelemetryEvent.model_fields}
        key = lower.get(name.lower(), key)
    if key not in TelemetryEvent.model_fields:
        return []
    v = getattr(ev, key, None)
    if v is None:
        return []
    if isinstance(v, bool):
        return ["true" if v else "false"]
    if isinstance(v, EventType):
        return [v.value]
    s = str(v)
    return [s] if s else []


def _match_one(fm: FieldMatch, ev: TelemetryEvent) -> bool:
    """One FieldMatch against one event (Sigma semantics).

    Value lists (Phase A): the term holds if ANY value matches (OR),
    or with `|all` if EVERY value matches. `values` is empty for
    scalar terms — the legacy single-value path is unchanged.
    """
    vals = _field_values(ev, fm.field)
    if not vals:
        # unknown/absent field never satisfies a positive match; a NEGATED
        # match holds vacuously only for fields the platform knows but the
        # event leaves empty — for names the AST has no field for at all,
        # neither polarity can be proven, so the term is False (a rule
        # referencing a non-existent field is broken, not vacuously true)
        known = {f.lower() for f in TelemetryEvent.model_fields} | \
                {k.lower() for k in _ALIASES}
        if fm.field.lower() not in known:
            return False
        return fm.negate
    targets = fm.value_list()
    per_value: list[bool] = []
    for target in targets:
        hit = False
        for v in vals:
            a, b = v.lower(), target.lower()
            if fm.modifier is None or fm.modifier == Modifier.BASE64URL:
                hit = hit or (a == b)
            elif fm.modifier == Modifier.CONTAINS:
                hit = hit or (b in a)
            elif fm.modifier == Modifier.STARTSWITH:
                hit = hit or a.startswith(b)
            elif fm.modifier == Modifier.ENDSWITH:
                hit = hit or a.endswith(b)
            elif fm.modifier == Modifier.RE:
                # FULLMATCH contract, same as regex_compiler.compile_re
                hit = hit or re.fullmatch(target, v, re.IGNORECASE) is not None
        per_value.append(hit)
    hit = all(per_value) if fm.all_mode else any(per_value)
    return (not hit) if fm.negate else hit


def _selection_holds(sel: Selection, ev: TelemetryEvent) -> bool:
    """A selection block holds iff ALL its terms hold (conjunction)."""
    return all(_match_one(t, ev) for t in sel.and_terms)


class SigmaMatcher:
    """Evaluate parsed DetectionRules against telemetry events."""

    def __init__(self, rules: tuple[DetectionRule, ...] = ()):
        self.rules = tuple(rules)

    # -------------------------------------------------------------- single
    def block_names(self, rule: DetectionRule) -> dict[str, tuple[Selection, ...]]:
        """Block name -> its group Selections (>=1; list-valued blocks have
        several — Sigma any-of).

        Source of truth is the parser-emitted `rule.block_names`:
        (name, is_filter, group_count) in YAML order; selections/filters
        were appended in that same order, so walk the table and consume
        groups in sequence. A name with MULTIPLE groups holds if ANY of
        its groups holds (OR).

        Legacy rules parsed before Phase 10 (empty block_names) fall
        back to extracting identifiers from the condition text."""
        out: dict[str, tuple[Selection, ...]] = {}
        if rule.block_names:
            sels = list(rule.selections)
            filts = list(rule.filters)
            for name, is_filter, count in rule.block_names:
                src = filts if is_filter else sels
                groups = tuple(src[:count])
                del src[:count]
                out[name] = out.get(name, ()) + groups  # YAML keys unique; guard anyway
            return out
        # legacy fallback: reconstruct from condition text (Phase 10.0)
        ids: list[str] = []
        for tok in re.findall(r"[A-Za-z_][\w.\-]*", rule.condition):
            if tok.lower() in ("and", "or", "not"):
                continue
            if tok not in ids:
                ids.append(tok)
        sels = list(rule.selections)
        filts = list(rule.filters)
        for name in ids:
            if "filter" in name.lower() and filts:
                out[name] = (filts.pop(0),)
            elif sels:
                out[name] = (sels.pop(0),)
        return out

    def evaluate_condition(self, rule: DetectionRule,
                           held: set[str]) -> bool:
        """Evaluate the normalized condition text over held block names.

        Precedence (Phase A fix, mirroring the parser): AND binds
        tighter than OR; parentheses override. The old evaluator
        folded `a or b and c` left-to-right into `(a or b) and c`."""
        blocks = self.block_names(rule)
        # tokenize: parens must be SEPARATE tokens ('NOT(' as written by
        # the parser's render would otherwise swallow the '(')
        tokens = re.findall(r"\(|\)|\band\b|\bor\b|\bnot\b|\w+",
                            rule.condition, flags=re.IGNORECASE)
        pos = 0

        def peek():
            return tokens[pos].lower() if pos < len(tokens) else None

        def take():
            nonlocal pos
            tok = tokens[pos]
            pos += 1
            return tok.lower()

        # ---- precedence ladder: or_expr < and_expr < term ----------
        def or_expr() -> bool:
            node = and_expr()
            while peek() == "or":
                take()
                rhs = and_expr()       # ALWAYS consume the operand's tokens
                node = node or rhs      # (no short-circuit: pos must advance)
            return node

        def and_expr() -> bool:
            node = term()
            while peek() == "and":
                take()
                rhs = term()          # ALWAYS consume the operand's tokens
                node = node and rhs   # (no short-circuit: pos must advance)
            return node

        def term() -> bool:
            if peek() == "not":
                take()
                return not term()
            if peek() == "(":
                take()
                node = or_expr()
                take()  # ')'
                return node
            tok = take()
            return tok in held

        result = or_expr()
        if pos != len(tokens):
            raise ValueError(f"condition trailing tokens: {rule.condition!r}")
        return result

    def matches(self, rule: DetectionRule, ev: TelemetryEvent) -> bool:
        """Does the rule fire on this single event?

        A block is HELD iff any of its groups holds (list-valued blocks
        are Sigma any-of; single-group blocks are plain conjunctions).
        An identifier the condition references but no block resolves to
        (legacy rules / naming drift) evaluates NOT-held — fail closed:
        a rule that cannot prove its blocks does not fire."""
        blocks = self.block_names(rule)
        held = {name for name, groups in blocks.items()
                if any(_selection_holds(g, ev) for g in groups)}
        # filters appear in the condition text (already negated there by
        # the parser's render), so evaluate literally over all blocks
        return self.evaluate_condition(rule, held)

    # --------------------------------------------------------------- batch
    def scan(self, events: list[TelemetryEvent]
             ) -> dict[str, list[TelemetryEvent]]:
        """Rule id -> events it fired on (deterministic event order)."""
        out: dict[str, list[TelemetryEvent]] = {r.rule_id: [] for r in self.rules}
        for ev in sorted(events, key=lambda e: e.ts):
            for r in self.rules:
                if self.matches(r, ev):
                    out[r.rule_id].append(ev)
        return out


@dataclass
class RuleQualityFinding:
    """A dead-detection finding (UNREACHABLE_RULE for Sigma)."""
    rule_id: str
    reason: str


def check_rule_reachability(rules: tuple[DetectionRule, ...]
                            ) -> list[RuleQualityFinding]:
    """A rule whose logsource maps to no event type the platform ingests
    can never fire: UNREACHABLE_RULE (dead detection), same math as
    Phase 2 shadowed firewall rules but for the detection plane."""
    findings: list[RuleQualityFinding] = []
    for r in rules:
        cat = (r.logsource or {}).get("category", "")
        types = _LOGSOURCE_EVENTTYPES.get(cat)
        if cat and types is None:
            findings.append(RuleQualityFinding(
                rule_id=r.rule_id,
                reason=f"logsource category {cat!r} matches no ingestable "
                       f"EventType (dead detection — will never fire)"))
        elif not cat and not r.selections:
            findings.append(RuleQualityFinding(
                rule_id=r.rule_id,
                reason="rule has no selection blocks (cannot fire)"))
    return findings
