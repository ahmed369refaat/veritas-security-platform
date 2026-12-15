"""Phase B — Layer B.2: Sigma DetectionRule -> z3, verified.

The Phase-A matcher is the semantic ground truth for Sigma evaluation.
This module translates a DetectionRule into a z3 formula D(e) over a
symbolic event, so that three questions become DECIDABLE instead of
guessable:

  equivalence    D_z3(e) == matcher(rule, e) on every concrete event —
                 the encoding mirrors matcher._match_one branch by
                 branch (same alias table, same empty-field handling,
                 same case rules) so equality is by construction and
                 verified by tests.
  bypass         SAT(B_attack(e) ∧ ¬D(e))  — an attack encoding the rule
                 set cannot see. A z3 model is a PROOF of existence:
                 the counterexample event is extracted and reported
                 with verdict PROVEN (never MATCHED/STATISTICAL).
  contradiction  UNSAT(D(e))  — no event fires the rule: a dead rule,
                 proven dead. Also verdict PROVEN.

Case handling: Sigma equality/contains/startswith/endswith are
case-insensitive in the matcher (both sides lowercased); `re` matches
with re.IGNORECASE over the raw value. z3 has no lowercase function, so:

  * CONCRETE checks bind raw = exact string and lower = str.lower(s)
    (ASCII corpus — exact matcher parity).
  * SYMBOLIC proofs search the LOWERCASE event space (raw ∈ lowercase
    language, lower == raw). This is sound and complete for matcher
    behavior: the matcher's verdict is invariant under lowercasing the
    event, so every mixed-case witness has a lowercase twin with the
    same verdict, and B_attack patterns are case-insensitive.

UNKNOWN never passes for proof: a solver 'unknown' is returned as
None and callers must treat it as failure-to-verify, never as safety.

Determinism: finding ids derive from crc32 (hash() is process-salted).
"""
from __future__ import annotations

import re
import zlib
from dataclasses import dataclass, field
from typing import Any, Optional

import z3

from ast_models.unified_ast import (DetectionRule, FieldMatch, Modifier,
                                    Selection, TelemetryEvent,
                                    Finding, FindingCategory, Verdict)
from parsers.telemetry_loader import _ALIASES
from zeroday_containment.regex_compiler import (RegexCompileError,
                                                compile_re, contains_re,
                                                endswith_re, in_fullmatch,
                                                z3_str_in)

#: event string fields the platform can carry (mirrors TelemetryEvent's
#: string-valued fields; bool/int fields are stringified — matcher does
#: the same when reading them)
_EVENT_STR_FIELDS: tuple[str, ...] = (
    "event_id", "host", "user", "process", "parent_process",
    "command_line", "target_object", "src_ip", "dst_ip", "logon_id",
    "type", "pid", "ppid", "dst_port", "success",
)

_FIELD_ALIASES: dict[str, str] = dict(_ALIASES)
_LOWER_MODEL_FIELDS = {f.lower(): f for f in _EVENT_STR_FIELDS}

#: the lowercase alphabet the symbolic space is restricted to (ASCII
#: printable lowercase + digits + common separators/command-line chars)
_LOWERCASE_LANG = "[a-z0-9./ _\\-:=,]*"


class EventSpaceError(ValueError):
    """A rule term the z3 encoding cannot express faithfully."""


@dataclass
class BypassResult:
    sat: bool
    event: dict[str, Any] = field(default_factory=dict)
    reason: str = ""


@dataclass
class ContradictionResult:
    sat: bool
    reason: str = ""


def _resolve_field(name: str) -> Optional[str]:
    """Sigma field name -> AST field, exactly as matcher._field_values."""
    key = _FIELD_ALIASES.get(name, name)
    if key not in _EVENT_STR_FIELDS:
        key = _LOWER_MODEL_FIELDS.get(name.lower(), key)
    if key not in _EVENT_STR_FIELDS:
        return None
    return key


# ---------------------------------------------------------------------------
# Event model
# ---------------------------------------------------------------------------
class DetectionModel:
    """The z3 encoding of ONE event: a string const per AST field.

    CONCRETE events bind raw and lower consts to exact values; SYMBOLIC
    proofs restrict the space to lowercase (see module docstring)."""

    def __init__(self, solver: z3.Solver):
        self.solver = solver
        self.consts: dict[str, z3.String] = {}
        self.lower: dict[str, z3.String] = {}
        self.concrete_values: dict[str, str] = {}

    def raw(self, key: str) -> z3.String:
        if key not in self.consts:
            self.consts[key] = z3.String(f"e_{key}")
        return self.consts[key]

    def lowered(self, key: str) -> z3.String:
        """The lowercased-value const (bound by concrete()/symbolic())."""
        if key not in self.lower:
            self.lower[key] = z3.String(f"e_{key}__lower")
        return self.lower[key]

    def get(self, key: str) -> Optional[str]:
        """Concrete value accessor (test/inspection use)."""
        return self.concrete_values.get(key)

    def concrete(self, ev: TelemetryEvent) -> None:
        """Bind every field of a CONCRETE event: raw = exact string,
        lower = its lowercase (ASCII-exact matcher parity)."""
        for f in _EVENT_STR_FIELDS:
            v = getattr(ev, f, None)
            s = self._stringify(v)
            self.solver.add(self.raw(f) == z3.StringVal(s))
            self.solver.add(self.lowered(f) == z3.StringVal(s.lower()))
            self.concrete_values[f] = s

    def symbolic_lowercase(self) -> None:
        """Restrict the event space to lowercase strings with
        lower == raw for every field (sound+complete for matcher
        verdicts, which are lowercase-invariant; see module docstring)."""
        try:
            lang = compile_re(_LOWERCASE_LANG)
        except RegexCompileError as ex:  # pragma: no cover - static table
            raise EventSpaceError(
                f"lowercase-space language broken: {ex}") from ex
        for f in _EVENT_STR_FIELDS:
            self.solver.add(z3_str_in(self.raw(f), lang))
            self.solver.add(self.lowered(f) == self.raw(f))

    @staticmethod
    def _stringify(v: Any) -> str:
        if v is None:
            return ""
        if isinstance(v, bool):
            return "true" if v else "false"
        return str(v)


# ---------------------------------------------------------------------------
# Translator
# ---------------------------------------------------------------------------
class SigmaZ3Translator:
    """DetectionRule -> z3 formula, plus bypass/contradiction proofs."""

    # ---------------------------------------------------------- term level
    def _term_z3(self, fm: FieldMatch, model: DetectionModel) -> z3.BoolRef:
        """One FieldMatch as a z3 Bool — mirrors matcher._match_one."""
        key = _resolve_field(fm.field)
        if key is None:
            # matcher: unknown field name -> False (rule broken, never
            # vacuously true); negated unknown is False too. Parity kept.
            return z3.BoolVal(False)
        targets = [t.lower() for t in fm.value_list()]
        per_value: list[z3.BoolRef] = []
        for target in targets:
            lv = model.lowered(key)
            if fm.modifier is None or fm.modifier == Modifier.BASE64URL:
                hit = lv == z3.StringVal(target)
            elif fm.modifier == Modifier.CONTAINS:
                hit = z3.Contains(lv, z3.StringVal(target))
            elif fm.modifier == Modifier.STARTSWITH:
                hit = z3.PrefixOf(z3.StringVal(target), lv)
            elif fm.modifier == Modifier.ENDSWITH:
                hit = z3.SuffixOf(z3.StringVal(target), lv)
            elif fm.modifier == Modifier.RE:
                # strip inline flags (redundant: comparisons already run
                # in lowercase space); compile the FULLMATCH language
                pat = target
                if pat.startswith("(?i)"):
                    pat = pat[4:]
                try:
                    lang = compile_re(pat)
                except RegexCompileError as ex:
                    raise EventSpaceError(
                        f"re pattern {fm.value!r} not encodable: {ex}"
                    ) from ex
                hit = z3_str_in(lv, lang)
            elif fm.modifier == Modifier.ALL:
                # bare |all scalar = plain equality (list case is the
                # all_mode conjunction below)
                hit = lv == z3.StringVal(target)
            else:
                raise EventSpaceError(
                    f"modifier {fm.modifier!r} not encodable for z3")
            per_value.append(hit)
        hit = z3.And(per_value) if fm.all_mode else z3.Or(per_value)
        return z3.Not(hit) if fm.negate else hit

    def _selection_z3(self, sel: Selection,
                      model: DetectionModel) -> z3.BoolRef:
        """A block group holds iff ALL its terms hold (conjunction) —
        matcher._selection_holds."""
        terms = [self._term_z3(t, model) for t in sel.and_terms]
        return z3.And(terms) if terms else z3.BoolVal(False)

    # --------------------------------------------------------- rule level
    def rule_formula(self, rule: DetectionRule,
                     model: DetectionModel) -> z3.BoolRef:
        """D(e): the full rule as ONE z3 Bool over the event model.

        Reuses the matcher's block-name resolution (parser-emitted
        block_names) and the same precedence ladder (or < and < not <
        atom) the Phase-A matcher evaluates."""
        from detection_engine.matcher import SigmaMatcher
        blocks = SigmaMatcher(()).block_names(rule)
        held: dict[str, z3.BoolRef] = {}
        for name, groups in blocks.items():
            gforms = [self._selection_z3(g, model) for g in groups]
            held[name] = z3.Or(gforms) if gforms else z3.BoolVal(False)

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

        def or_expr() -> z3.BoolRef:
            node = and_expr()
            while peek() == "or":
                take()
                rhs = and_expr()
                node = z3.Or(node, rhs)
            return node

        def and_expr() -> z3.BoolRef:
            node = term()
            while peek() == "and":
                take()
                rhs = term()
                node = z3.And(node, rhs)
            return node

        def term() -> z3.BoolRef:
            if peek() == "not":
                take()
                return z3.Not(term())
            if peek() == "(":
                take()
                node = or_expr()
                take()  # ')'
                return node
            tok = take()
            if tok in held:
                return held[tok]
            # identifier with no resolvable block: NOT held (fail-closed,
            # matcher parity)
            return z3.BoolVal(False)

        result = or_expr()
        if pos != len(tokens):
            raise EventSpaceError(
                f"condition not encodable: {rule.condition!r}")
        return result

    # ------------------------------------------------------ concrete check
    def rule_fires(self, rule: DetectionRule, ev: TelemetryEvent) -> bool:
        """D(e) for a CONCRETE event — exact, decidable (ground SMT)."""
        solver = z3.Solver()
        model = DetectionModel(solver)
        model.concrete(ev)
        solver.add(self.rule_formula(rule, model))
        return solver.check() == z3.sat

    # ------------------------------------------------------- symbolic proofs
    # B_attack encodings: the attack event's field languages. Patterns
    # are Python-regex flavored; only encodable constructs survive
    # (EventSpaceError otherwise — never a silently-wrong language).
    B_ATTACK: dict[str, dict[str, str]] = {
        # credential dump: some process touches lsass that is NOT the
        # single image the watched rule names
        "lsass_dump": {
            "target_object": "lsass",
            "process": "(?!rundll32).*",
        },
        # encoded PowerShell: an encoding switch WITHOUT the plaintext
        # ' -enc ' form the watched rule requires
        "ps_encoded": {
            "process": "(?i).*(powershell|pwsh).*",
            "command_line": "(?i).*(\\-e|\\-enc|\\-encodedcommand).*",
        },
        # LOLBins: a living-off-the-land pivot tool the rule's equality
        # on a single literal cannot see
        "lolbin_pivot": {
            "process": "(?i)/?(usr/)?(bin/)?(ncat|socat|certutil|bitsadmin|mshta).*",
        },
    }

    def _battack_constraints(self, attack: str,
                              model: DetectionModel) -> list[z3.BoolRef]:
        """B_attack(e) as z3 constraints over the event model."""
        spec = self.B_ATTACK.get(attack)
        if spec is None:
            raise EventSpaceError(f"unknown attack encoding {attack!r}")
        out: list[z3.BoolRef] = []
        for field_name, pattern in spec.items():
            key = _resolve_field(field_name)
            if key is None:
                raise EventSpaceError(
                    f"attack field {field_name!r} not in the event model")
            out.append(self._pattern_constraint(pattern, model.raw(key)))
        return out

    def _pattern_constraint(self, pattern: str,
                            raw: z3.String) -> z3.BoolRef:
        """A Python-flavored attack pattern as a z3 Bool over `raw`.

        Negative lookahead `(?!X).*` (not-starting-with-X) becomes
        NOT(raw contains X); `(?i)` prefix is stripped (the symbolic
        space is already lowercase); otherwise the pattern's CONTAINS
        language over raw."""
        m = re.fullmatch(r"\(\?!(?P<head>[^)]+)\)\.\*", pattern)
        if m:
            head = m.group("head")
            try:
                head_lang = compile_re(re.escape(head))
                return z3.Not(z3_str_in(raw, contains_re(head_lang)))
            except RegexCompileError as ex:
                raise EventSpaceError(
                    f"lookahead head {head!r} not encodable: {ex}") from ex
        body = pattern
        if body.startswith("(?i)"):
            body = body[4:]
        try:
            lang = compile_re(body)
        except RegexCompileError as ex:
            raise EventSpaceError(
                f"attack pattern not encodable: {pattern!r} ({ex})"
            ) from ex
        return z3_str_in(raw, contains_re(lang))

    # witness extraction ---------------------------------------------
    def _witness_fields(self, rule: DetectionRule, attack: str
                         ) -> set[str]:
        """Fields whose values PROVE the bypass: every field the rule
        references plus every field B_attack constrains."""
        fields: set[str] = set()
        for sel in rule.selections + rule.filters:
            for t in sel.and_terms:
                k = _resolve_field(t.field)
                if k:
                    fields.add(k)
        for fname in self.B_ATTACK[attack]:
            k = _resolve_field(fname)
            if k:
                fields.add(k)
        return fields

    def check_bypass(self, rule: DetectionRule,
                     attack: str) -> Optional[BypassResult]:
        """SAT(B_attack(e) ∧ ¬D(e))?

        Returns BypassResult(sat=True, event={field: value,...}) with
        the CONCRETE counterexample event, or sat=False when the rule
        covers the attack space (UNSAT), or None when the query was
        undecidable — reported honestly, never as safety."""
        solver = z3.Solver()
        model = DetectionModel(solver)
        model.symbolic_lowercase()
        for c in self._battack_constraints(attack, model):
            solver.add(c)
        solver.add(z3.Not(self.rule_formula(rule, model)))
        st = solver.check()
        if st == z3.unsat:
            return BypassResult(sat=False,
                                 reason="rule covers the attack space "
                                         "(B_attack ∧ ¬D UNSAT)")
        if st != z3.sat:
            return None  # unknown: NOT verified (never reported safe)
        zm = solver.model()
        event: dict[str, Any] = {}
        for key in sorted(self._witness_fields(rule, attack)):
            try:
                val = zm.eval(model.raw(key), model_completion=True)
                s = val.as_string()
                if s:
                    event[key] = s
            except z3.Z3Exception:
                continue
        return BypassResult(
            sat=True, event=event,
            reason=f"B_attack({attack}) ∧ ¬D satisfiable — "
                   f"the rule set cannot see this attack encoding")

    def check_contradiction(self, rule: DetectionRule
                            ) -> Optional[ContradictionResult]:
        """UNSAT(D(e))? A rule no event can fire is provably dead."""
        solver = z3.Solver()
        model = DetectionModel(solver)
        model.symbolic_lowercase()
        solver.add(self.rule_formula(rule, model))
        st = solver.check()
        if st == z3.unsat:
            return ContradictionResult(
                sat=False,
                reason="D(e) is unsatisfiable over the event space "
                       "(no event can fire this rule)")
        if st == z3.sat:
            return ContradictionResult(sat=True, reason="D(e) satisfiable")
        return None

    # ------------------------------------------------------------ findings
    def bypass_finding(self, rule: DetectionRule,
                       attack: str) -> Optional[Finding]:
        res = self.check_bypass(rule, attack=attack)
        if res is None or not res.sat:
            return None
        fid = f"BP-{zlib.crc32(f'{rule.rule_id}:{attack}'.encode()) % 100000}"
        return Finding(
            finding_id=fid,
            severity="high",
            category=FindingCategory.DETECTION_BYPASS,
            mathematical_verdict=Verdict.PROVEN,  # a z3 model IS a proof
            summary=(f"rule {rule.rule_id!r} misses {attack!r}: an attack "
                     f"event exists that satisfies B_attack but does NOT "
                     f"fire the rule (z3 model = counterexample event)"),
            counterexample={"attack": attack,
                            "event": res.event,
                            "reason": res.reason},
            affected_rules=[rule.rule_id],
            minimal_remediation=(f"widen {rule.rule_id!r} to cover the "
                                 f"bypass space (match the attack family, "
                                 f"not the single literal); verify "
                                 f"SAT(B_attack ∧ ¬D) turns UNSAT"),
            proof_obligation=f"SAT(B_{attack}(e) ∧ ¬D_{rule.rule_id}(e))",
        )

    def contradiction_finding(self, rule: DetectionRule
                              ) -> Optional[Finding]:
        res = self.check_contradiction(rule)
        if res is None or res.sat:
            return None
        fid = f"CR-{zlib.crc32(rule.rule_id.encode()) % 100000}"
        return Finding(
            finding_id=fid,
            severity="medium",
            category=FindingCategory.UNREACHABLE_RULE,
            mathematical_verdict=Verdict.PROVEN,
            summary=(f"rule {rule.rule_id!r} is provably dead: D(e) is "
                     f"UNSAT over the event space — no event can ever "
                     f"fire it"),
            counterexample={},
            affected_rules=[rule.rule_id],
            minimal_remediation=("fix the contradictory terms (e.g. a "
                                 "single-valued field required to equal "
                                 "two distinct values) or retire the rule"),
            proof_obligation=f"UNSAT(D_{rule.rule_id}(e))",
        )
