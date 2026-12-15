"""Phase B tests — Sigma->z3 translator + detection verification (fail-first).

  B-1  translator equivalence: for a corpus of rules and event MODELS,
       the z3 encoding of D(e) must agree with the production matcher
       on every event the platform can express (the matcher is ground
       truth; the encoding must prove equal, not approximately equal).
  B-2  bypass: SAT(B_attack(e) ∧ ¬D(e)) yields a CONCRETE counterexample
       event — an attack the rule set does not detect. Reported as a
       PROVEN finding with the event, never as a statistical hunch.
  B-3  contradiction: a rule whose selection is unsatisfiable over the
       event space yields UNSAT(D) — a dead rule, provably.
  B-4  B_attack: LSASS dump, encoded PowerShell, LOLBins — each must
       find a bypass against a naive rule set, demonstrating the
       verification has teeth.

Encoding contract (mirrors matcher.py exactly):
  * one z3 String const per AST field an event can carry (the event
    MODEL: 15 fields, aliases resolved the same way).
  * FieldMatch -> BoolExpr over that string; contains/startswith/
    endswith via z3 Contains/PrefixOf/SuffixOf; `re` via the existing
    regex_compiler (fullmatch language); equality case-INSENSITIVE ->
    both sides lowercased via two fresh consts + constraints.
  * value lists -> OR of the per-value constraints (|all -> AND).
  * empty field (None) modeled as "" (empty string) so negated matches
    behave exactly like the matcher's `_field_values` empty handling.
"""
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from ast_models.unified_ast import (EventType, Finding,
                                    FindingCategory, Modifier,
                                    TelemetryEvent, Verdict)
from detection_engine import SigmaMatcher
from detection_engine.sigma_z3_translator import (DetectionModel,
                                                  EventSpaceError,
                                                  SigmaZ3Translator)
from parsers.sigma_parser import SigmaParser


def ev(**kw) -> TelemetryEvent:
    base = dict(event_id="1", type=EventType.PROCESS_CREATE, ts=10.0,
                host="web-01", user="www", process="/bin/sh",
                parent_process="/usr/sbin/php-fpm")
    base.update(kw)
    return TelemetryEvent(**base)


R_SHELL = """
id: r-shell
title: t
logsource: {category: process_creation}
detection:
    sel:
        Image|re: '/bin/(sh|bash)'
    filter_benign:
        User: nginx-monitor
    condition: sel and not filter_benign
"""

R_ORLIST = """
id: r-orlist
title: t
detection:
    sel:
        Image: ['/bin/sh', '/bin/bash']
    condition: sel
"""

R_ORLIST_ALL = """
id: r-orlist-all
title: t
detection:
    sel:
        Image|all: ['/bin/sh', '/bin/bash']
    condition: sel
"""

R_CONTAINS = """
id: r-contains
title: t
detection:
    sel:
        CommandLine|contains: ' -enc '
    condition: sel
"""

R_NEGATED = """
id: r-negated
title: t
detection:
    sel:
        Image|endswith|not: powershell.exe
    condition: sel
"""

R_1OF = """
id: r-1of
title: t
detection:
    sel_a:
        Image: /bin/sh
    sel_b:
        User: root
    condition: 1 of sel_*
"""

R_PREC = """
id: r-prec
title: t
detection:
    sel_a:
        Image: /bin/sh
    sel_b:
        User: root
    sel_c:
        ParentImage|contains: php
    condition: sel_a or sel_b and sel_c
"""


# ---------------------------------------------------------------- B-1
class TestTranslatorEquivalence:
    """The z3 encoding of D(e) must equal the matcher verdict, event by
    event, over a hand-computed corpus."""

    CORPUS = [R_SHELL, R_ORLIST, R_ORLIST_ALL, R_CONTAINS, R_NEGATED,
               R_1OF, R_PREC]

    EVENTS = [
        ev(process="/bin/sh", user="www"),
        ev(process="/bin/bash", user="root"),
        ev(process="/bin/zsh", user="nginx-monitor"),
        ev(process="/usr/bin/powershell.exe", user="root",
           command_line="powershell -enc AAAA"),
        ev(process="/usr/bin/nc", user="www",
           parent_process="/usr/sbin/sshd"),
        ev(process="/bin/sh", user="nginx-monitor"),
        ev(process="/bin/dash", user="root",
           parent_process="/usr/sbin/php-fpm"),
    ]

    def test_translator_agrees_with_matcher_on_corpus(self):
        m = SigmaMatcher(())
        tr = SigmaZ3Translator()
        for rule_text in self.CORPUS:
            rule = SigmaParser().parse_text(rule_text)
            for e in self.EVENTS:
                expected = m.matches(rule, e)
                got = tr.rule_fires(rule, e)
                assert got == expected, (
                    f"{rule.rule_id} disagrees on event "
                    f"process={e.process!r} user={e.user!r}: "
                    f"matcher={expected} z3={got}")

    def test_event_model_roundtrip(self):
        """The z3 event model must round-trip every field the matcher
        can read (same alias table, same case rules)."""
        tr = SigmaZ3Translator()
        import z3
        solver = z3.Solver()
        model = DetectionModel(solver)
        model.concrete(ev(process="/bin/sh", user="www"))
        assert model.get("process") == "/bin/sh"
        assert model.get("user") == "www"
        assert model.get("parent_process") == "/usr/sbin/php-fpm"

    def test_unencodable_re_rejected_loudly(self):
        """A re pattern outside regex_compiler's subset must raise
        EventSpaceError — never a silently-wrong language."""
        rule = SigmaParser().parse_text("""
id: r-badre
title: t
detection:
    sel:
        Image|re: '/bin/(sh){2,3}'
    condition: sel
""")
        with pytest.raises(EventSpaceError):
            SigmaZ3Translator().rule_fires(rule, ev())


# ---------------------------------------------------------------- B-2
class TestBypass:
    def test_bypass_finds_concrete_counterexample(self):
        """A naive rule (Image == 'nc') is bypassed by an attack event
        whose Image is another pivot tool: SAT(B_attack ∧ ¬D) must
        produce the concrete event (e.g. Image=/usr/bin/socat)."""
        naive = SigmaParser().parse_text("""
id: r-nc
title: t
detection:
    sel:
        Image: nc
    condition: sel
""")
        tr = SigmaZ3Translator()
        res = tr.check_bypass(naive, attack="lolbin_pivot")
        assert res is not None and res.sat, "expected a bypass"
        cev = res.event
        assert cev.get("process") not in (None, "", "nc"), (
            f"counterexample not concrete: {cev}")
        # the matcher must confirm the bypass: the produced event does
        # NOT fire the rule (¬D) while carrying a pivot image
        e = ev(**{k: v for k, v in cev.items()
                  if k in ("process", "user", "command_line")})
        assert not SigmaMatcher((naive,)).matches(naive, e)

    def test_no_bypass_when_rule_covers_attack_space(self):
        """If the rule covers every encoding of the attack (broad
        contains over pivot markers), SAT(B_attack ∧ ¬D) is UNSAT —
        reported as None / sat=False, NOT as UNKNOWN."""
        covering = SigmaParser().parse_text("""
id: r-cover
title: t
detection:
    sel:
        Image|contains: [ncat, socat, certutil, bitsadmin, mshta]
    condition: sel
""")
        tr = SigmaZ3Translator()
        res = tr.check_bypass(covering, attack="lolbin_pivot")
        assert res is None or res.sat is False, (
            f"covering rule must have no bypass, got {res}")

    def test_bypass_finding_is_proven_with_counterexample_event(self):
        """The Finding produced for a bypass carries the counterexample
        event and verdict PROVEN (a model is a proof of existence)."""
        naive = SigmaParser().parse_text("""
id: r-nc2
title: t
detection:
    sel:
        Image: nc
    condition: sel
""")
        f = SigmaZ3Translator().bypass_finding(naive, attack="lolbin_pivot")
        assert f is not None
        assert f.mathematical_verdict == Verdict.PROVEN
        assert f.category == FindingCategory.DETECTION_BYPASS
        assert f.counterexample.get("event", {}), "no event in counterexample"


# ---------------------------------------------------------------- B-3
class TestContradiction:
    def test_contradictory_rule_is_unsat(self):
        """Image|all: [sh, bash] over a single-valued field is
        UNSAT: no event can hold both values. Dead rule, PROVEN."""
        dead = SigmaParser().parse_text(R_ORLIST_ALL)
        tr = SigmaZ3Translator()
        res = tr.check_contradiction(dead)
        assert res is not None and not res.sat
        assert res.reason, "contradiction must say WHY"

    def test_live_rule_is_not_contradictory(self):
        live = SigmaParser().parse_text(R_SHELL)
        res = SigmaZ3Translator().check_contradiction(live)
        assert res is None or res.sat

    def test_contradiction_finding_is_proven(self):
        dead = SigmaParser().parse_text(R_ORLIST_ALL)
        f = SigmaZ3Translator().contradiction_finding(dead)
        assert f is not None
        assert f.mathematical_verdict == Verdict.PROVEN
        # the matcher CONFIRMS the rule is dead: it fires on no event
        assert not SigmaMatcher((dead,)).matches(
            dead, ev(process="/bin/sh"))


# ---------------------------------------------------------------- B-4
class TestBAttackCorpus:
    def _bypasses(self, rule_text: str, attack: str):
        rule = SigmaParser().parse_text(rule_text)
        return SigmaZ3Translator().check_bypass(rule, attack=attack)

    def test_lsass_dump_bypass(self):
        """Rule watches process_access on lsass; attack dumps via a
        renamed/compressed tool the rule's literal does not cover."""
        rule = SigmaParser().parse_text("""
id: r-lsass
title: t
logsource: {category: process_access}
detection:
    sel:
        Image: rundll32.exe
        TargetObject: lsass
    condition: sel
""")
        res = SigmaZ3Translator().check_bypass(rule, attack="lsass_dump")
        assert res and res.sat
        assert res.event, "lsass bypass must yield an event"

    def test_encoded_powershell_bypass(self):
        """Rule matches plaintext -enc; B_attack encodes via -e or
        base64 wrapper: the conjunction must be SAT with a concrete
        CommandLine that does NOT contain ' -enc '."""
        rule = SigmaParser().parse_text(R_CONTAINS)
        res = SigmaZ3Translator().check_bypass(rule, attack="ps_encoded")
        assert res and res.sat
        cev = res.event
        assert " -enc " not in str(cev.get("command_line", "")), (
            f"counterexample contains the very marker the rule watches: {cev}")

    def test_lolbin_bypasses(self):
        """Several LOLBin pivots against an equality rule on 'nc'."""
        for attack in ("lolbin_pivot",):
            rule = SigmaParser().parse_text("""
id: r-nc3
title: t
detection:
    sel:
        Image: nc
    condition: sel
""")
            res = SigmaZ3Translator().check_bypass(rule, attack=attack)
            assert res and res.sat, f"{attack} must bypass an Image=='nc' rule"

# ---------------------------------------------------------------- audit
class TestVerdictLabelsAudit:
    """The three proof shapes carry the right separation-of-concerns
    labels (Phase A contract) and the partial-coverage gap is PROVEN
    with a concrete witness — the whole point of Layer B."""

    def test_partial_coverage_bypass_is_proven_with_witness(self):
        """A rule covering SOME LOLBins but not all: the missing one
        (mshta) is a PROVEN bypass with a concrete event — the z3
        model IS the evidence, not a statistical hunch."""
        partial = SigmaParser().parse_text("""
id: r-partial
title: t
detection:
    sel:
        Image|contains: [ncat, socat, certutil]
    condition: sel
""")
        f = SigmaZ3Translator().bypass_finding(partial, attack="lolbin_pivot")
        assert f is not None
        assert f.mathematical_verdict == Verdict.PROVEN
        ev = f.counterexample["event"]
        assert ev.get("process") and "mshta" in ev["process"], (
            f"witness should be the uncovered LOLBin, got {ev}")
        # the matcher CONFIRMS the bypass end-to-end: the witness event
        # does not fire the partial rule
        from ast_models.unified_ast import EventType, TelemetryEvent
        from detection_engine import SigmaMatcher
        witness = TelemetryEvent(event_id="1", type=EventType.PROCESS_CREATE,
                                 ts=10.0, host="wks-01", user="a",
                                 process=ev["process"])
        assert not SigmaMatcher((partial,)).matches(partial, witness)

    def test_full_coverage_has_no_bypass(self):
        """The complete family: no bypass (finding absent — verified
        absence, and B_attack itself stays honest: partial lists are
        the operator's responsibility, surfaced by the test above)."""
        full = SigmaParser().parse_text("""
id: r-full
title: t
detection:
    sel:
        Image|contains: [ncat, socat, certutil, bitsadmin, mshta]
    condition: sel
""")
        f = SigmaZ3Translator().bypass_finding(full, attack="lolbin_pivot")
        assert f is None
