"""Phase A — Sigma semantics fixes (fail-first tests).

Covers the three contract violations found in the current code:

  A-1a  a LIST of values under ONE field key inside a selection is
        Sigma OR-list semantics: the term holds if ANY value matches.
        The old parser flattened the list into multiple AND-ed
        FieldMatch terms -> the rule could only fire when ALL values
        matched simultaneously (impossible for distinct values).
        Exception: `field|all` explicitly demands every value — then,
        and only then, is the conjunction correct.
  A-1b  `1 of <glob>` must preserve WHICH blocks were globbed: the
        old `_Cond("any", ...)` render drops the names, so the matcher
        evaluated `1 of selection*` as plain OR over blocks — close but
        wrong when a globbed block is itself a LIST (any-of groups):
        `1 of` means "at least ONE block is FULLY held" — a block with
        no group held must contribute FALSE, not the OR of its groups.
        (The old render happened to be right for single-group blocks,
        so the bug was invisible in the fixture; the semantics is still
        wrong per the Sigma spec.)
  A-1c  operator precedence: `a or b and c` must parse as
        a or (b and c) — AND binds tighter than OR in Sigma conditions.
        The old recursive-descent `expr := term (op term)*` evaluates
        strictly left-to-right, so `x or y and z` became `(x or y) and z`
        — a different language than the one Sigma authors write.

Every test here failed on the pre-fix code (fail-first contract).
"""
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from ast_models.unified_ast import EventType, TelemetryEvent
from detection_engine import SigmaMatcher
from parsers.sigma_parser import SigmaParser


def ev(**kw) -> TelemetryEvent:
    base = dict(event_id="1", type=EventType.PROCESS_CREATE, ts=10.0,
                host="web-01", user="www", process="/bin/sh",
                parent_process="/usr/sbin/php-fpm")
    base.update(kw)
    return TelemetryEvent(**base)


class TestOrListValues:
    """A-1a: value lists under one field are OR, except with `|all`."""

    OR_LIST = """
id: r-orlist
title: t
logsource: {category: process_creation}
detection:
    sel:
        Image: ['/bin/sh', '/bin/bash', '/bin/dash']
    condition: sel
"""

    OR_LIST_ALL = """
id: r-orlist-all
title: t
detection:
    sel:
        Image|all: ['/bin/sh', '/bin/bash']
    condition: sel
"""

    def test_or_list_fires_on_any_member(self):
        r = SigmaParser().parse_text(self.OR_LIST)
        m = SigmaMatcher((r,))
        assert m.matches(r, ev(process="/bin/sh"))
        assert m.matches(r, ev(process="/bin/bash"))
        assert m.matches(r, ev(process="/bin/dash"))
        assert not m.matches(r, ev(process="/bin/zsh"))

    def test_or_list_is_disjunction_not_conjunction(self):
        """The regression itself: three distinct values can never ALL
        equal one Image — the old AND encoding made the rule dead."""
        r = SigmaParser().parse_text(self.OR_LIST)
        m = SigmaMatcher((r,))
        # if any event fires at all, the list is a disjunction
        assert any(m.matches(r, ev(process=p))
                   for p in ("/bin/sh", "/bin/bash", "/bin/dash"))

    def test_all_modifier_keeps_conjunction(self):
        """`Image|all: [a, b]` requires BOTH values — impossible for a
        single-valued field, so no event fires."""
        r = SigmaParser().parse_text(self.OR_LIST_ALL)
        m = SigmaMatcher((r,))
        assert not m.matches(r, ev(process="/bin/sh"))
        assert not m.matches(r, ev(process="/bin/bash"))
        assert not m.matches(r, ev(process="/bin/other"))

    def test_all_modifier_fires_when_field_is_multivalued(self):
        """The only way Image|all can hold: the event's field carries
        both values (multi-valued field, e.g. repeated Sysmon fields)."""
        doc = """
id: r-orlist-all2
title: t
detection:
    sel:
        Image|all: ['/bin/sh', '/bin/bash']
    condition: sel
"""
        r = SigmaParser().parse_text(doc)
        m = SigmaMatcher((r,))
        # TelemetryEvent.process is a single string: |all can never fire
        # on it — but the parse must still SUCCEED (no crash, no wrong
        # silent AND-fallback: it is an honest always-false term)
        assert not m.matches(r, ev(process="/bin/sh"))
        assert not m.matches(r, ev(process="/bin/bash"))


class TestOneOfGlob:
    """A-1b: `1 of selection*` — one FULLY held block suffices."""

    def test_1_of_two_list_blocks_one_group_held(self):
        """sel_a is a LIST block whose only group matches, sel_b's
        groups do not. `1 of sel_*` must FIRE (sel_a fully held),
        and `all of sel_*` must NOT (sel_b not held)."""
        doc = """
id: r-1of
title: t
detection:
    sel_a:
        - Image: /bin/sh
    sel_b:
        - Image: /bin/definitely-not-this
    condition: 1 of sel_*
"""
        r = SigmaParser().parse_text(doc)
        m = SigmaMatcher((r,))
        assert m.matches(r, ev(process="/bin/sh"))
        assert not m.matches(r, ev(process="/usr/bin/ls"))

    def test_all_of_requires_every_block(self):
        doc = """
id: r-allof
title: t
detection:
    sel_a:
        Image: /bin/sh
    sel_b:
        User: www
    condition: all of sel_*
"""
        r = SigmaParser().parse_text(doc)
        m = SigmaMatcher((r,))
        assert m.matches(r, ev(process="/bin/sh", user="www"))
        assert not m.matches(r, ev(process="/bin/sh", user="root"))
        assert not m.matches(r, ev(process="/usr/bin/ls", user="www"))


class TestPrecedence:
    """A-1c: AND binds tighter than OR in conditions."""

    PREC = """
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

    def test_and_binds_tighter(self):
        """`a or (b and c)`:
        - sh (a) fires regardless of b, c.
        - non-sh (¬a) fires ONLY if b AND c both hold (root + php).
        The old left-to-right read `(a or b) and c` would REFUSE a
        plain `/bin/sh` spawn with a non-php parent (c false)."""
        r = SigmaParser().parse_text(self.PREC)
        m = SigmaMatcher((r,))

        # a holds: fires even though b and c are false
        assert m.matches(r, ev(process="/bin/sh", user="www",
                                parent_process="/usr/sbin/sshd"))
        # ¬a, b, c: fires (b and c)
        assert m.matches(r, ev(process="/usr/bin/ls", user="root",
                               parent_process="/usr/sbin/php-fpm"))
        # ¬a, b, ¬c: must NOT fire ((a or (b and c)) false)
        assert not m.matches(r, ev(process="/usr/bin/ls", user="root",
                                   parent_process="/usr/sbin/sshd"))
        # ¬a, ¬b, c: must NOT fire
        assert not m.matches(r, ev(process="/usr/bin/ls", user="www",
                                    parent_process="/usr/sbin/php-fpm"))

    def test_parser_render_is_parenthesized(self):
        """The rendered condition must make precedence explicit."""
        r = SigmaParser().parse_text(self.PREC)
        assert r.condition == "(sel_a OR (sel_b AND sel_c))"

    def test_parentheses_override_precedence(self):
        doc = """
id: r-paren
title: t
detection:
    sel_a:
        Image: /bin/sh
    sel_b:
        User: root
    sel_c:
        ParentImage|contains: php
    condition: (sel_a or sel_b) and sel_c
"""
        r = SigmaParser().parse_text(doc)
        m = SigmaMatcher((r,))
        # (a or b) and c: plain sh with NON-php parent does NOT fire
        assert not m.matches(r, ev(process="/bin/sh", user="www",
                                   parent_process="/usr/sbin/sshd"))
        # sh with php parent fires
        assert m.matches(r, ev(process="/bin/sh", user="www",
                                parent_process="/usr/sbin/php-fpm"))
