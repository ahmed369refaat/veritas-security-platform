"""Phase 10 tests: sigma parsing (the historical debt) + evaluation.

Every case is hand-computed. The three-layer structure:
  TestSigmaParsing   — parser: modifiers, filters, condition forms
  TestSigmaMatcher   — evaluation: field access, modifiers, filters,
                       condition trees, batch scan
  TestKBBridge       — reverse bridge: fired events -> replayed graph;
                       KB detection-action coverage; dead-rule audit
"""
import json
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from ast_models.unified_ast import EventType, TelemetryEvent
from cli_or_api.run_phase6_demo import build_incident_events
from parsers.sigma_parser import SigmaParseError, SigmaParser
from attack_kb import AttackKB
from detection_engine import (DetectionToProvenanceBridge, SigmaMatcher,
                              check_kb_detection_coverage,
                              check_rule_reachability)
from zeroday_containment.blast_radius import EdgeKind

T0 = 1_700_000_000.0


def ev(**kw) -> TelemetryEvent:
    base = dict(event_id="1", type=EventType.PROCESS_CREATE, ts=10.0,
                host="web-01", user="www", process="/bin/sh",
                parent_process="/usr/sbin/php-fpm")
    base.update(kw)
    return TelemetryEvent(**base)


SHELL_RULE = """
id: sig-web-shell
title: web server spawns shell
logsource: {category: process_creation}
detection:
    sel:
        Image|re: '/bin/(sh|bash)'
    filter_benign:
        User: nginx-monitor
    condition: sel and not filter_benign
"""


class TestSigmaParsing:
    def test_modifier_and_negate_parse(self):
        r = SigmaParser().parse_text(SHELL_RULE)
        assert r.rule_id == "sig-web-shell"
        assert r.logsource == {"category": "process_creation"}
        # selection: re modifier; filter: plain equality
        sel = r.selections[0].and_terms[0]
        assert sel.field == "Image" and sel.modifier is not None
        assert sel.modifier.value == "re"
        filt = r.filters[0].and_terms[0]
        assert filt.field == "User" and filt.modifier is None
        assert not filt.negate
        assert r.condition == "(sel AND NOT(filter_benign))"

    def test_negated_field_modifier(self):
        doc = """
id: r-neg
title: t
detection:
    sel:
        Image|endswith|not: powershell.exe
    condition: sel
"""
        r = SigmaParser().parse_text(doc)
        t = r.selections[0].and_terms[0]
        assert t.negate is True
        assert t.modifier is not None and t.modifier.value == "endswith"

    def test_unknown_modifier_rejected(self):
        doc = """
id: r-bad
title: t
detection:
    sel:
        Image|xor: foo
    condition: sel
"""
        with pytest.raises(SigmaParseError, match="unsupported modifier"):
            SigmaParser().parse_text(doc)

    def test_unknown_condition_block_rejected(self):
        doc = """
id: r-bad2
title: t
detection:
    sel:
        Image: /bin/sh
    condition: sel and other
"""
        with pytest.raises(SigmaParseError):
            SigmaParser().parse_text(doc)

    def test_selection_list_is_disjunction_of_groups(self):
        # Sigma: a selection block that is a LIST means any-of the groups.
        # The parser emits one Selection per group (multiple selections),
        # and the condition references the name once — an any-of that the
        # matcher must honor via the OR over same-name groups being
        # represented as separate blocks. Here: two groups in `sel`,
        # condition 'sel' — parse emits 2 selections, 0 filters.
        doc = """
id: r-list
title: t
detection:
    sel:
        - Image: /bin/sh
        - Image: /bin/bash
    condition: sel
"""
        r = SigmaParser().parse_text(doc)
        assert len(r.selections) == 2
        assert len(r.filters) == 0


class TestSigmaMatcher:
    def test_re_modifier_fullmatch_semantics(self):
        r = SigmaParser().parse_text(SHELL_RULE)
        m = SigmaMatcher((r,))
        # fullmatch: '/bin/sh' hits, '/usr/bin/shell' does NOT
        assert m.matches(r, ev(process="/bin/sh"))
        assert m.matches(r, ev(process="/bin/bash"))
        assert not m.matches(r, ev(process="/usr/bin/shell"))
        assert not m.matches(r, ev(process="/bin/sh-legacy"))

    def test_contains_startswith_endswith(self):
        doc = """
id: r-mods
title: t
detection:
    sel_a:
        CommandLine|contains: whoami
    condition: sel_a
"""
        r = SigmaParser().parse_text(doc)
        m = SigmaMatcher((r,))
        assert m.matches(r, ev(command_line="/bin/sh -c whoami"))
        assert not m.matches(r, ev(command_line="/bin/sh -c id"))
        doc2 = """
id: r-mods2
title: t
detection:
    sel:
        Image|startswith: /usr/sbin/
    condition: sel
"""
        r2 = SigmaParser().parse_text(doc2)
        assert m.matches(r2, ev(process="/usr/sbin/php-fpm"))
        assert not m.matches(r2, ev(process="/bin/php-fpm"))

    def test_filter_excludes_but_keeps_hit(self):
        r = SigmaParser().parse_text(SHELL_RULE)
        m = SigmaMatcher((r,))
        assert m.matches(r, ev(user="www"))                    # fires
        assert not m.matches(r, ev(user="nginx-monitor"))      # filtered

    def test_sysmon_field_alias_access(self):
        # rules use Sysmon names (Image/ParentImage/User); events hold
        # normalized AST fields (process/parent_process/user)
        doc = """
id: r-alias
title: t
detection:
    sel:
        Image: /bin/sh
        ParentImage|contains: php
    condition: sel
"""
        r = SigmaParser().parse_text(doc)
        m = SigmaMatcher((r,))
        assert m.matches(r, ev(process="/bin/sh",
                                parent_process="/usr/sbin/php-fpm"))
        assert not m.matches(r, ev(process="/bin/sh",
                                    parent_process="/usr/sbin/sshd"))

    def test_unknown_field_term_is_false(self):
        doc = """
id: r-unknown
title: t
detection:
    sel:
        TotallyNotAField: x
    condition: sel
"""
        r = SigmaParser().parse_text(doc)
        m = SigmaMatcher((r,))
        assert not m.matches(r, ev())

    def test_case_insensitive_equality(self):
        doc = """
id: r-case
title: t
detection:
    sel:
        Image: /BIN/SH
    condition: sel
"""
        r = SigmaParser().parse_text(doc)
        assert SigmaMatcher((r,)).matches(r, ev(process="/bin/sh"))

    def test_scan_over_incident_stream(self):
        # the Phase 6 incident: sh spawn + nc spawn + mysql connect +
        # lsass access. Shell rule fires ONLY on the sh spawn.
        r = SigmaParser().parse_text(SHELL_RULE)
        m = SigmaMatcher((r,))
        scan = m.scan(build_incident_events(T0))
        hits = scan["sig-web-shell"]
        assert len(hits) == 1
        assert hits[0].process == "/bin/sh"

    def test_empty_field_blocks_rule_but_negated_holds(self):
        doc = """
id: r-neg2
title: t
detection:
    sel:
        CommandLine|contains|not: whoami
    condition: sel
"""
        r = SigmaParser().parse_text(doc)
        m = SigmaMatcher((r,))
        # no command_line set: negated contains holds vacuously (field
        # exists on the AST, event leaves it empty)
        assert m.matches(r, ev())
        assert m.matches(r, ev(command_line="/bin/sh -c id"))
        assert not m.matches(r, ev(command_line="/bin/sh -c whoami"))


class TestKBBridge:
    def test_fired_events_replay_to_causal_graph(self):
        r = SigmaParser().parse_text(SHELL_RULE)
        m = SigmaMatcher((r,))
        bridge = DetectionToProvenanceBridge(m)
        aps = bridge.trace((r,), build_incident_events(T0))
        ap = aps[0]
        assert ap.rule_id == "sig-web-shell"
        assert len(ap.events) == 1
        # replayed: web-01 host node + sh process node + spawn edges
        assert ap.completed is not None
        ids = {n.node_id for n in ap.completed.nodes}
        assert "web-01" in ids and "sh[666]@web-01" in ids

    def test_rule_without_hits_has_no_graph(self):
        r = SigmaParser().parse_text(SHELL_RULE)
        m = SigmaMatcher((r,))
        bridge = DetectionToProvenanceBridge(m)
        aps = bridge.trace((r,), [ev(process="/usr/bin/ls")])
        assert aps[0].events == () and aps[0].graph is None

    def test_kb_coverage_gap_detected(self):
        # rules watching process_creation only: every KB action that
        # surfaces on net_connect/cred_access/auth/file_write is a gap
        rules = (SigmaParser().parse_text(SHELL_RULE),)
        gaps = check_kb_detection_coverage(rules)
        gap_actions = {(g.pattern_id, g.action) for g in gaps}
        # AP-05 promises cred_access; no process_access rule -> gap
        assert ("AP-05", "cred_access") in gap_actions
        # AP-06 promises net_connect; no network_connection rule -> gap
        assert ("AP-06", "net_connect") in gap_actions

    def test_kb_coverage_closes_with_routing(self):
        rules_text = """
id: sig-shell
title: t
logsource: {category: process_creation}
detection:
    sel:
        Image|re: '/bin/(sh|bash)'
    condition: sel
---
id: sig-net
title: t
logsource: {category: network_connection}
detection:
    sel:
        DestinationPort: 3306
    condition: sel
---
id: sig-lsass
title: t
logsource: {category: process_access}
detection:
    sel:
        TargetObject: lsass
    condition: sel
---
id: sig-auth
title: t
logsource: {category: authentication}
detection:
    sel:
        EventID: '4625'
    condition: sel
---
id: sig-file
title: t
logsource: {category: file_event}
detection:
    sel:
        TargetObject|endswith: .exe
    condition: sel
"""
        rules = tuple(SigmaParser().parse_text(t)
                      for t in rules_text.strip().split("---"))
        gaps = check_kb_detection_coverage(rules)
        assert gaps == []

    def test_dead_rule_audit(self):
        doc = """
id: sig-dead
title: t
logsource: {category: proxy}
detection:
    sel:
        DestinationHostname|endswith: .evil.com
    condition: sel
"""
        dead = SigmaParser().parse_text(doc)
        alive = SigmaParser().parse_text(SHELL_RULE)
        findings = check_rule_reachability((alive, dead))
        assert [f.rule_id for f in findings] == ["sig-dead"]
        assert "proxy" in findings[0].reason


class TestAnyOfListBlocks:
    """Phase 10.1: list-valued selection blocks are Sigma ANY-OF —
    one name, many groups, held if ANY group holds. Previously the
    matcher treated each group as an independent AND-ed block (wrong
    semantics: a 2-group list under condition 'sel' could never fire
    unless BOTH groups matched the same event)."""

    LIST_RULE = """
id: r-list
title: t
detection:
    sel:
        - Image: /bin/sh
        - Image: /bin/bash
    condition: sel
"""

    def test_list_block_fires_on_either_group(self):
        r = SigmaParser().parse_text(self.LIST_RULE)
        m = SigmaMatcher((r,))
        # parser emits 2 groups under ONE name
        names = m.block_names(r)
        assert list(names) == ["sel"] and len(names["sel"]) == 2
        assert m.matches(r, ev(process="/bin/sh"))
        assert m.matches(r, ev(process="/bin/bash"))
        assert not m.matches(r, ev(process="/bin/dash"))

    def test_list_group_is_conjunction_inside(self):
        doc = """
id: r-list2
title: t
detection:
    sel:
        - Image: /bin/sh
          ParentImage|contains: php
        - Image: /bin/bash
    condition: sel
"""
        r = SigmaParser().parse_text(doc)
        m = SigmaMatcher((r,))
        # group 1 = sh AND php-parent; group 2 = bash alone
        assert m.matches(r, ev(process="/bin/sh",
                                parent_process="/usr/sbin/php-fpm"))
        assert not m.matches(r, ev(process="/bin/sh",
                                    parent_process="/usr/sbin/sshd"))
        assert m.matches(r, ev(process="/bin/bash",
                                parent_process="/usr/sbin/sshd"))

    def test_block_names_table_emitted_by_parser(self):
        r = SigmaParser().parse_text(SHELL_RULE)
        # (name, is_filter, group_count) in YAML order
        assert r.block_names == (("sel", False, 1),
                                 ("filter_benign", True, 1))

    def test_legacy_rule_without_block_names_falls_back(self):
        r = SigmaParser().parse_text(SHELL_RULE)
        # simulate a pre-Phase-10 rule: strip the table
        legacy = r.model_copy(update={"block_names": ()})
        m = SigmaMatcher((legacy,))
        assert sorted(m.block_names(legacy)) == ["filter_benign", "sel"]
        # same verdicts as the named path
        assert m.matches(legacy, ev(user="www"))
        assert not m.matches(legacy, ev(user="nginx-monitor"))


class TestCLI:
    """Phase 10 CLI: scan/audit/trace over real files, JSON out,
    exit codes 0/1/2 (clean / findings / usage)."""

    def _write_inputs(self, tmp_path, events):
        rules = tmp_path / "rules.yml"
        rules.write_text(SHELL_RULE.strip() + "\n", encoding="utf-8")
        evf = tmp_path / "events.jsonl"
        evf.write_text(
            "\n".join(json.dumps(e.model_dump(exclude_none=True))
                      for e in events) + "\n", encoding="utf-8")
        return rules, evf

    def test_scan_clean_exit0(self, tmp_path):
        import json as _json
        from cli_or_api.cli import main
        rules, evf = self._write_inputs(
            tmp_path, [ev(process="/usr/bin/ls")])
        out = tmp_path / "scan.json"
        rc = main(["scan", str(rules), str(evf), "--out", str(out)])
        assert rc == 0
        d = _json.loads(out.read_text())
        assert d["fired"] == {} and d["silent"] == ["sig-web-shell"]

    def test_scan_hit_exit1(self, tmp_path):
        import json as _json
        from cli_or_api.cli import main
        rules, evf = self._write_inputs(tmp_path, [ev(process="/bin/sh")])
        rc = main(["scan", str(rules), str(evf)])
        assert rc == 1

    def test_audit_reports_and_exit1(self, tmp_path):
        import json as _json
        from cli_or_api.cli import main
        rules, evf = self._write_inputs(tmp_path, [ev()])
        out = tmp_path / "audit.json"
        rc = main(["audit", str(rules), "--out", str(out)])
        assert rc == 1          # KB coverage gaps exist (no net/lsass rules)
        d = _json.loads(out.read_text())
        assert any(g["pattern_id"] == "AP-06" and g["action"] == "net_connect"
                   for g in d["kb_coverage_gaps"])

    def test_bad_rule_file_exit2(self, tmp_path):
        from cli_or_api.cli import main
        bad = tmp_path / "bad.yml"
        bad.write_text("id: x\ntitle: t\ndetection:\n    sel:\n"
                       "        Image|zzz: q\n    condition: sel\n")
        rc = main(["audit", str(bad)])
        assert rc == 2

    def test_trace_union_graph(self, tmp_path):
        import json as _json
        from cli_or_api.cli import main
        rules, evf = self._write_inputs(tmp_path, [ev(process="/bin/sh")])
        out = tmp_path / "trace.json"
        rc = main(["trace", str(rules), str(evf), "--union",
                   "--out", str(out)])
        assert rc == 1
        d = _json.loads(out.read_text())
        assert d["alerts"][0]["rule_id"] == "sig-web-shell"
        assert d["union_graph"]["nodes"] >= 3
