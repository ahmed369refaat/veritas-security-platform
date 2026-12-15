[![CI](https://github.com/USER/veritas-security-platform/actions/workflows/ci.yml/badge.svg)](../../actions)
[![Tests](https://img.shields.io/badge/tests-115%20passed-brightgreen)]()
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)

# Veritas — Security Verification Platform

**Every verdict is proven by an SMT solver (z3) or a deterministic algorithm — never sampled, never guessed.**

Veritas is a ten-phase security analysis platform that closes the loop:
**detection (Sigma) → provenance (attack graph) → containment → remediation → re-verification**.
It starts from FortiOS firewall static analysis and ends with a Sigma detection engine that
feeds alerts back into causal provenance graphs, with every conclusion machine-checked.

**README available in: [English](README.md) · [العربية](README.ar.md)**

---

## ما هذه المنصة؟ (Arabic quick intro)

منصة تحقق أمني من عشر مراحل: من تحليل سياسات جدار الحماية (FortiOS) إلى محرك كشف
سيجما يربط التنبيهات بمخططات الهجوم السببية. كل حُكم يُثبَت بحلّال SMT (z3) أو
خوارزمية حتمية — لا تقديرات ولا تخمين. التفاصيل الكاملة في
[README.ar.md](README.ar.md).

---

## Quick start

```bash
git clone https://github.com/USER/veritas-security-platform.git
cd veritas-security-platform
pip install -r requirements.txt

# 1. run the full test suite (115 tests)
python3 -m pytest tests/ -q

# 2. run the interactive browser playground
#    (self-contained engine, works offline)
xdg-open web/index.html      # or just double-click the file

# 3. run the CLI against the bundled sample scene
python3 -m cli_or_api.cli audit tests/data/phase10_cli/rules.yml
```

No network access is required at runtime. The only third-party dependencies are
`z3-solver` (SMT proofs) and `PyYAML` (Sigma rule parsing).

---

## The ten phases

| Phase | Package | Capability | Loop role |
|---|---|---|---|
| 1 | `parsers/` | FortiOS firewall / Sigma rules / telemetry parsers → unified AST | Input |
| 2 | `solver_engine/` | Firewall policy formal verification: shadow rules, policy violations (z3) | Verification |
| 3 | `solver_engine/regex_compiler.py` | Regex subset → z3 regex language compiler (fullmatch contract) | Verification base |
| 4 | `ast_models/` | Causal telemetry AST (pid/ppid/logonid/host/ts causal keys) | Data |
| 5 | `remediation/` | Fix synthesis: shadow-rule deletion, policy patches with proofs | Repair |
| 6 | `zeroday_containment/` | Zero-day containment: blast radius, invariant guards (I1/I2/I3), process isolation | Containment |
| 7 | `decision_optimizer/` | Repair decision optimization: minimal-change set (MILP / Pareto / min-cut) | Repair loop |
| 8 | `cli_or_api/run_phase8_demo.py` | Closed-loop: plan-driven repair → re-verify → all green | Plan loop |
| 9 | `provenance_graph/` + `attack_kb/` | Causal graph replay/completion + MITRE-style attack KB | Knowledge loop |
| 10 | `detection_engine/` | **Sigma rule evaluation engine** + alert→provenance feedback bridge | Detection loop |

### Phase 10 detection engine

`detection_engine/matcher.py` — rule × event evaluation:

- Full modifier semantics: equality (case-insensitive), `contains/startswith/endswith`,
  `re` (fullmatch, consistent with the regex_compiler contract), `negate` inversion
- Any-of list blocks: multiple same-name groups → one hit holds the selection
- Block-name fidelity: the parser records `(block-name, is_filter, group-count)` into the AST;
  the matcher never guesses
- Fail-closed: a condition referencing an unparsable block → no fire
  (prefer false negatives over false positives)
- Dead-rule audit: logsource with no ingestible event type → `UNREACHABLE_RULE`

`detection_engine/kb_bridge.py` — the feedback bridge:

- Alert-hit events → Phase 9 replay → causal graph (each alert carries its blast-radius analysis)
- KB coverage reconciliation: every detection action the KB promises must be watchable by
  some rule's logsource (running it catches real gaps: AP-03/AP-08 `file_write` uncovered)

## CLI

```bash
# evaluate rules × events (JSONL), report hits + silent rules
python3 -m cli_or_api.cli scan   <rules.yml> <events.jsonl> [--out FILE]

# rule health: dead rules + KB coverage gaps
python3 -m cli_or_api.cli audit  <rules.yml> [--out FILE]

# full trace: alerts → causal graphs → union graph → containment verdict
python3 -m cli_or_api.cli trace  <rules.yml> <events.jsonl> [--union] [--out FILE]
```

Exit codes: `0` = clean, `1` = findings need attention (by design), `2` = input error.
Output is JSON on stdout (or `--out`) with a human summary.

## Demos (one per milestone phase)

```bash
# each writes a JSON report to $VERITAS_OUT (default: ./reports)
export VERITAS_OUT=./reports
python3 cli_or_api/run_phase2_demo.py    # firewall verification: 7 findings
python3 cli_or_api/run_phase6_demo.py    # zero-day containment + invariant breaches
python3 cli_or_api/run_phase7_demo.py    # decision optimizer (consumes 2+6 reports)
python3 cli_or_api/run_phase8_demo.py   # closed-loop repair → re-verify → green
python3 cli_or_api/run_phase9_demo.py    # provenance replay + KB completion
python3 cli_or_api/run_phase10_demo.py   # detection engine demo scene
```

## Interactive playground (browser)

`web/index.html` — an orbital-HUD themed playground that runs the **ported engine
entirely in your browser** (`web/veritas_engine.js`): edit Sigma rules and telemetry
in the two panes, then SCAN / AUDIT / TRACE with the same semantics as the Python core.
The port is checked by 46 parity tests (`node web/test_engine.js`) against the actual
Python outputs.

## Project layout

```
security_platform/
├── ast_models/          # unified causal telemetry AST
├── attack_kb/          # MITRE-style attack knowledge base
├── cli_or_api/          # CLI + phase demos
├── decision_optimizer/  # MILP selector, Pareto planner, min-cut interdiction
├── detection_engine/    # Sigma matcher + KB feedback bridge (Phase 10)
├── parsers/             # FortIOS / Sigma / telemetry parsers
├── provenance_graph/    # causal replay + completion
├── remediation/         # fix synthesis with proofs
├── solver_engine/       # z3 firewall engine + header space + regex compiler
├── zeroday_containment/ # blast radius + invariant guard + provenance deviation
├── tests/               # 115 pytest cases + fixtures (tests/data/)
└── web/                 # browser playground + JS engine + parity tests
```

## Testing

```bash
python3 -m pytest tests/ -q          # 115 passed
node web/test_engine.js              # 46 passed, 0 failed
```

The JS parity suite compares the browser engine against real Python CLI outputs
bundled in `tests/data/phase10_cli/`, so the two implementations cannot drift silently.

## Determinism

Finding IDs are stable (CRC32 over normalized content): the same input always yields
the same verdict and the same finding IDs — reproducible by construction, which is what
makes the closed loop (Phase 8) verifiable rather than flaky.

## License

MIT — see [LICENSE](LICENSE).
