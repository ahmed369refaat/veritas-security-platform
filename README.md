<p align="center">
  <img src="docs/assets/veritas_banner.png" alt="Veritas — Security Verification Platform" width="880"/>
</p>

<h1 align="center">Veritas — Security Verification Platform</h1>

<p align="center">
  <em>Every verdict is proven by an SMT solver (z3) or a deterministic algorithm — never sampled, never guessed.</em>
</p>

<p align="center">
  <a href="https://github.com/ahmed369refaat/veritas-security-platform/actions/workflows/ci.yml"><img src="https://github.com/ahmed369refaat/veritas-security-platform/actions/workflows/ci.yml/badge.svg" alt="CI"/></a>
  <a href="https://github.com/ahmed369refaat/veritas-security-platform/commits/main"><img src="https://img.shields.io/github/last-commit/ahmed369refaat/veritas-security-platform" alt="last commit"/></a>
  <a href="https://github.com/ahmed369refaat/veritas-security-platform"><img src="https://img.shields.io/badge/tests-150%20passed%20%2B%2046%20JS%20parity-brightgreen" alt="tests"/></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-MIT-blue.svg" alt="License: MIT"/></a>
  <a href="https://www.python.org/"><img src="https://img.shields.io/badge/python-3.10%20%7C%203.11%20%7C%203.12-blue" alt="Python versions"/></a>
</p>

---

Veritas is a ten-phase security analysis platform that closes the loop:
**detection (Sigma) → provenance (attack graph) → containment → remediation → re-verification**.
It starts from FortiOS firewall static analysis and ends with a Sigma detection engine that
feeds alerts back into causal provenance graphs, with every conclusion machine-checked.

## Quick start

```bash
git clone https://github.com/ahmed369refaat/veritas-security-platform.git
cd veritas-security-platform
pip install -r requirements.txt

# 1. run the full test suite (150 tests)
python3 -m pytest tests/ -q

# 2. run the interactive browser playground
#    (self-contained engine, works offline)
xdg-open web/index.html      # or just double-click the file

# 3. run the CLI against the bundled sample scene
python3 -m cli_or_api.cli audit tests/data/phase10_cli/rules.yml
```

No network access is required at runtime. The third-party dependencies are
`z3-solver` (SMT proofs), `PyYAML`, `numpy`, `scipy`, `networkx` and `pydantic`.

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
| + | `solver_engine/region_algebra.py` + `deep_verify.py` | **Deep Verifier**: exact rectangular region algebra + four machine-checked capabilities | Deep verification |

### Deep Verifier (solver deepening)

`solver_engine/region_algebra.py` — an **exact rectangular region algebra** over
`(src_ip, dst_ip, proto, dst_port)`: each dimension is a union of half-open
intervals, so every firewall rule is one rectangle and every boolean question
(shadowing, reachability, redundancy) becomes exact interval arithmetic —
O(n log n) per dimension instead of a greedy cartesian box partition.
Rectangle difference `A − B` is computed by the dimension-escape decomposition
(≤ 4 rectangles), the construction that is actually sound — validated by
randomized cross-checking against z3 in the test suite (8 seeds).

`solver_engine/deep_verify.py` — four new machine-checked capabilities:

1. **Redundant-rule proof** — `¬∃x : M_k(x) ∧ Decision₋ₖ(x) ≠ A_k(x)` [z3 UNSAT]:
   removing the rule provably changes no decision (safe deletion, unlike
   shadowing where the rule never fires at all).
2. **AllSAT culprit enumeration** — for a forbidden flow, every rule that serves
   part of it, with exact served regions and witnesses, plus a z3 **completeness
   proof**: with all culprits blocked the flow is UNSAT — nothing else can allow it.
3. **Proven access map** — the full per-box decision table with the first-match
   winner of every box; every ALLOW box is re-proven with a z3 model inside the box.
4. **Live-witness shadow analysis** — exact live measure of every rule
   (how much of it can still fire) and its shadowed share, with a deterministic
   witness packet — pure region arithmetic, no SMT call.
5. **Semantic policy diff** — the exact behavioural delta
   `Δ = {x : Decision_a(x) ≠ Decision_b(x)}` between two policies, on one
   shared cell grid with witnesses per changed region; deleting a
   z3-proven redundant rule yields the machine-checked Δ = ∅, and a
   hole-blocking patch yields Δ confined to exactly the intended flow.
   The Phase 8 closed loop now records this diff as the patch's
   decision-preserving / confined-change proof.
6. **Certified minimal repair** — a three-flag certificate for a repair
   against a forbidden flow F: `closed` (z3 on the patched policy: no
   packet of F is allowed), `confined` (grid: Δ ⊆ F) and `minimal`
   (grid: Δ = R\*, where R\* is the true hole — F's currently-allowed
   packets). The flags come from two independent engines, so their
   agreement is itself cross-validated. Minimality is SEMANTIC: a
   textually broader patch whose extra packets were already denied still
   certifies minimal — what matters is decisions changed, not rule text.
7. **Certified policy compaction** — the minimal behaviour-equivalent
   rule list: greedy bottom-up deletion where every accepted deletion is
   proven Δ = ∅ on the shared cell grid at the moment it is made (and
   the whole-policy equivalence re-proven at the end); every surviving
   rule is proven load-bearing by z3 with a concrete witness packet whose
   decision would flip if it were removed. The lab policy compacts
   10 → 4 rules in ~11 ms. Duplicates are handled honestly: identical
   rules are finitely irreducible individually but jointly reducible, so
   exactly one twin survives — greedy is reported as a fixed point, never
   claimed globally minimal.

```bash
python3 cli_or_api/run_phase2_deep_demo.py   # all seven, one JSON report
```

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
python3 cli_or_api/run_phase8_demo.py    # closed-loop repair → re-verify → green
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
.
├── ast_models/          # unified causal telemetry AST
├── attack_kb/           # MITRE-style attack knowledge base
├── cli_or_api/          # CLI + phase demos
├── decision_optimizer/  # MILP selector, Pareto planner, min-cut interdiction
├── detection_engine/    # Sigma matcher + KB feedback bridge (Phase 10)
├── docs/assets/         # banner image
├── parsers/             # FortiOS / Sigma / telemetry parsers
├── provenance_graph/    # causal replay + completion
├── remediation/         # fix synthesis with proofs
├── solver_engine/       # z3 firewall engine + header space + regex compiler
├── tests/               # 150 pytest cases + fixtures (tests/data/)
├── web/                 # browser playground + JS engine + parity tests
├── LICENSE              # MIT
└── requirements.txt     # z3-solver, PyYAML, numpy, scipy, networkx, pydantic
```

## Testing

```bash
python3 -m pytest tests/ -q          # 142 passed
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
