"""Phase 8 end-to-end demo: closed-loop remediation with machine proofs.

Pipeline (deterministic, single run):
  1. Rebuild the EXACT Phase 2 + Phase 6 baseline scene (lab policy,
     attack graph, incident states) and derive its findings live.
  2. Feed the findings into the synthesizer with the full Phase 7 action
     set; the synthesizer refuses to bundle if any fixable finding is
     unclaimed (fail-loud coverage proof).
  3. Apply the bundle in one transaction; re-run the SAME SMT/graph engines
     on the patched artifacts.
  4. Emit the closure report: every finding SAT -> UNSAT/CONTROLLED with
     the exact reason, plus the regression audit (zero new findings).
  5. Prove the two adversarial lessons as part of the demo output:
     (a) the naive port-tighten of it-tools-allow would introduce a NEW
         SMB violation — the loop rejects it;
     (b) without tripwires the invariant breaches stay open.
"""
import json
import sys
import time
import os
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from parsers.firewall_parser import FirewallParser
from cli_or_api.run_phase6_demo import (build_attack_graph,
                                        build_incident_states)
from ast_models.unified_ast import PortRange
from remediation import (ACTION_PATCH_TABLE, ClosedLoopVerifier,
                          PatchBundle, RemediationSynthesizer, TightenRule)
from remediation.closed_loop import finding_key

DL = Path(os.environ.get("VERITAS_OUT", "reports"))
DL.mkdir(parents=True, exist_ok=True)
DATA = Path(__file__).resolve().parents[1] / "tests" / "data"


def lab_policy():
    text = (DATA / "firewall_test.conf").read_text().replace(
        'edit 2\n        set name "guest-to-core-deny"\n        set srcaddr 172.16.10.0/24\n        set dstaddr 10.0.0.0/8',
        'edit 2\n        set name "guest-to-core-deny"\n        set srcaddr 172.16.10.0/24\n        set dstaddr 10.0.10.0/24')
    return FirewallParser().parse_text(text, device="lab-fw")


def main() -> None:
    t0 = time.perf_counter()
    policy = lab_policy()
    graph = build_attack_graph()
    states = build_incident_states()

    loop = ClosedLoopVerifier(policy, graph, states)
    baseline = (loop.phase2_findings(policy)
                + loop.phase6_findings(policy, graph))
    print(f"baseline: {len(baseline)} SAT findings "
          f"({sum(1 for f in baseline if f.category.value=='POLICY_VIOLATION')} PV, "
          f"{sum(1 for f in baseline if f.category.value=='SHADOWED_RULE')} SR, "
          f"{sum(1 for f in baseline if f.category.value=='BLAST_RADIUS_PATH')} ZB, "
          f"{sum(1 for f in baseline if f.category.value=='INVARIANT_BREACH')} IV)")

    # ---- synthesize with coverage proof ---------------------------------
    synth = RemediationSynthesizer(baseline)
    actions = [a for a in ACTION_PATCH_TABLE if a not in ("a13", "a14")]
    res = synth.synthesize(actions)
    assert not res.residual_fixable, \
        f"unclaimed fixable findings: {sorted(res.residual_fixable)}"
    bundle = synth.bundle(actions)
    print(f"\nsynthesis: {len(res.patches)} patches from {len(actions)} actions "
          f"({len(res.claimed_findings)}/{len(baseline)} findings claimed)")
    for p in bundle.patches:
        kind = type(p).__name__
        target = (getattr(p, "rule_id", None)
                  or f"{getattr(p, 'src', '')}->{getattr(p, 'dst', '')}"
                  or getattr(p, "state_ref", ""))
        print(f"  {kind:12s} {target:22s} {p.rationale[:48]}")

    # ---- closed loop -----------------------------------------------------
    result = loop.run(bundle)
    print(f"\nclosed loop: {len(result.proofs)} proofs, "
          f"regression_safe={result.regression_safe}, "
          f"all_closed={result.all_closed}")
    for pr in sorted(result.proofs, key=lambda p: (p.finding_key[0].value, p.finding_id)):
        print(f"  {pr.before:4s}->{pr.after:10s} {pr.finding_id:26s} {pr.reason[:70]}")
    assert result.all_closed and result.regression_safe

    # ---- adversarial lesson (a): naive port-tighten ----------------------
    bad = PatchBundle(patches=(
        TightenRule(rule_id="FGT-it-tools-allow",
                    new_dst_ports=PortRange(lo=445, hi=445),
                    action_ref="a06-bad",
                    rationale="naive port-tighten of a MySQL allow"),))
    bad_result = loop.run(bad)
    print(f"\n[lesson] naive port-tighten: regression_safe="
          f"{bad_result.regression_safe}, new findings="
          f"{[(f.category.value, f.counterexample.get('dst_port')) for f in bad_result.new_findings]}")
    assert not bad_result.regression_safe and any(
        f.counterexample.get("dst_port") == 445 for f in bad_result.new_findings)

    # ---- adversarial lesson (b): no tripwires -----------------------------
    # fail-loud: bundling without a09/a10/a12 is REFUSED (I2/I3 unclaimed).
    # The honest demonstration: synthesize the partial set and run it —
    # the loop must show I2/I3 still open (no prevention control).
    try:
        RemediationSynthesizer(baseline).bundle(
            [a for a in actions if a not in ("a09", "a10", "a12")])
        raise AssertionError("bundle should have been refused")
    except ValueError as exc:
        print(f"\n[lesson] without tripwire actions: bundle REFUSED — {exc}")
    no_tw = loop.run(PatchBundle(patches=RemediationSynthesizer(baseline).synthesize(
        [a for a in actions if a not in ("a09", "a10", "a12")]).patches))
    still_open = [p for p in no_tw.proofs if not p.closed]
    print(f"[lesson] partial control set: {len(still_open)} findings remain open "
          f"({[p.finding_key[0].value for p in still_open]})")
    assert any(p.finding_key[0].value == "INVARIANT_BREACH" for p in still_open)

    # ---- report -----------------------------------------------------------
    by_key = {finding_key(f): f for f in baseline}
    report = {
        "title": "Closed-Loop Remediation Report (Phase 8)",
        "baseline": {
            "findings_total": len(baseline),
            "by_category": {
                c: sum(1 for f in baseline if f.category.value == c)
                for c in {f.category.value for f in baseline}},
        },
        "patches": [
            {"kind": type(p).__name__, "content_id": p.content_id(),
             "target": (getattr(p, "rule_id", None)
                        or f"{getattr(p, 'src', '')}->{getattr(p, 'dst', '')}"
                        or getattr(p, "state_ref", "")),
             "action_ref": p.action_ref, "rationale": p.rationale}
            for p in bundle.patches],
        "closure_proofs": [
            {"finding_id": pr.finding_id,
             "category": pr.finding_key[0].value,
             "before": pr.before, "after": pr.after,
             "closed": pr.closed, "reason": pr.reason}
            for pr in sorted(result.proofs,
                             key=lambda p: (p.finding_key[0].value, p.finding_id))],
        "regression_audit": {
            "new_findings": [
                {"category": f.category.value, "summary": f.summary,
                 "counterexample": f.counterexample}
                for f in result.new_findings],
            "safe": result.regression_safe,
        },
        "policy_after": {
            "n_rules": len(result.policy_after.rules),
            "rules": [
                {"pos": r.position, "id": r.rule_id, "name": r.name,
                 "action": r.action.value, "src": str(r.src), "dst": str(r.dst)}
                for r in result.policy_after.rules],
        },
        "graph_after": {
            "isolated_edges": [f"{e.src}->{e.dst}" for e in
                               getattr(result, "_graph_after", []) ] if False else None,
        },
        "lessons": {
            "naive_port_tighten": {
                "regression_safe": bad_result.regression_safe,
                "new_findings": [
                    {"category": f.category.value,
                     "dst_port": f.counterexample.get("dst_port")}
                    for f in bad_result.new_findings],
                "verdict": "REJECTED by closed loop (would re-open SMB path)",
            },
            "without_tripwires": {
                "still_open": [p.finding_key[0].value for p in still_open],
                "verdict": "invariant breaches need prevention controls, "
                           "not history rewrites",
            },
        },
        "elapsed_seconds": None,
    }
    report["elapsed_seconds"] = round(time.perf_counter() - t0, 3)

    out = DL / "phase8_closedloop_report.json"
    out.write_text(json.dumps(report, indent=2, ensure_ascii=False))
    print(f"\nreport: {out} ({report['elapsed_seconds']}s)")


if __name__ == "__main__":
    main()
