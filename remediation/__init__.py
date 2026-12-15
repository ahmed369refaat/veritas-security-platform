"""Phase 8: closed-loop remediation (synthesis -> apply -> re-verify).

Modules:
  patches       immutable configuration patch types (delete/tighten/insert/
                isolate/tripwire), content-addressed, DENY-insert-only
  synthesizer   deterministic Phase 7 action -> patch mapping with
                coverage proof (fail-loud on unclaimed fixable findings)
  closed_loop   re-runs the SAME SMT/graph engines on patched artifacts;
                proves every baseline finding SAT->UNSAT and rejects any
                bundle that introduces NEW findings (regression safety)
"""
from .patches import (BlockState, DeleteRule, InsertRule, IsolateEdge,
                       Patch, PatchBundle, TightenRule)
from .synthesizer import (ACTION_PATCH_TABLE, RemediationSynthesizer,
                          SynthesisResult)
from .closed_loop import (ClosedLoopResult, ClosedLoopVerifier,
                          ClosureProof, finding_key)

__all__ = [
    "BlockState", "DeleteRule", "InsertRule", "IsolateEdge", "Patch",
    "PatchBundle", "TightenRule",
    "ACTION_PATCH_TABLE", "RemediationSynthesizer", "SynthesisResult",
    "ClosedLoopResult", "ClosedLoopVerifier", "ClosureProof", "finding_key",
]
