"""Phase 10 — detection engine: Sigma rules finally consumed.

Modules:
  matcher     DetectionRule x TelemetryEvent evaluation (full modifier
              semantics, condition-tree eval, dead-rule audit)
  kb_bridge   fired rules -> Phase 9 provenance graphs; KB detection-
              action coverage reconciliation (knowledge-plane gaps)
"""
from .matcher import (RuleQualityFinding, SigmaMatcher,
                      check_rule_reachability)
from .kb_bridge import (AlertProvenance, DetectionToProvenanceBridge,
                        KBCoverageGap, check_kb_detection_coverage,
                        rules_by_eventtype)
from .sigma_z3_translator import (BypassResult, ContradictionResult,
                                  DetectionModel, EventSpaceError,
                                  SigmaZ3Translator)

__all__ = ["RuleQualityFinding", "SigmaMatcher", "check_rule_reachability",
           "AlertProvenance", "DetectionToProvenanceBridge",
           "KBCoverageGap", "check_kb_detection_coverage",
           "rules_by_eventtype",
           "BypassResult", "ContradictionResult", "DetectionModel",
           "EventSpaceError", "SigmaZ3Translator"]
