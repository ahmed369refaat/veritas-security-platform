"""Phase 9 — attack-pattern knowledge base.

Modules:
  kb        frozen ATT&CK-style pattern KB: stages -> EdgeKind shapes,
            detection actions (Phase 4), prevention control classes
  bridge    KB control classes -> concrete Phase 8 patches against a
            live graph (idempotent per pattern-edge-class)
"""
from .kb import (KB, PATTERN_DETECTION_ACTIONS, PATTERN_PREVENTION,
                 AttackKB, AttackPattern)
from .bridge import BridgeResult, KnowledgeBridge

__all__ = ["KB", "PATTERN_DETECTION_ACTIONS", "PATTERN_PREVENTION",
           "AttackKB", "AttackPattern", "BridgeResult", "KnowledgeBridge"]
