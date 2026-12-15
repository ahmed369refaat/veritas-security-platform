"""Phase 9 — provenance graph reconstruction & completion.

Modules:
  replay    TelemetryEvent stream -> AttackGraph (ts-ordered, causal,
            never fabricates unobserved parents)
  complete  conservative completion: segments by naming convention,
            service nodes behind lateral ports, critical-asset edges
"""
from .replay import ProvenanceReplayer
from .complete import (GraphCompleter, HOST_ALIASES, SEGMENT_BY_PREFIX,
                        SERVICE_PORTS)

__all__ = ["ProvenanceReplayer", "GraphCompleter", "HOST_ALIASES",
           "SEGMENT_BY_PREFIX", "SERVICE_PORTS"]
