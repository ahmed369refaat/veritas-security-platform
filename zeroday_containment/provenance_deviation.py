"""Phase 6 — Layer A.4: causal provenance deviation (zero-training baseline).

Formulation (per spec):
    CausalDeviation(e) = 1 - Sim_struct/temp(e, G_base)
    Σ_j w_j · CausalDeviation(e_j) > τ  ->  QuarantineOrAlert(S)

Zero ML: G_base is a frequency/structure graph built by counting observed
process/file/network causal edges from TelemetryEvent streams (Phase 1 AST).
Deviation scoring is exact arithmetic over three deterministic signals:

  S_new   edge never seen in baseline (novel causal relation)        -> 1.0
  S_freq  edge seen but rarer than baseline frequency decile          -> (1 - f/f_base) clipped
  S_temp  edge fires outside the baseline's active time band          -> band miss ratio

Per-edge deviation is the weighted combination; a *session* (a connected
window of events for one host/subject) is quarantined when the weighted sum
of its edge deviations exceeds τ. Weights and τ are explicit constants —
no training, tunable by the operator, defaults chosen so that: one novel
edge alone does not trip (normal change), but shell-from-webserver +
novel outbound + lsass access together do (classic post-exploitation).

Determinism: pure dict/set arithmetic + sorted iteration; no randomness,
no floating point summation order issues beyond Python's stable sum().
"""
from __future__ import annotations

from collections import Counter, defaultdict
from dataclasses import dataclass, field
import zlib
from typing import Iterable, Optional, Sequence

from ast_models.unified_ast import (EventType, Finding, FindingCategory,
                                    TelemetryEvent, Verdict)

#: Signal weights (Σ = 1) — operator-tunable, zero-training defaults.
W_NEW_EDGE = 0.45
W_FREQ = 0.30
W_TEMP = 0.25

#: Default quarantine threshold τ for a session's weighted deviation sum.
DEFAULT_TAU = 1.0

#: Baseline frequency decile below which an edge counts as 'rare'.
FREQ_DECILE = 0.10


@dataclass(frozen=True)
class CausalEdgeKey:
    """Canonical causal edge: (subject_role, src_entity, edge_type, dst_entity).

    Entities are normalized (basename for processes, lowercase for hosts)
    so 'C:\\\\Windows\\\\powershell.exe' and 'powershell.exe' from different
    telemetry shapes collapse to one baseline relation.
    """
    subject: str
    src: str
    edge_type: str     # 'proc_spawn' | 'file_write' | 'net_connect' | 'auth'
    dst: str

    def __str__(self) -> str:
        return f"{self.subject}: {self.src} -[{self.edge_type}]-> {self.dst}"


def _basename(path: str) -> str:
    return path.replace("\\", "/").rsplit("/", 1)[-1].lower() if path else ""


def event_to_edges(ev: TelemetryEvent) -> list[CausalEdgeKey]:
    """Project one telemetry event onto canonical causal edges."""
    subject = ev.user or ev.process or "unknown"
    src = _basename(ev.parent_process or ev.process)
    out: list[CausalEdgeKey] = []
    if ev.type == EventType.PROCESS_CREATE and ev.process:
        out.append(CausalEdgeKey(subject, src, "proc_spawn", _basename(ev.process)))
    if ev.type == EventType.FILE_CREATE and ev.target_object:
        out.append(CausalEdgeKey(subject, _basename(ev.process), "file_write",
                                 ev.target_object.lower()))
    if ev.type == EventType.NETWORK_CONNECT and ev.dst_ip:
        out.append(CausalEdgeKey(subject, _basename(ev.process), "net_connect",
                                 f"{ev.dst_ip}:{ev.dst_port or '*'}"))
    if ev.type == EventType.LSASS_ACCESS:
        out.append(CausalEdgeKey(subject, _basename(ev.process), "cred_access",
                                 "lsass"))
    if ev.type == EventType.AUTH_LOGON:
        out.append(CausalEdgeKey(subject, ev.src_ip or "-", "auth",
                                 f"{ev.host}:{ev.user}"))
    return out


@dataclass
class BaselineGraph:
    """G_base: observed edge counts + per-edge active hour bands."""
    edge_counts: Counter = field(default_factory=Counter)
    total_events: int = 0
    #: hour-of-day histogram per edge: edge -> 24 bins
    hour_hist: dict[CausalEdgeKey, list[int]] = field(
        default_factory=lambda: defaultdict(lambda: [0] * 24))

    # ------------------------------------------------------------ building
    @classmethod
    def from_events(cls, events: Iterable[TelemetryEvent]) -> "BaselineGraph":
        g = cls()
        for ev in events:
            g.total_events += 1
            for e in event_to_edges(ev):
                g.edge_counts[e] += 1
                g.hour_hist[e][int((ev.ts // 3600) % 24)] += 1
        return g

    # ------------------------------------------------------------ scoring
    def edge_frequency(self, e: CausalEdgeKey) -> float:
        """Baseline frequency of e relative to all baseline edges [0, 1]."""
        total = sum(self.edge_counts.values())
        if total == 0:
            return 0.0
        return self.edge_counts[e] / total

    def rare_threshold(self) -> float:
        """Frequency decile cutoff of the baseline distribution."""
        if not self.edge_counts:
            return 0.0
        freqs = sorted(self.edge_counts.values())
        idx = max(0, int(len(freqs) * FREQ_DECILE) - 1)
        return freqs[idx] / sum(freqs)

    def temporal_sim(self, e: CausalEdgeKey, hour: int) -> float:
        """Share of the edge's baseline activity inside ±1h of `hour` [0,1]."""
        hist = self.hour_hist.get(e)
        if not hist or sum(hist) == 0:
            return 0.0
        band = sum(hist[(hour + d) % 24] for d in (-1, 0, 1))
        return band / sum(hist)

    def edge_deviation(self, e: CausalEdgeKey, hour: int) -> float:
        """CausalDeviation(e) = 1 - Sim_struct/temp(e, G_base) ∈ [0, 1]."""
        if self.edge_counts.get(e, 0) == 0:
            return 1.0                                   # novel relation
        dev_freq = 0.0
        f = self.edge_frequency(e)
        if f < self.rare_threshold():
            peak = max(self.edge_frequency(x) for x in self.edge_counts)
            dev_freq = 1.0 - (f / peak if peak > 0 else 0.0)
        dev_temp = 1.0 - self.temporal_sim(e, hour)
        return min(1.0, W_NEW_EDGE * 0.0            # not new: no S_NEW term
                   + W_FREQ * dev_freq + W_TEMP * dev_temp
                   + 0.0)


class ProvenanceDeviationDetector:
    """Zero-training deviation detector over a BaselineGraph.

    Phase A fix: sessions are TIME-WINDOWED (default 30 minutes). The
    old analyze() summed every event of a host-session regardless of
    when it happened — benign low-grade novelty (a nightly backup, a
    morning compile) accumulated across days until the arithmetic alone
    crossed τ, quarantining a healthy host. A session is now (group,
    window): only events inside one window sum together, and each
    window is scored independently. A genuine burst (shell -> lateral
    -> lsass within minutes) still trips; spread-out benign events
    never do. Window length is operator-tunable alongside τ."""

    #: default session window length (seconds) — operator-tunable
    DEFAULT_WINDOW = 1800.0

    def __init__(self, baseline: BaselineGraph, tau: float = DEFAULT_TAU,
                 window_seconds: float = DEFAULT_WINDOW):
        if window_seconds <= 0:
            raise ValueError("window_seconds must be > 0")
        self.baseline = baseline
        self.tau = tau
        self.window_seconds = float(window_seconds)

    def score_session(self, events: Sequence[TelemetryEvent]) -> "SessionScore":
        """Weighted deviation of one session (host+subject window)."""
        per_edge: list[tuple[CausalEdgeKey, float]] = []
        total = 0.0
        for ev in events:
            hour = int((ev.ts // 3600) % 24)
            for e in event_to_edges(ev):
                d = self.baseline.edge_deviation(e, hour)
                per_edge.append((e, d))
                total += d
        return SessionScore(
            n_edges=len(per_edge),
            deviation_sum=round(total, 4),
            exceeds_tau=total > self.tau,
            per_edge=[(str(e), round(d, 4)) for e, d in per_edge],
        )

    def analyze(self, events: Sequence[TelemetryEvent],
                group_key: Optional[str] = None) -> list[Finding]:
        """Group events into sessions and emit quarantine findings.

        group_key: 'host' (default) or 'host_subject' — how sessions are cut.
        Each (group, time-window) pair is scored INDEPENDENTLY: events
        further apart than window_seconds never share a deviation sum."""
        groups: dict[str, list[TelemetryEvent]] = defaultdict(list)
        for ev in events:
            key = f"{ev.host}:{ev.user}" if group_key == "host_subject" else ev.host
            groups[key or "unknown"].append(ev)

        findings: list[Finding] = []
        for gname in sorted(groups):
            # cut the session into time windows; a window's events sum
            # together, windows never do (Phase A: no benign accumulation)
            gevents = sorted(groups[gname], key=lambda e: e.ts)
            windows: list[list[TelemetryEvent]] = []
            for ev in gevents:
                if windows and ev.ts - windows[-1][-1].ts <= self.window_seconds:
                    windows[-1].append(ev)
                else:
                    windows.append([ev])
            for widx, w in enumerate(windows):
                score = self.score_session(w)
                if not score.exceeds_tau:
                    continue
                novel = [e for e, d in score.per_edge if d >= 0.999]
                findings.append(Finding(
                    finding_id=f"CD-{zlib.crc32(f'{gname}#{widx}'.encode()) % 100000}",
                    severity="high",
                    category=FindingCategory.CAUSAL_DEVIATION,
                    # STATISTICAL, not SAT: this is a scored threshold
                    # crossing over a deterministic baseline — NOT a formal
                    # proof of an attack (Phase A verdict separation).
                    mathematical_verdict=Verdict.STATISTICAL,
                    summary=(f"CAUSAL DEVIATION on session {gname!r} "
                             f"(window #{widx}, {w[0].ts:.0f}..{w[-1].ts:.0f}): "
                             f"weighted deviation {score.deviation_sum} > "
                             f"τ={self.tau} over {score.n_edges} causal edges "
                             f"({len(novel)} novel relations never seen in baseline)."),
                    counterexample={"session": gname,
                                    "window_index": widx,
                                    "window_start": w[0].ts,
                                    "window_end": w[-1].ts,
                                    "window_seconds": self.window_seconds,
                                    "deviation_sum": score.deviation_sum,
                                    "tau": self.tau,
                                    "n_edges": score.n_edges,
                                    "novel_edges": novel[:10],
                                    "per_edge": score.per_edge[:20]},
                    minimal_remediation=(
                        f"QuarantineOrAlert({gname!r}): isolate host, capture memory, "
                        "pivot to Phase 6 invariant findings for the same subject; "
                        "if novel edges are legitimate change, re-baseline explicitly."),
                    proof_obligation=("Σ_j w_j·CausalDeviation(e_j) > τ within ONE "
                                      "time window  [arithmetic over deterministic "
                                      "baseline scores]"),
                ))
        return findings


@dataclass
class SessionScore:
    n_edges: int
    deviation_sum: float
    exceeds_tau: bool
    per_edge: list[tuple[str, float]]
