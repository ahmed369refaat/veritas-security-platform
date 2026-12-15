"""Phase A — CausalDeviation temporal window (fail-first tests).

  A-4  analyze() groups a session's events by host with NO time bound:
       every event ever observed on that host feeds ONE deviation sum.
       Benign low-grade deviation (a rare-but-legitimate backup job at
       03:00, a compiler spawning odd children at 09:00...) ACCUMULATES
       across days until the sum crosses τ — a false quarantine whose
       trigger is arithmetic, not behavior.

       The fix: sessions are cut into time windows (default 30 min):
       only events inside one window sum together, and each window is
       scored independently. Two days of mild novelty must never reach
       τ through sheer count; a genuine burst (shell -> lateral -> lsass
       in minutes) still must.
"""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from ast_models.unified_ast import EventType, TelemetryEvent
from zeroday_containment.provenance_deviation import (
    BaselineGraph, ProvenanceDeviationDetector, DEFAULT_TAU,
)

H = 3600.0
T0 = 1_700_000_000.0


def ev(ts: float, **kw) -> TelemetryEvent:
    base = dict(event_id="1", type=EventType.PROCESS_CREATE, ts=ts,
                host="web-01", user="www", process="/bin/sh",
                parent_process="/usr/sbin/php-fpm")
    base.update(kw)
    return TelemetryEvent(**base)


class TestTemporalWindow:
    def test_benign_rare_edges_do_not_accumulate_across_days(self):
        """One novel-but-benign edge per day, 20 days apart windows:
        no single window's sum reaches τ -> NO finding. The old code
        summed all 20 into one session -> crossed τ -> false alert."""
        events = [ev(T0 + i * 24 * H, process="/opt/backup-agent",
                     parent_process="/usr/sbin/cron")
                  for i in range(20)]
        baseline = BaselineGraph.from_events([])   # empty: all novel
        det = ProvenanceDeviationDetector(baseline)
        findings = det.analyze(events)
        assert findings == [], (
            f"benign events accumulated across days into a quarantine: "
            f"{[f.summary for f in findings][:1]}")

    def test_attack_burst_inside_one_window_still_fires(self):
        """The classic post-exploitation burst within minutes must STILL
        trip (window does not weaken real detection): novel shell spawn,
        novel outbound, novel lsass access in 10 minutes."""
        burst = [
            ev(T0, process="/bin/sh", parent_process="/usr/sbin/php-fpm"),
            ev(T0 + 60, type=EventType.NETWORK_CONNECT, process="nc",
               dst_ip="10.0.20.7", dst_port=3306),
            ev(T0 + 300, type=EventType.LSASS_ACCESS, process="nc",
               target_object="lsass"),
        ]
        baseline = BaselineGraph.from_events([])   # all novel
        det = ProvenanceDeviationDetector(baseline)
        findings = det.analyze(burst)
        assert findings, "the attack burst must still fire"

    def test_each_window_scored_independently(self):
        """Two FAR-APART bursts on one host are TWO windows: each is
        scored on its own, and neither borrows the other's deviation."""
        far = [ev(T0), ev(T0 + 400 * 24 * H)]   # 400 days apart
        baseline = BaselineGraph.from_events([])
        det = ProvenanceDeviationDetector(baseline)
        # one novel edge per window: 1.0 < τ=1.0? equal is not exceed —
        # no finding either way; what matters is no cross-window SUM
        findings = det.analyze(far)
        assert findings == []

    def test_window_parameter_is_operator_tunable(self):
        """The window length is explicit and operator-settable (τ
        already is); a tiny window splits even the attack burst."""
        burst = [
            ev(T0, process="/bin/sh"),
            ev(T0 + 60, type=EventType.NETWORK_CONNECT, process="nc",
               dst_ip="10.0.20.7", dst_port=3306),
        ]
        baseline = BaselineGraph.from_events([])
        det = ProvenanceDeviationDetector(baseline, window_seconds=30)
        # 60s apart > 30s window: two windows, one novel edge each
        findings = det.analyze(burst)
        assert findings == []

    def test_session_grouping_survives_windowing(self):
        """Windowing composes with group_key='host_subject': sessions
        are per (host,user) AND windowed."""
        mixed = [ev(T0, host="web-01", user="www", process="/bin/sh"),
                 ev(T0 + 5, host="web-01", user="root", process="/bin/sh")]
        baseline = BaselineGraph.from_events([])
        det = ProvenanceDeviationDetector(baseline)
        f_host = det.analyze(mixed, group_key="host_subject")
        # each (host,user) session: ONE novel edge (1.0 each, not 2.0)
        assert f_host == []
        # ...while the unwindowed old behavior would have summed 2.0 > τ
