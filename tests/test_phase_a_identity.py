"""Phase A — process identity linking (fail-first tests).

  A-3  The replayer keyed process nodes by NAME (basename) on a host:
       `seen_procs[proc] = f"{proc}@{host}"`. Two DIFFERENT processes
       with the same name on the same host collapse into one node
       (e.g. two `java.exe`, two `nginx` workers), and PID reuse
       across hosts/time merges unrelated activity — the provenance
       graph then attributes one process's actions to another.

       The fix: key identity by (host, pid, process start time) — and
       in Sysmon telemetry the GUID (ProcessGuid) is already that
       identity; PID+start-time is the fallback when no GUID exists,
       and (logon_id, host) scopes sessions. NAME alone must never
       be an identity key.

       The events carry pid/ppid/logon_id already (TelemetryEvent
       has the fields); the replay engine ignores them.
"""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from ast_models.unified_ast import EventType, TelemetryEvent
from provenance_graph import ProvenanceReplayer
from zeroday_containment.blast_radius import EdgeKind, NodeKind

T0 = 1_700_000_000.0


class TestProcessIdentity:
    def test_same_name_different_pid_not_merged(self):
        """Two distinct processes named 'nc' on the same host (different
        pids) must produce TWO process nodes, not one merged node."""
        events = [
            TelemetryEvent(event_id="1", type=EventType.PROCESS_CREATE,
                           ts=T0, host="web-01", user="nginx",
                           parent_process="nginx", process="nc",
                           pid=100, ppid=10),
            TelemetryEvent(event_id="1", type=EventType.PROCESS_CREATE,
                           ts=T0 + 60, host="web-01", user="nginx",
                           parent_process="nginx", process="nc",
                           pid=200, ppid=10),
        ]
        g = ProvenanceReplayer().replay(events)
        proc_nodes = [n for n in g.nodes
                      if n.kind is NodeKind.PROCESS and n.name == "nc"]
        assert len(proc_nodes) == 2, (
            f"same-name different-pid processes merged: "
            f"{[n.node_id for n in proc_nodes]}")

    def test_pid_reuse_across_hosts_keeps_processes_distinct(self):
        """PID 100 on web-01 and PID 100 on db-01 are DIFFERENT processes
        (PID namespaces are per-host); the node ids must differ."""
        events = [
            TelemetryEvent(event_id="1", type=EventType.PROCESS_CREATE,
                           ts=T0, host="web-01", user="nginx",
                           parent_process="nginx", process="sh", pid=100),
            TelemetryEvent(event_id="1", type=EventType.PROCESS_CREATE,
                           ts=T0 + 60, host="db-01", user="mysql",
                           parent_process="mysqld", process="sh", pid=100),
        ]
        g = ProvenanceReplayer().replay(events)
        proc_nodes = {n.node_id for n in g.nodes
                      if n.kind is NodeKind.PROCESS and n.name == "sh"}
        assert len(proc_nodes) == 2, (
            f"pid-reuse across hosts merged: {proc_nodes}")

    def test_network_edge_binds_to_the_pid_that_made_it(self):
        """Two nc processes (pid 100 alive, pid 200 started later) each
        open a connection: each LATERAL edge must start from ITS OWN
        process node, not from one shared 'nc@web-01' node."""
        events = [
            TelemetryEvent(event_id="1", type=EventType.PROCESS_CREATE,
                           ts=T0, host="web-01", user="nginx",
                           parent_process="nginx", process="nc", pid=100),
            TelemetryEvent(event_id="1", type=EventType.PROCESS_CREATE,
                           ts=T0 + 5, host="web-01", user="nginx",
                           parent_process="nginx", process="nc", pid=200),
            TelemetryEvent(event_id="3", type=EventType.NETWORK_CONNECT,
                           ts=T0 + 10, host="web-01", user="nginx",
                           process="nc", pid=100, dst_ip="10.0.20.7",
                           dst_port=3306),
            TelemetryEvent(event_id="3", type=EventType.NETWORK_CONNECT,
                           ts=T0 + 15, host="web-01", user="nginx",
                           process="nc", pid=200, dst_ip="10.0.30.9",
                           dst_port=443),
        ]
        g = ProvenanceReplayer().replay(events)
        lateral = [(e.src, e.dst) for e in g.edges
                   if e.kind is EdgeKind.LATERAL]
        # 10.0.20.7 canonicalizes to db-01 (HOST_ALIASES, pre-existing);
        # 10.0.30.9 is not aliased and stays raw
        assert ("nc[100]@web-01", "db-01") in lateral, lateral
        assert ("nc[200]@web-01", "10.0.30.9") in lateral, lateral

    def test_pid_reuse_same_host_different_start_time(self):
        """PID 100 exits and is REUSED for an unrelated process later:
        start time (or ProcessGuid when present) must keep them apart.
        TelemetryEvent has no explicit start time — the event ts of the
        FIRST ProcessCreate for that pid stands in for it. The graph must
        hold two distinct sh nodes for pid 100 at T0 and T0+3600."""
        events = [
            TelemetryEvent(event_id="1", type=EventType.PROCESS_CREATE,
                           ts=T0, host="web-01", user="nginx",
                           parent_process="nginx", process="sh", pid=100),
            TelemetryEvent(event_id="1", type=EventType.PROCESS_CREATE,
                           ts=T0 + 3600, host="web-01", user="root",
                           parent_process="sshd", process="sh", pid=100),
        ]
        g = ProvenanceReplayer().replay(events)
        proc_nodes = {n.node_id for n in g.nodes
                      if n.kind is NodeKind.PROCESS and n.name == "sh"}
        assert len(proc_nodes) == 2, (
            f"pid reuse same host merged nodes: {proc_nodes}")

    def test_guid_identity_when_present(self):
        """Sysmon ProcessGuid is THE process identity: two events with
        the same guid are the same process even if the pid field is
        absent; different guids are different processes. The loader maps
        ProcessGuid -> logon_id today; identity must use it when present
        (host+guid), never the name."""
        events = [
            TelemetryEvent(event_id="1", type=EventType.PROCESS_CREATE,
                           ts=T0, host="web-01", user="nginx",
                           parent_process="nginx", process="nc",
                           pid=100, logon_id="guid-AAA"),
            TelemetryEvent(event_id="3", type=EventType.NETWORK_CONNECT,
                           ts=T0 + 10, host="web-01", user="nginx",
                           process="nc", logon_id="guid-AAA",
                           dst_ip="10.0.20.7", dst_port=3306),
        ]
        g = ProvenanceReplayer().replay(events)
        lateral = [(e.src, e.dst) for e in g.edges
                   if e.kind is EdgeKind.LATERAL]
        # the connect event has NO pid: identity comes from the guid;
        # the dst IP 10.0.20.7 canonicalizes to db-01 (HOST_ALIASES)
        assert ("nc[guid-AAA]@web-01", "db-01") in lateral, lateral
