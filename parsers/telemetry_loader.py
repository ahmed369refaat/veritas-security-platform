"""Telemetry JSONL / JSON -> list[TelemetryEvent].

Accepts both a JSON array and JSONL (one event per line). Field aliases
(EventID vs event_id, Image vs process, etc.) are normalized so Windows
Event Log, Sysmon, and Linux auditd shapes all load into one AST.
"""
from __future__ import annotations

import json
from pathlib import Path
from typing import Any, Iterable

from ast_models.unified_ast import EventType, TelemetryEvent

_ALIASES: dict[str, str] = {
    "EventID": "event_id", "event_code": "event_id",
    "TimeCreated": "ts", "timestamp": "ts", "@timestamp": "ts", "UtcTime": "ts",
    "ComputerName": "host", "Computer": "host", "Hostname": "host",
    "SubjectUserName": "user", "TargetUserName": "user", "AccountName": "user",
    "Image": "process", "ProcessName": "process", "exe": "process",
    "ParentImage": "parent_process", "ParentProcessName": "parent_process",
    "ProcessId": "pid", "ParentProcessId": "ppid",
    "ProcessGuid": "logon_id", "TargetLogonId": "logon_id", "SubjectLogonId": "logon_id",
    "CommandLine": "command_line", " commandline": "command_line",
    "TargetObject": "target_object", "DestinationIp": "dst_ip", "DestinationPort": "dst_port",
    "SourceIp": "src_ip", "SourceNetworkAddress": "src_ip",
    "Status": "success",
}

_TYPE_BY_MARKER: list[tuple[str, EventType]] = [
    ("4688", EventType.PROCESS_CREATE),
    ("4624|4625|4771|4776", EventType.AUTH_LOGON),
    ("LsassAccess|lsass|4656|4103", EventType.LSASS_ACCESS),
    ("FileCreate", EventType.FILE_CREATE),
]


class TelemetryLoader:
    def load_file(self, path: str | Path) -> list[TelemetryEvent]:
        text = Path(path).read_text(encoding="utf-8").strip()
        if not text:
            return []
        try:
            data = json.loads(text)
            records = data if isinstance(data, list) else [data]
        except json.JSONDecodeError:
            records = [json.loads(ln) for ln in text.splitlines() if ln.strip()]
        return [self.to_event(r) for r in records]

    def load_records(self, records: Iterable[dict[str, Any]]) -> list[TelemetryEvent]:
        return [self.to_event(r) for r in records]

    def to_event(self, rec: dict[str, Any]) -> TelemetryEvent:
        norm: dict[str, Any] = {}
        for k, v in rec.items():
            key = _ALIASES.get(k, k)
            norm[key] = v
        norm["type"] = self._infer_type(norm)
        norm["ts"] = self._to_epoch(norm.get("ts", 0.0))
        if "success" in norm and not isinstance(norm["success"], bool):
            norm["success"] = str(norm["success"]).lower() in ("true", "success", "0x0", "ok")
        if "event_id" in norm:
            norm["event_id"] = str(norm["event_id"])
        if "dst_port" in norm:
            norm["dst_port"] = int(norm["dst_port"])
        known = set(TelemetryEvent.model_fields)
        return TelemetryEvent(**{k: v for k, v in norm.items() if k in known})

    def _infer_type(self, norm: dict[str, Any]) -> EventType:
        explicit = norm.get("type")
        if explicit and str(explicit) in {t.value for t in EventType}:
            return EventType(str(explicit))
        eid = str(norm.get("event_id", ""))
        if eid == "3":
            return EventType.NETWORK_CONNECT
        combined = " ".join(str(v) for v in norm.values())
        for markers, etype in _TYPE_BY_MARKER:
            if any(m in combined for m in markers.split("|")):
                return etype
        return EventType.PROCESS_CREATE

    @staticmethod
    def _to_epoch(v: Any) -> float:
        if isinstance(v, (int, float)):
            return float(v)
        s = str(v)
        # ISO-8601 without tz -> treat as UTC
        from datetime import datetime, timezone
        try:
            dt = datetime.fromisoformat(s.replace("Z", "+00:00"))
            if dt.tzinfo is None:
                dt = dt.replace(tzinfo=timezone.utc)
            return dt.timestamp()
        except ValueError:
            return float(s) if s.replace(".", "", 1).isdigit() else 0.0
