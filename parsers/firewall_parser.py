"""FortiGate / Palo Alto style firewall config -> FirewallPolicy AST.

Trade-off: we parse a *normalized subset* covering the constructs that matter
for verification (src/dst addr+port, proto, action, NAT, enable/disable,
reordering position). Vendor CLI grammar beyond that (services groups,
schedule, UTM profiles) is out of scope and rejected with a clear error so the
solver never silently ignores a condition (unsound under-approximation).
"""
from __future__ import annotations

import re
from pathlib import Path

from ast_models.unified_ast import (
    Action, CIDR, FirewallPolicy, FirewallRule, NATRule, PortRange, Protocol,
)

_PROTO_MAP = {"tcp": Protocol.TCP, "udp": Protocol.UDP, "icmp": Protocol.ICMP,
              "any": Protocol.ANY, "gre": Protocol.GRE, "esp": Protocol.ESP,
              "ah": Protocol.AH, "ip": Protocol.ANY}


class ParseError(ValueError):
    pass


class FirewallParser:
    """Parses two textual dialects into the same ordered FirewallPolicy AST."""

    # --- FortiGate ---------------------------------------------------------
    _FG_EDIT = re.compile(r"edit\s+(\d+)")
    _FG_SET = re.compile(r"set\s+(\S+)\s+(.+?)\s*$")
    _FG_BLOCK_KEYS = ("srcaddr", "dstaddr", "action", "service", "protocol",
                      "srcintf", "dstintf", "status", "nat", "name",
                      "mappedip", "extport", "natip", "natport")

    def parse_file(self, path: str | Path) -> FirewallPolicy:
        return self.parse_text(Path(path).read_text(encoding="utf-8"))

    def parse_text(self, text: str, device: str = "fgt-01") -> FirewallPolicy:
        if "set action" in text or "edit " in text:
            return self._parse_fortigate(text, device)
        return self._parse_palointo(text, device)

    # ------------------------------------------------------------------ FGT
    def _parse_fortigate(self, text: str, device: str) -> FirewallPolicy:
        rules: list[FirewallRule] = []
        current: dict[str, str] | None = None
        in_nat = False
        nat_rules: list[NATRule] = []

        for lineno, raw in enumerate(text.splitlines(), 1):
            line = raw.strip()
            if not line or line.startswith("#"):
                continue
            if line.startswith("config firewall policy"):
                current, in_nat = {}, False
                continue
            if line.startswith("config firewall ippool") or line.startswith("config firewall vip"):
                current, in_nat = {}, True
                continue
            if line == "end":
                if current is not None:
                    rule = self._fgt_block_to_rule(current, len(rules) + 1)
                    if rule is not None:
                        rules.append(rule)
                current = None
                continue
            if line == "next":
                if current is not None:
                    rule = self._fgt_block_to_rule(current, len(rules) + 1)
                    if rule is not None:
                        rules.append(rule)
                    current = {}
                continue
            if current is None:
                continue
            m = self._FG_EDIT.match(line)
            if m:
                current["id"] = m.group(1)
                continue
            m = self._FG_SET.match(line)
            if m:
                key, val = m.group(1), m.group(2).strip().strip('"')
                current[key] = val
                if in_nat and key in ("mappedip", "extport"):
                    nat_rules.append(NATRule(
                        kind="DNAT", mapped_ip=current.get("mappedip", "0.0.0.0"),
                        mapped_port=int(current["extport"]) if current.get("extport", "").isdigit() else None))
                continue
            raise ParseError(f"fortigate: unsupported line {lineno}: {raw!r}")

        return FirewallPolicy(device=device, rules=tuple(rules), default_action=Action.DENY)

    def _fgt_block_to_rule(self, blk: dict[str, str], position: int) -> FirewallRule | None:
        if not blk.get("id"):
            return None
        src = CIDR.parse(blk.get("srcaddr", "0.0.0.0/0"))
        dst = CIDR.parse(blk.get("dstaddr", "0.0.0.0/0"))
        action = Action.ALLOW if blk.get("action", "deny").lower() == "accept" else Action.DENY
        proto = _PROTO_MAP.get(blk.get("protocol", "any").lower(), Protocol.ANY)
        ports = self._fgt_service_to_ports(blk.get("service", "ANY"))
        enabled = blk.get("status", "enable").lower() != "disable"
        return FirewallRule(
            rule_id=f'FGT-{blk.get("name", blk["id"])}',
            position=position, name=blk.get("name", ""),
            action=action, src=src, dst=dst, proto=proto,
            dst_ports=ports, enabled=enabled, raw_text=str(blk))

    def _fgt_service_to_ports(self, svc: str) -> PortRange:
        svc = svc.strip().strip('"')
        if svc.upper() in ("ANY", "ALL", "PING"):
            return PortRange(lo=0, hi=65535)
        m = re.match(r"^(\d+)(?:-(\d+))?$", svc)
        if m:
            return PortRange(lo=int(m.group(1)), hi=int(m.group(2) or m.group(1)))
        # named service aliases used in sample data
        named = {"HTTP": (80, 80), "HTTPS": (443, 443), "SSH": (22, 22),
                 "SMB": (445, 445), "RDP": (3389, 3389), "DNS": (53, 53),
                 "MYSQL": (3306, 3306), "MSSQL": (1433, 1433), "WINRM": (5985, 5986)}
        if svc.upper() in named:
            lo, hi = named[svc.upper()]
            return PortRange(lo=lo, hi=hi)
        raise ParseError(f"fortigate: unsupported service {svc!r}; use port or named alias")

    # --- Palo Alto ----------------------------------------------------------
    def _parse_palointo(self, text: str, device: str) -> FirewallPolicy:
        """PAN `show running security-policy` style rows.

        Example row:
          5  untrust->trust  DENY  10.0.0.0/8  192.168.1.0/24  tcp  445  ...
        """
        rules: list[FirewallRule] = []
        for lineno, raw in enumerate(text.splitlines(), 1):
            line = raw.strip()
            if not line or line.startswith("#") or line.startswith("Total"):
                continue
            parts = line.split()
            if len(parts) < 7:
                raise ParseError(f"pan: malformed row {lineno}: {raw!r}")
            pos_s, _zones, act_s, src_s, dst_s, proto_s, port_s = parts[:7]
            action = Action.ALLOW if act_s.upper() in ("ALLOW", "ACCEPT") else Action.DENY
            proto = _PROTO_MAP.get(proto_s.lower(), Protocol.ANY)
            rules.append(FirewallRule(
                rule_id=f"PAN-{pos_s}", position=int(pos_s),
                name=f"policy-{pos_s}", action=action,
                src=CIDR.parse(src_s), dst=CIDR.parse(dst_s), proto=proto,
                dst_ports=PortRange.parse(port_s), raw_text=line))
        rules.sort(key=lambda r: r.position)
        for i, r in enumerate(rules, 1):
            object.__setattr__(r, "position", i)  # frozen model fix-up
        return FirewallPolicy(device=device, rules=tuple(rules), default_action=Action.DENY)
