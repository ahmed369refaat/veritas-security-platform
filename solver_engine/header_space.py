"""Packet header space: symbolic packet tuple + CIDR-to-BitVec + slicing.

Packet x = (src_ip: BitVec(32), dst_ip: BitVec(32),
            proto: BitVec(8),   dst_port: BitVec(16))

CIDR -> BitVec: network n/p matches ip  iff  (ip >> (32-p)) == (n >> (32-p)).
For p == 0 the comparison is dropped entirely (constant TRUE) so the solver
never sees useless constraints.

Header Space Slicing (scalability requirement #1): before any query we cut
every dimension (src, dst, proto, dst_port) at all rule boundaries, producing
atomic equivalence classes (boxes). Two packets in the same box match exactly
the same rules, so shadowing/reachability can first be decided per-box with
pure set arithmetic; Z3 is only invoked for boxes whose set-verdict is
inconclusive (e.g. general reachability with wildcards) or to synthesize a
concrete counterexample packet.
"""
from __future__ import annotations

import ipaddress
from dataclasses import dataclass, field

from z3 import (BitVec, BitVecRef, BitVecVal, Extract, LShR, ULE, UGT,
                And, Or, Not, BoolRef, simplify)

from ast_models.unified_ast import CIDR, FirewallRule, PortRange, Protocol

PROTO_BITS = 8
PORT_BITS = 16
IP_BITS = 32


@dataclass(frozen=True)
class PacketHeader:
    """Symbolic packet tuple (one shared instance per solver context)."""
    src_ip: BitVecRef
    dst_ip: BitVecRef
    proto: BitVecRef
    dst_port: BitVecRef

    @classmethod
    def fresh(cls, prefix: str = "x") -> "PacketHeader":
        return cls(
            src_ip=BitVec(f"{prefix}.src_ip", IP_BITS),
            dst_ip=BitVec(f"{prefix}.dst_ip", IP_BITS),
            proto=BitVec(f"{prefix}.proto", PROTO_BITS),
            dst_port=BitVec(f"{prefix}.dst_port", PORT_BITS),
        )

    def as_dict(self) -> dict[str, BitVecRef]:
        return {"src_ip": self.src_ip, "dst_ip": self.dst_ip,
                "proto": self.proto, "dst_port": self.dst_port}


def ip_to_bv(ip: str) -> BitVecRef:
    return BitVecVal(int(ipaddress.IPv4Address(ip)), IP_BITS)


def cidr_constraint(ip: BitVecRef, cidr: CIDR) -> BoolRef | bool:
    """ip ∈ cidr  as BitVec constraint; True for 0.0.0.0/0."""
    if cidr.is_any:
        return True
    p = cidr.prefixlen
    if p == 32:
        return ip == ip_to_bv(cidr.address)
    return Extract(IP_BITS - 1, IP_BITS - p, ip) == \
           Extract(IP_BITS - 1, IP_BITS - p, ip_to_bv(cidr.address))


def port_constraint(port: BitVecRef, pr: PortRange) -> BoolRef | bool:
    if pr.is_any:
        return True
    if pr.lo == pr.hi:
        return port == BitVecVal(pr.hi, PORT_BITS)
    return And(ULE(BitVecVal(pr.lo, PORT_BITS), port),
               ULE(port, BitVecVal(pr.hi, PORT_BITS)))


def proto_constraint(proto: BitVecRef, p: Protocol) -> BoolRef | bool:
    if p == Protocol.ANY:
        return True
    return proto == BitVecVal(int(p), PROTO_BITS)


def rule_match(r: FirewallRule, x: PacketHeader) -> BoolRef:
    """M_k(x): conjunction over the four header dimensions."""
    parts: list[BoolRef] = []
    for c in (cidr_constraint(x.src_ip, r.src),
              cidr_constraint(x.dst_ip, r.dst),
              proto_constraint(x.proto, r.proto),
              port_constraint(x.dst_port, r.dst_ports),
              port_constraint(x.dst_port, r.src_ports) if False else True):
        if c is not True:
            parts.append(c)
    return And(*parts) if parts else simplify(BitVecVal(1, 1) == BitVecVal(1, 1))


# ---------------------------------------------------------------------------
# Header-space slicing
# ---------------------------------------------------------------------------
@dataclass(frozen=True)
class Slice:
    """One atomic equivalence class (a box in header space)."""
    src: CIDR
    dst: CIDR
    proto: Protocol
    ports: PortRange

    def __str__(self) -> str:
        return (f"{self.src}->{self.dst} {self.proto.name if self.proto!=Protocol.ANY else 'any'}"
                f"/{self.ports}")


def _cut_boundaries(nets: list[CIDR]) -> list[CIDR]:
    """Refine `nets` so that any two are either disjoint or nested (lattice).

    Cutting at every network address creates prefixes that partition space;
    classic interval-stabbing on the integer line of addresses.
    """
    if any(n.is_any for n in nets):
        return [CIDR(address="0.0.0.0", prefixlen=0)]
    points: set[int] = set()
    for n in nets:
        net = n.network
        points.add(int(net.network_address))
        points.add(int(net.broadcast_address) + 1)
    points.discard(1 << 32)
    sorted_pts = sorted(points)
    # build covering prefixes between consecutive cut points
    out: list[CIDR] = []
    for a, b in zip(sorted_pts, sorted_pts[1:]):
        out.extend(_cover_range(a, b))
    return out


def _cover_range(a: int, b: int) -> list[CIDR]:
    """Exact-cover [a, b) with the fewest CIDR blocks (RFC 1817 style)."""
    out: list[CIDR] = []
    start = a
    while start < b:
        # largest block aligned at start and not exceeding b
        max_size_by_align = start & (-start) if start else 1 << 32
        remaining = b - start
        size = 1
        while size * 2 <= remaining and size < max_size_by_align and size < (1 << 32):
            size *= 2
        prefixlen = 32 - size.bit_length() + 1
        out.append(CIDR(address=str(ipaddress.IPv4Address(start)), prefixlen=prefixlen))
        start += size
    return out


def _slice_ports(ranges: list[PortRange]) -> list[PortRange]:
    """Cut the port line at every boundary; returns atomic inclusive ranges."""
    # Split points: every range start and every range end + 1, plus sentinels.
    # Two adjacent atomic slices differ on at least one input range's coverage,
    # so merging across any of these points would be unsound.
    bounds: set[int] = {0, 65536}
    for pr in ranges:
        bounds.add(pr.lo)
        bounds.add(pr.hi + 1)
    pts = sorted(b for b in bounds if 0 <= b <= 65536)
    return [PortRange(lo=a, hi=b - 1) for a, b in zip(pts, pts[1:]) if a <= b - 1]


def header_space_slices(rules: list[FirewallRule]) -> list[Slice]:
    """Partition header space into boxes with identical rule-matching behavior."""
    srcs = _cut_boundaries([r.src for r in rules if not r.src.is_any] or
                           [CIDR(address="0.0.0.0", prefixlen=0)])
    dsts = _cut_boundaries([r.dst for r in rules if not r.dst.is_any] or
                           [CIDR(address="0.0.0.0", prefixlen=0)])
    protos = sorted({r.proto for r in rules} | {Protocol.ANY}) if rules else [Protocol.ANY]
    ports = _slice_ports([r.dst_ports for r in rules] + [PortRange(lo=0, hi=65535)])

    slices: list[Slice] = []
    for s in srcs:
        for d in dsts:
            for p in protos:
                for prt in ports:
                    slices.append(Slice(src=s, dst=d, proto=p, ports=prt))
    return slices


def slice_match(r: FirewallRule, s: Slice) -> bool:
    """Does rule r cover *every* packet in slice s? (conservative box test)"""
    return (r.src.network.overlaps(s.src.network)
            and _subnet_of(s.src, r.src)
            and _subnet_of(s.dst, r.dst)
            and (r.proto == Protocol.ANY or r.proto == s.proto)
            and s.ports.lo >= r.dst_ports.lo and s.ports.hi <= r.dst_ports.hi)


def _subnet_of(inner: CIDR, outer: CIDR) -> bool:
    return inner.network.subnet_of(outer.network)
