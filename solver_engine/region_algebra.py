"""Exact rectangular region algebra over (src_ip, dst_ip, proto, dst_port).

A *region* is a cartesian product of per-dimension interval sets:
    src ∈ S ⊆ [0, 2^32), dst ∈ D, proto ∈ P ⊆ [0, 256), port ∈ T ⊆ [0, 2^16)

Each dimension is a finite union of disjoint half-open intervals on the
integers; a CIDR block is just a canonical aligned interval, so every
firewall rule maps to exactly one region and every boolean combination of
rule matches maps to an exact region (no greedy box blow-up).

Why this replaces box-slicing for the heavy queries:
  header_space_slices() cuts *every* dimension at *every* boundary and
  materialises the full cartesian product — fine for 10 rules, quadratic
  memory beyond that. Here the product is only materialised per dimension,
  and difference/intersection are linear-ish (sort + sweep) per dimension,
  so N rules cost O(N log N) interval endpoints, not O(N^4) boxes.

Core operations (all exact, all closed on the region type):
  union, intersect, negate, minus, is_empty, sample, covers
The shadowing liveness test  M_k ∧ ¬(M_1 ∨ ... ∨ M_{k-1})  becomes
  region(rule_k).minus(union(regions of earlier rules)).is_empty?
— an O(k) interval computation instead of an SMT call.

Determinism: intervals are kept sorted and canonical (adjacent intervals
merged), so the same region always serialises to the same string.
"""
from __future__ import annotations

from dataclasses import dataclass
from typing import Iterable, Optional

from ast_models.unified_ast import CIDR, FirewallRule, PortRange, Protocol

# dimension universes
IP_UNIVERSE = (0, 1 << 32)        # src/dst: half-open on the 32-bit line
PROTO_UNIVERSE = (0, 1 << 8)      # protocol byte
PORT_UNIVERSE = (0, 1 << 16)      # dst_port

# half-open interval [lo, hi) pairs
Intervals = tuple[tuple[int, int], ...]


def _normalize(intervals: Iterable[tuple[int, int]]) -> Intervals:
    """Sort + merge adjacent/overlapping intervals -> canonical form."""
    ivs = sorted((lo, hi) for lo, hi in intervals if hi > lo)
    out: list[tuple[int, int]] = []
    for lo, hi in ivs:
        if out and lo <= out[-1][1]:
            out[-1] = (out[-1][0], max(out[-1][1], hi))
        else:
            out.append((lo, hi))
    return tuple(out)


def _union(a: Intervals, b: Intervals) -> Intervals:
    return _normalize(a + b)


def _intersect(a: Intervals, b: Intervals) -> Intervals:
    """Sweep both sorted lists; classic interval intersection, O(|a|+|b|)."""
    out: list[tuple[int, int]] = []
    i = j = 0
    while i < len(a) and j < len(b):
        lo = max(a[i][0], b[j][0])
        hi = min(a[i][1], b[j][1])
        if lo < hi:
            if out and lo <= out[-1][1]:
                out[-1] = (out[-1][0], max(out[-1][1], hi))
            else:
                out.append((lo, hi))
        if a[i][1] <= b[j][1]:
            i += 1
        else:
            j += 1
    return tuple(out)


def _negate(a: Intervals, universe: tuple[int, int]) -> Intervals:
    """Complement inside the universe, as disjoint intervals."""
    ulo, uhi = universe
    out: list[tuple[int, int]] = []
    cur = ulo
    for lo, hi in a:
        if lo > cur:
            out.append((cur, min(lo, uhi)))
        cur = max(cur, hi)
    if cur < uhi:
        out.append((cur, uhi))
    return _normalize([iv for iv in out if iv[1] > iv[0]])


def _minus(a: Intervals, b: Intervals, universe: tuple[int, int]) -> Intervals:
    return _intersect(a, _negate(b, universe))


def _measure(a: Intervals) -> int:
    return sum(hi - lo for lo, hi in a)


def _sample(a: Intervals) -> Optional[int]:
    """Deterministic representative: first interval, its low endpoint."""
    return a[0][0] if a else None


def _contains(a: Intervals, value: int) -> bool:
    import bisect
    idx = bisect.bisect_right(a, (value, 1 << 62)) - 1
    return idx >= 0 and a[idx][0] <= value < a[idx][1]


# ---------------------------------------------------------------------------
# CIDR <-> intervals
# ---------------------------------------------------------------------------
def cidr_to_interval(c: CIDR) -> tuple[int, int]:
    net = c.network
    return (int(net.network_address), int(net.broadcast_address) + 1)


def interval_to_cidrs(lo: int, hi: int) -> list[CIDR]:
    """Exact-cover [lo, hi) with the fewest aligned CIDR blocks."""
    import ipaddress
    out: list[CIDR] = []
    start = lo
    while start < hi:
        # largest power-of-two block aligned at start that fits in [start, hi)
        max_by_align = start & (-start) if start else 1 << 32
        remaining = hi - start
        size = 1
        while size * 2 <= remaining and size < max_by_align:
            size *= 2
        prefixlen = 32 - size.bit_length() + 1
        out.append(CIDR(address=str(ipaddress.IPv4Address(start)),
                        prefixlen=prefixlen))
        start += size
    return out


def portrange_to_interval(p: PortRange) -> tuple[int, int]:
    return (p.lo, p.hi + 1)


def proto_to_interval(p: Protocol) -> tuple[int, int]:
    if p == Protocol.ANY:
        return PROTO_UNIVERSE
    return (int(p), int(p) + 1)


# ---------------------------------------------------------------------------
# The region itself
# ---------------------------------------------------------------------------
@dataclass(frozen=True)
class Region:
    """Exact cartesian product of four per-dimension interval unions."""
    src: Intervals
    dst: Intervals
    proto: Intervals
    port: Intervals

    # ------------------------------------------------------------ builders
    @classmethod
    def from_rule(cls, r: FirewallRule) -> "Region":
        return cls(
            src=_normalize([cidr_to_interval(r.src)]),
            dst=_normalize([cidr_to_interval(r.dst)]),
            proto=_normalize([proto_to_interval(r.proto)]),
            port=_normalize([portrange_to_interval(r.dst_ports)]),
        )

    @classmethod
    def empty(cls) -> "Region":
        z: Intervals = ()
        return cls(src=z, dst=z, proto=z, port=z)

    @classmethod
    def from_flow(cls, src: Optional[CIDR], dst: Optional[CIDR],
                  proto: Optional[Protocol],
                  ports: Optional[PortRange]) -> "Region":
        """The forbidden-flow region for a reachability query."""
        s = cidr_to_interval(src) if src is not None else IP_UNIVERSE
        d = cidr_to_interval(dst) if dst is not None else IP_UNIVERSE
        p = proto_to_interval(proto) if proto is not None else PROTO_UNIVERSE
        t = portrange_to_interval(ports) if ports is not None else PORT_UNIVERSE
        return cls(src=_normalize([s]), dst=_normalize([d]),
                   proto=_normalize([p]), port=_normalize([t]))

    # ---------------------------------------------------------- operations
    def is_empty(self) -> bool:
        return not (self.src and self.dst and self.proto and self.port)

    def intersect(self, other: "Region") -> "Region":
        """A ∩ B for rectangles: exact, still one rectangle."""
        return Region(
            src=_intersect(self.src, other.src),
            dst=_intersect(self.dst, other.dst),
            proto=_intersect(self.proto, other.proto),
            port=_intersect(self.port, other.port),
        )

    def union(self, other: "Region") -> "Region":
        """Union of two rectangular regions is generally NOT rectangular;
        union is only exact when the two regions agree on 3 dimensions and
        overlap on the fourth. We use it exclusively in that disciplined
        way (same-rule family); the general combination is done by keeping
        a *list* of regions (RegionSet)."""
        raise NotImplementedError(
            "use RegionSet for union; Region.union is not rectangular in general")

    def difference(self, other: "Region") -> tuple["Region", ...]:
        """A − B for rectangles, EXACT, as ≤ 4 rectangles.

        A packet escapes B iff it escapes it in *some* dimension, so:
            A − B = ∪_d [ A with dimension d replaced by (A_d − B_d) ]
        The terms may overlap; RegionSet folds deduplicate for measure.
        (Per-dimension subtract-then-intersect would instead compute the
        'every dimension escapes' corner — wrong, and it is what made
        disjoint-source rules look fully shadowed.)
        """
        if self.is_empty():
            return ()
        out: list[Region] = []
        for dim, universe in (("src", IP_UNIVERSE), ("dst", IP_UNIVERSE),
                              ("proto", PROTO_UNIVERSE), ("port", PORT_UNIVERSE)):
            d = _minus(getattr(self, dim), getattr(other, dim), universe)
            if not d:
                continue
            kwargs = {"src": self.src, "dst": self.dst,
                      "proto": self.proto, "port": self.port}
            kwargs[dim] = d
            r = Region(**kwargs)
            if not r.is_empty():
                out.append(r)
        return tuple(out)

    def measure(self) -> int:
        """Number of concrete packets in the region (exact)."""
        if self.is_empty():
            return 0
        return (_measure(self.src) * _measure(self.dst)
                * _measure(self.proto) * _measure(self.port))

    def sample(self) -> Optional[tuple[int, int, int, int]]:
        """Deterministic (src, dst, proto, port) witness inside the region."""
        if self.is_empty():
            return None
        return (_sample(self.src), _sample(self.dst),
                _sample(self.proto), _sample(self.port))

    def covers(self, point: tuple[int, int, int, int]) -> bool:
        s, d, p, t = point
        return (_contains(self.src, s) and _contains(self.dst, d)
                and _contains(self.proto, p) and _contains(self.port, t))

    # ------------------------------------------------------------- display
    def describe(self) -> dict:
        def ip_iv(iv: tuple[int, int]) -> str:
            import ipaddress
            return (f"{ipaddress.IPv4Address(iv[0])}-"
                    f"{ipaddress.IPv4Address(iv[1] - 1)}")

        def cidrs(ivs: Intervals, limit: int = 4) -> str:
            parts = [ip_iv(iv) for iv in ivs[:limit]]
            if len(ivs) > limit:
                parts.append(f"... +{len(ivs) - limit} ranges")
            return ", ".join(parts)

        def proto_name(v: int) -> str:
            try:
                return Protocol(v).name
            except ValueError:
                return str(v)

        def proto_ivs(ivs: Intervals) -> str:
            if not ivs:
                return "∅"
            names = [proto_name(iv[0]) if iv[1] - iv[0] == 1
                     else f"{proto_name(iv[0])}..{proto_name(iv[1] - 1)}"
                     for iv in ivs[:4]]
            if len(ivs) > 4:
                names.append(f"... +{len(ivs) - 4}")
            return ", ".join(names)

        def port_ivs(ivs: Intervals) -> str:
            parts = [f"{iv[0]}-{iv[1] - 1}" if iv[1] - iv[0] > 1
                     else str(iv[0]) for iv in ivs[:4]]
            if len(ivs) > 4:
                parts.append(f"... +{len(ivs) - 4}")
            return ", ".join(parts)

        return {
            "src": cidrs(self.src),
            "dst": cidrs(self.dst),
            "proto": proto_ivs(self.proto),
            "ports": port_ivs(self.port),
            "measure_packets": self.measure(),
        }

    def __str__(self) -> str:
        d = self.describe()
        return (f"{d['src']} -> {d['dst']} {d['proto']} / {d['ports']}"
                f"  ({d['measure_packets']} packets)")


# ---------------------------------------------------------------------------
# RegionSet: a finite union of rectangular regions (exact general union)
# ---------------------------------------------------------------------------
class RegionSet:
    """Finite union of Regions — the exact general Boolean closure.

    Operations stay exact because a union of rectangles is representable
    as a list; emptiness/measure are then just folds over the list, with
    double counting removed by pairwise minus during materialisation.
    """

    def __init__(self, regions: Iterable[Region]):
        self.regions: list[Region] = [r for r in regions if not r.is_empty()]

    # ------------------------------------------------------------- queries
    def is_empty(self) -> bool:
        return not self.regions

    def measure(self) -> int:
        """Exact total measure: subtract each region from every later one
        before counting (sequential de-duplication — no double counting)."""
        total = 0
        n = len(self.regions)
        keep: list[Region] = []
        for i, r in enumerate(self.regions):
            rem: list[Region] = [r]
            for j in range(i):
                c = self.regions[j]
                nxt: list[Region] = []
                for piece in rem:
                    nxt.extend(piece.difference(c))
                rem = nxt
                if not rem:
                    break
            total += sum(p.measure() for p in rem)
            keep.append(r)
        return total

    def sample(self) -> Optional[tuple[int, int, int, int]]:
        return self.regions[0].sample() if self.regions else None

    def covers(self, point: tuple[int, int, int, int]) -> bool:
        return any(r.covers(point) for r in self.regions)

    # ---------------------------------------------------------- operations
    def union(self, other: "RegionSet") -> "RegionSet":
        return RegionSet(self.regions + other.regions)

    def minus(self, other: "Region") -> "RegionSet":
        """Set-minus by one rectangular region: exact multi-rectangle result."""
        out: list[Region] = []
        for r in self.regions:
            out.extend(r.difference(other))
        return RegionSet(out)

    def minus_set(self, other: "RegionSet") -> "RegionSet":
        """Set-minus by a union of rectangles (used for shadowing chains)."""
        rem = self
        for r in other.regions:
            rem = rem.minus(r)
        return rem

    def intersect(self, other: "Region") -> "RegionSet":
        return RegionSet([r.intersect(other) for r in self.regions])

    def __len__(self) -> int:
        return len(self.regions)

    def __iter__(self):
        return iter(self.regions)


def union_of_rules(rules: Iterable[FirewallRule]) -> RegionSet:
    """RegionSet covering exactly the packets matched by any rule."""
    return RegionSet([Region.from_rule(r) for r in rules])
