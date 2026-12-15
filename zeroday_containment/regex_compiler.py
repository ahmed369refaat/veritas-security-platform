"""Deterministic regex-subset -> z3 regular-language compiler.

z3's `Re("...")` denotes the SINGLETON language {"..."}; it does not parse
regex syntax. To express guard languages like `[/bin/(sh|bash)]` or
`[a-z0-9_.@-]+` we compile them into z3 combinators (Union / Concat / Star /
Range / Diff) with a small recursive-descent parser.

Supported subset (validated by construction; anything else raises
RegexCompileError so callers never get a silently-wrong language):
    literals, '.' (any char), char classes [a-z0-9_], negated classes [^...],
    alternation '|', groups '(...)', quantifiers * + ?,
    escapes \\. \\* \\( etc., \\d \\w \\s
NOT supported (rejected): anchors ^ $, backreferences, {n,m} repetition,
lookahead — guards using them must be rewritten (keeps both the z3 encoding
and the Python `re` replay in exact agreement).

Semantics contract: `compile_re(p)` yields the FULLMATCH language of p
(mirrors `re.fullmatch`), and `contains_re(L)` / `endswith_re(L)` wrap it with
Σ* (mirrors `re.search` / `str.endswith`).
"""
from __future__ import annotations

from typing import Union

from z3 import (Concat, Diff, InRe, Option, Plus, Range, Re, ReRef, Star,
                String, StringVal, Union as Z3Union)


class RegexCompileError(ValueError):
    pass


class _Parser:
    def __init__(self, pattern: str):
        self.p = pattern
        self.i = 0

    def peek(self) -> str | None:
        return self.p[self.i] if self.i < len(self.p) else None

    def take(self) -> str:
        c = self.peek()
        if c is None:
            raise RegexCompileError(f"unexpected end of pattern {self.p!r}")
        self.i += 1
        return c

    def parse(self) -> ReRef:
        node = self.alt()
        if self.i != len(self.p):
            raise RegexCompileError(
                f"trailing input at {self.i} in {self.p!r} (unsupported syntax?)")
        return node

    def alt(self) -> ReRef:
        branches = [self.concat()]
        while self.peek() == "|":
            self.take()
            branches.append(self.concat())
        return branches[0] if len(branches) == 1 else Z3Union(*branches)

    def concat(self) -> ReRef:
        parts: list[ReRef] = []
        while (c := self.peek()) is not None and c not in "|)":
            parts.append(self.repeat())
        if not parts:
            raise RegexCompileError(f"empty concatenation in {self.p!r}")
        return parts[0] if len(parts) == 1 else Concat(*parts)

    def repeat(self) -> ReRef:
        node = self.atom()
        c = self.peek()
        if c == "*":
            self.take()
            return Star(node)
        if c == "+":
            self.take()
            return Plus(node)
        if c == "?":
            self.take()
            return Option(node)
        return node

    def atom(self) -> ReRef:
        c = self.peek()
        if c is None:
            raise RegexCompileError(f"atom expected at end of {self.p!r}")
        if c == "(":
            self.take()
            node = self.alt()
            if self.take() != ")":
                raise RegexCompileError(f"missing ')' in {self.p!r}")
            return node
        if c == "[":
            self.take()
            return self.char_class()
        if c == ".":
            self.take()
            return ANY_CHAR
        if c in "*+?":
            raise RegexCompileError(f"dangling quantifier {c!r} in {self.p!r}")
        if c == "\\":
            self.take()
            return self.escape()
        if c in "^$":
            raise RegexCompileError(f"anchor {c!r} not supported in {self.p!r}")
        if c == "{":
            raise RegexCompileError(
                f"bounded repetition {{n,m}} not supported in {self.p!r}; "
                "rewrite with * / + / concatenation")
        return Re(self.take())

    def escape(self) -> ReRef:
        e = self.take()
        simple = {".", "*", "+", "?", "(", ")", "[", "]", "|", "-", "^", "$", "\\"}
        if e in simple:
            return Re(e)
        if e == "d":
            return Range("0", "9")
        if e == "w":
            return Z3Union(Range("a", "z"), Range("A", "Z"), Range("0", "9"), Re("_"))
        if e == "s":
            return Z3Union(Re(" "), Re("\t"), Re("\n"), Re("\r"))
        raise RegexCompileError(f"unsupported escape \\{e} in {self.p!r}")

    def char_class(self) -> ReRef:
        negated = False
        if self.peek() == "^":
            self.take()
            negated = True
        members: list[ReRef] = []
        first = True
        while True:
            c = self.peek()
            if c is None:
                raise RegexCompileError(f"unterminated class in {self.p!r}")
            if c == "]" and not first:
                self.take()
                break
            first = False
            self.take()
            if c == "\\":
                e = self.take()
                if e in {".", "*", "+", "?", "(", ")", "[", "]", "|", "-", "^", "$", "\\"}:
                    lo = hi = e
                elif e == "d":
                    members.append(Range("0", "9"))
                    continue
                elif e == "w":
                    members.extend([Range("a", "z"), Range("A", "Z"),
                                    Range("0", "9"), Re("_")])
                    continue
                elif e == "s":
                    members.extend([Re(" "), Re("\t"), Re("\n"), Re("\r")])
                    continue
                else:
                    raise RegexCompileError(f"unsupported class escape \\{e}")
            else:
                lo = hi = c
            # range?
            if self.peek() == "-" and self.i + 1 < len(self.p) \
                    and self.p[self.i + 1] != "]":
                self.take()
                hi = self.take()
            members.append(Re(lo) if lo == hi else Range(lo, hi))
        body = members[0] if len(members) == 1 else Z3Union(*members)
        return Diff(ANY_CHAR, body) if negated else body


#: any single character (unicode range z3 accepts)
ANY_CHAR = Range("\u0001", "\uffff")


def compile_re(pattern: str) -> ReRef:
    """FULLMATCH language of `pattern` as a z3 regex term."""
    if not pattern:
        raise RegexCompileError("empty pattern")
    return _Parser(pattern).parse()


def contains_re(lang: ReRef) -> ReRef:
    """Σ* · lang · Σ*  (mirrors re.search semantics)."""
    return Concat(Star(ANY_CHAR), lang, Star(ANY_CHAR))


def endswith_re(lang: ReRef) -> ReRef:
    """Σ* · lang  (mirrors str.endswith semantics)."""
    return Concat(Star(ANY_CHAR), lang)


def in_fullmatch(s: str, lang: ReRef) -> bool:
    """Concrete membership test via a one-shot solver call."""
    from z3 import Solver, sat
    sol = Solver()
    sol.add(InRe(StringVal(s), lang))
    return sol.check() == sat


def z3_str_in(alpha, lang: ReRef):
    """Symbolic membership constraint alpha ∈ lang."""
    return InRe(alpha, lang)
