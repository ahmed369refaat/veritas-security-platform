"""Sigma YAML -> DetectionRule AST.

Supported condition grammar (recursive descent):
    expr   := term (('and'|'or') term)*
    term   := 'not'? atom
    atom   := IDENT | '1 of' GLOB | 'all of' GLOB | '(' expr ')'
IDENT references a selection/filter block; GLOB matches block names.

Trade-off: we normalize every legal combination into (selections, filters,
condition AST) rather than flattening aggressively, so the Phase-3 compiler can
translate each Sigma construct to its exact z3 counterpart without losing the
author's intent.
"""
from __future__ import annotations

import fnmatch
import re
from pathlib import Path
from typing import Any

import yaml

from ast_models.unified_ast import (
    DetectionRule, FieldMatch, Modifier, Selection,
)

_COND_TOKEN = re.compile(r"\s*(\(|\)|and|or|not|[\w*][\w*.\-]*|1 of|all of)\s*")


class SigmaParseError(ValueError):
    pass


class _ConditionParser:
    def __init__(self, text: str, blocks: dict[str, dict[str, Any]]):
        self.tokens = _COND_TOKEN.findall(text)
        self.pos = 0
        self.blocks = blocks

    def peek(self) -> str | None:
        return self.tokens[self.pos] if self.pos < len(self.tokens) else None

    def take(self) -> str:
        tok = self.peek()
        if tok is None:
            raise SigmaParseError("condition: unexpected end of input")
        self.pos += 1
        return tok

    def parse(self) -> "_Cond":
        node = self.expr()
        if self.peek() is not None:
            raise SigmaParseError(f"condition: trailing token {self.peek()!r}")
        return node

    def expr(self) -> "_Cond":
        node = self.term()
        while self.peek() in ("and", "or"):
            op = self.take()
            node = _Cond(op, node, self.term())
        return node

    def term(self) -> "_Cond":
        if self.peek() == "not":
            self.take()
            return _Cond("not", self.term())
        if self.peek() == "(":
            self.take()
            node = self.expr()
            if self.take() != ")":
                raise SigmaParseError("condition: missing ')'")
            return node
        tok = self.peek() or ""
        if tok in ("1 of", "all of"):
            self.take()
            pat = self.take()
            names = [n for n in self.blocks if fnmatch.fnmatch(n, pat)]
            if not names:
                raise SigmaParseError(f"condition: glob {pat!r} matches no block")
            return _Cond("any" if tok == "1 of" else "all",
                         *[_Cond("ref", n) for n in names])
        if re.fullmatch(r"[\w*][\w*.\-]*", tok):
            self.take()
            if tok not in self.blocks:
                raise SigmaParseError(f"condition: unknown block {tok!r}")
            return _Cond("ref", tok)
        raise SigmaParseError(f"condition: unexpected token {tok!r}")


class _Cond:
    def __init__(self, op: str, *kids: "_Cond"):
        self.op = op
        self.kids = kids

    def render(self) -> str:
        if self.op == "ref":
            return str(self.kids[0])
        if self.op == "not":
            return f"NOT({self.kids[0].render()})"
        joiner = {"and": " AND ", "or": " OR ",
                  "any": " OR ", "all": " AND "}[self.op]
        return "(" + joiner.join(k.render() for k in self.kids) + ")"


class SigmaParser:
    def parse_file(self, path: str | Path) -> DetectionRule:
        with open(path, "r", encoding="utf-8") as fh:
            return self.parse_dict(yaml.safe_load(fh))

    def parse_text(self, text: str) -> DetectionRule:
        return self.parse_dict(yaml.safe_load(text))

    def parse_dict(self, doc: dict[str, Any]) -> DetectionRule:
        det = doc.get("detection") or {}
        blocks = {k: v for k, v in det.items() if k != "condition"}
        cond_text = det.get("condition", "selection")
        if not blocks:
            raise SigmaParseError("no detection blocks")
        cond = _ConditionParser(cond_text, blocks).parse()

        selections: list[Selection] = []
        filters: list[Selection] = []
        # block name -> (is_filter, group count); a list-valued block is
        # Sigma ANY-OF semantics: one name, many groups. Emission order of
        # selections/filters follows dict order, so the matcher can walk
        # block_names and consume groups in sequence.
        block_names: list[tuple[str, bool, int]] = []
        for name, body in blocks.items():
            is_filter = "filter" in name.lower()
            groups = body if isinstance(body, list) else [body]
            for g in groups:
                terms = [self._field_match(f, v)
                         for f, v in g.items() for v in (v if isinstance(v, list) else [v])]
                (filters if is_filter else selections).append(
                    Selection(and_terms=tuple(terms)))
            block_names.append((name, is_filter, len(groups)))

        return DetectionRule(
            rule_id=str(doc.get("id", "sigma-unknown")),
            title=str(doc.get("title", "")),
            description=str(doc.get("description", "")),
            selections=tuple(selections), filters=tuple(filters),
            condition=cond.render(),
            logsource={k: str(v) for k, v in (doc.get("logsource") or {}).items()},
            level=str(doc.get("level", "medium")),
            raw_text=yaml.safe_dump(doc, sort_keys=False),
            block_names=tuple(block_names))

    def _field_match(self, field: str, value: Any) -> FieldMatch:
        if "|" not in field:
            return FieldMatch(field=field, value=str(value))
        base, *mods = field.split("|")
        mod_str = mods[0] if mods else None
        modifier = Modifier(mod_str) if mod_str in {m.value for m in Modifier} else None
        if mod_str and modifier is None:
            raise SigmaParseError(f"unsupported modifier {mod_str!r} on {field!r}")
        return FieldMatch(field=base, value=str(value), modifier=modifier,
                          negate=mods[-1] == "not" if len(mods) > 1 else False)
