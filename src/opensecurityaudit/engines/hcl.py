"""Reads Terraform files (HCL) into plain values with line numbers.

Only the shape of the file is read. Nothing is evaluated apart from `jsonencode({...})` and the defaults of variables.
An expression that can't be known from the file becomes `Unknown`, so a check can tell "false" from "decided elsewhere".
"""

from __future__ import annotations

import re
from typing import Any

TOKEN = re.compile(r"""
    (?P<space>[ \t\r]+|\#[^\n]*|//[^\n]*|/\*[\s\S]*?(?:\*/|\Z))
  | (?P<line>\n)
  | (?P<heredoc><<-?\s*"?(?P<tag>\w+)"?[ \t]*\r?\n)
  | (?P<number>-?\d+(?:\.\d+)?(?![\w.]))
  | (?P<name>[A-Za-z_][\w-]*|\d\w*)  # list.0.name is an old way to write list[0].name
  | (?P<quote>")
  | (?P<sign>=>|==|!=|<=|>=|&&|\|\||\.\.\.|[^\s\w"])
""", re.X)
DEEPEST = 60


class Unknown(str):
    """The text of an expression whose value isn't in the file."""

    __slots__ = ()


class Body(dict):
    """Attributes and nested blocks. A nested block is a list, because it can be there more than once."""

    line: int = 1

    def __init__(self, line: int = 1) -> None:
        super().__init__()
        self.line = line
        self.lines: dict[str, int] = {}


class Block:
    __slots__ = ("body", "kind", "labels", "line")

    def __init__(self, kind: str, labels: list[str], body: Body, line: int) -> None:
        self.kind, self.labels, self.body, self.line = kind, labels, body, line


class HclError(ValueError):
    pass


def parse(text: str) -> list[Block]:
    """The top-level blocks: resource, data, variable, locals, module, provider, terraform."""
    reader = _Reader(text)
    reader.body("")
    return [Block(kind, labels, inner, inner.line) for kind, labels, inner in reader.top]


class _Reader:
    def __init__(self, text: str) -> None:
        self.text = text
        self.tokens: list[tuple[str, str, int, int]] = []  # kind, text, line, position
        self.at = 0
        self.depth = 0
        self.top: list[tuple[str, list[str], Body]] = []
        self._cut()

    # ---- words --------------------------------------------------------------
    def _cut(self) -> None:
        position, number, text = 0, 1, self.text
        while position < len(text):
            m = TOKEN.match(text, position)
            if m is None:
                raise HclError(f"line {number}: unexpected text")
            kind = m.lastgroup if m.lastgroup != "tag" else "heredoc"
            start, first = position, number
            position = m.end()
            if kind == "heredoc" or m.group("heredoc"):
                end = re.compile(rf"^[ \t]*{re.escape(m.group('tag'))}[ \t]*\r?$", re.M).search(text, position)
                if end is None:
                    raise HclError(f"line {number}: text block without an end")
                self.tokens.append(("string", text[position : end.start()], first, start))
                position = end.end()
            elif kind == "quote":
                position = _end_of_string(text, position)
                self.tokens.append(("string", _plain(text[m.end() : position - 1]), first, start))
            elif kind != "space":
                self.tokens.append((kind or "", m.group(0), first, start))
            number += text.count("\n", start, position)
        self.tokens.append(("end", "", number, len(text)))

    def _peek(self) -> tuple[str, str, int, int]:
        return self.tokens[self.at]

    def _lines(self) -> None:
        while self._peek()[0] == "line":
            self.at += 1

    # ---- structure ----------------------------------------------------------
    def body(self, closing: str) -> Body:
        self.depth += 1
        if self.depth > DEEPEST:
            raise HclError("nested too deeply")
        out = Body(self._peek()[2])
        while True:
            self._lines()
            kind, text, line, _ = self._peek()
            if text == closing and kind == "sign" or kind == "end":
                if (kind == "end") != (closing == ""):
                    raise HclError(f"line {line}: a block isn't closed")
                self.at += 1
                self.depth -= 1
                return out
            if kind not in ("name", "string"):
                raise HclError(f"line {line}: unexpected '{text[:20]}'")
            self.at += 1
            if self._peek()[1] in ("=", ":") and self._peek()[0] == "sign":
                self.at += 1
                out[text], out.lines[text] = self.value(), line
                if self._peek()[1] == ",":
                    self.at += 1
                continue
            labels = []
            while self._peek()[0] in ("name", "string"):
                labels.append(self._peek()[1])
                self.at += 1
            if self._peek()[1] != "{":
                raise HclError(f"line {line}: '{text[:20]}' has no value")
            self.at += 1
            inner = self.body("}")
            inner.line = line
            if closing == "":
                self.top.append((text, labels, inner))
            elif text == "dynamic" and labels:
                out.lines.setdefault(labels[0], line)
                out.setdefault(labels[0], []).extend(inner.get("content", []))
            else:
                out.lines.setdefault(text, line)
                there = out.setdefault(text, [])
                if isinstance(there, list):
                    there.append(inner)

    def value(self) -> Any:
        start = self.at
        found = self._one()
        if not self._ended():  # an operator, a call or an index follows, so the value isn't plain
            self._skip()
            last = self.tokens[self.at]
            return Unknown(self.text[self.tokens[start][3] : last[3]].strip())
        return found

    def _ended(self) -> bool:
        kind, text, _, _ = self._peek()
        return kind in ("line", "end") or kind == "sign" and text in ("}", "]", ")", ",")

    def _skip(self) -> None:
        """To the end of the expression, over everything in brackets."""
        depth = 0
        while True:
            kind, text, _, _ = self._peek()
            if kind == "end" and depth > 0:
                raise HclError("a bracket isn't closed")
            if kind == "end" or depth == 0 and self._ended():
                return
            if kind == "sign" and text in "([{":
                depth += 1
            elif kind == "sign" and text in ")]}":
                depth -= 1
            self.at += 1

    def _one(self) -> Any:
        kind, text, line, _ = self._peek()
        self.at += 1
        if kind == "string":
            return text
        if kind == "number":
            return float(text) if "." in text else int(text)
        if text in ("true", "false", "null") and kind == "name":
            return {"true": True, "false": False, "null": None}[text]
        if text == "jsonencode" and self._peek()[1] == "(":
            self.at += 1
            self._lines()
            inner = self.value()
            self._lines()
            if self._peek()[1] == ")":
                self.at += 1
            return inner
        if text == "[" and kind == "sign":
            return self._list()
        if text == "{" and kind == "sign":
            here, depth = self.at, self.depth
            try:
                found = self.body("}")
            except HclError:  # `{ for x in list : x => y }` or keys in brackets
                self.at, self.depth = here - 1, depth
                self._skip()
                return Unknown("{...}")
            found.line = line
            return found
        self.at -= 1
        begin = self._peek()[3]
        self._skip()
        return Unknown(self.text[begin : self._peek()[3]].strip())

    def _list(self) -> Any:
        out: list[Any] = []
        while True:
            self._lines()
            kind, text, line, _ = self._peek()
            if kind == "end":
                raise HclError(f"line {line}: a list isn't closed")
            if text == "]":
                self.at += 1
                return out
            if text == "for" and kind == "name":
                while self._peek()[1] != "]" and self._peek()[0] != "end":
                    self._skip()
                    if self._peek()[0] == "line" or self._peek()[1] in (",", ")", "}"):
                        self.at += 1
                out.append(Unknown("for"))
                continue
            before = self.at
            out.append(self.value())
            self._lines()
            if self._peek()[1] == ",":
                self.at += 1
            elif self.at == before:
                raise HclError(f"line {line}: unexpected '{text[:20]}'")


def _end_of_string(text: str, position: int) -> int:
    """After the closing quote. `${ ... }` may hold quotes of its own."""
    depth = 0
    while position < len(text):
        letter = text[position]
        if letter == "\\":
            position += 2
            continue
        if text.startswith("${", position) or text.startswith("%{", position):
            depth += 1
            position += 2
            continue
        if letter == "}" and depth:
            depth -= 1
        elif letter == '"' and not depth:
            return position + 1
        elif letter == '"':
            position = _end_of_string(text, position + 1)
            continue
        elif letter == "\n" and not depth:
            break
        position += 1
    raise HclError("a text isn't closed")


def _plain(text: str) -> str:
    whole = re.fullmatch(r"\$\{([^{}]*)\}", text)  # "${var.x}" is the same as var.x
    if whole:
        return Unknown(whole.group(1).strip())
    return text.replace('\\"', '"').replace("\\\\", "\\") if "\\" in text else text
