"""JSON and YAML parsing that keeps line numbers.

Parsed objects are JDict / JList: ordinary dicts and lists that also carry the line where they start
and end and the line of each key or item, so a finding can point at the exact line. JSON is read
leniently (comments and trailing commas are allowed, as in appsettings.json and VS Code files).
YAML scalars are kept as the text written in the file ("true", "3"): use truthy() to test flags.
"""

from __future__ import annotations

import bisect
import re
from typing import Any, Iterator

import yaml


class ParseError(ValueError):
    def __init__(self, message: str, line: int = 0):
        super().__init__(message)
        self.line = line


class JDict(dict):
    __slots__ = ("line", "end_line", "key_lines")

    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self.line = 0
        self.end_line = 0
        self.key_lines: dict[str, int] = {}

    def line_of(self, key: str) -> int:
        return self.key_lines.get(key, self.line)

    def ci(self, key: str) -> tuple[str | None, Any]:
        """Case-insensitive lookup: (actual key, value), or (None, None)."""
        if key in self:
            return key, self[key]
        low = key.lower()
        for k in self:
            if isinstance(k, str) and k.lower() == low:
                return k, self[k]
        return None, None

    def get_ci(self, key: str, default: Any = None) -> Any:
        k, v = self.ci(key)
        return default if k is None else v


class JList(list):
    __slots__ = ("line", "end_line", "item_lines")

    def __init__(self, *args):
        super().__init__(*args)
        self.line = 0
        self.end_line = 0
        self.item_lines: list[int] = []

    def line_of(self, index: int) -> int:
        return self.item_lines[index] if 0 <= index < len(self.item_lines) else self.line


def truthy(value: Any) -> bool:
    if isinstance(value, bool):
        return value
    if isinstance(value, (int, float)):
        return value != 0
    return isinstance(value, str) and value.strip().strip("'\"").lower() in {"true", "yes", "on", "1", "y"}


def walk(node: Any, path: tuple = (), depth: int = 0) -> Iterator[tuple[tuple, Any, Any, int]]:
    """Every (path, key, value, line) below `node`, depth-first. Lines come from the parent container."""
    if depth > 200:
        return
    if isinstance(node, JDict):
        for k, v in node.items():
            yield path + (k,), k, v, node.line_of(k)
            yield from walk(v, path + (k,), depth + 1)
    elif isinstance(node, JList):
        for i, v in enumerate(node):
            yield path + (i,), i, v, node.line_of(i)
            yield from walk(v, path + (i,), depth + 1)


def dicts(node: Any, depth: int = 0) -> Iterator[JDict]:
    """Every object below (and including) `node`."""
    if depth > 200:
        return
    if isinstance(node, JDict):
        yield node
        for v in node.values():
            yield from dicts(v, depth + 1)
    elif isinstance(node, JList):
        for v in node:
            yield from dicts(v, depth + 1)


# ---------------------------------------------------------------------------------------------- JSON

_WS = re.compile(r"(?:\s+|//[^\n]*|/\*.*?\*/)*", re.S)
_STRING = re.compile(r'"(?:[^"\\]|\\.)*"', re.S)
_NUMBER = re.compile(r"-?(?:0|[1-9]\d*)(?:\.\d+)?(?:[eE][+-]?\d+)?")
_ESCAPES = {'"': '"', "\\": "\\", "/": "/", "b": "\b", "f": "\f", "n": "\n", "r": "\r", "t": "\t"}


class _JsonParser:
    def __init__(self, text: str):
        self.text = text.lstrip("\ufeff")
        self.n = len(self.text)
        self.newlines = [m.start() for m in re.finditer("\n", self.text)]

    def line(self, pos: int) -> int:
        return bisect.bisect_left(self.newlines, pos) + 1

    def ws(self, i: int) -> int:
        return _WS.match(self.text, i).end()

    def fail(self, message: str, i: int):
        raise ParseError(f"{message} at line {self.line(i)}", self.line(i))

    def parse(self) -> Any:
        i = self.ws(0)
        value, i = self.value(i, 0)
        i = self.ws(i)
        if i < self.n:
            self.fail("Unexpected text after the JSON value", i)
        return value

    def value(self, i: int, depth: int) -> tuple[Any, int]:
        if depth > 400:
            self.fail("JSON nested too deeply", i)
        if i >= self.n:
            self.fail("Unexpected end of JSON", i)
        ch = self.text[i]
        if ch == "{":
            return self.obj(i, depth)
        if ch == "[":
            return self.arr(i, depth)
        if ch == '"':
            return self.string(i)
        m = _NUMBER.match(self.text, i)
        if m:
            raw = m.group(0)
            return (float(raw) if any(c in raw for c in ".eE") else int(raw)), m.end()
        for word, val in (("true", True), ("false", False), ("null", None)):
            if self.text.startswith(word, i):
                return val, i + len(word)
        self.fail("Unexpected character in JSON", i)

    def string(self, i: int) -> tuple[str, int]:
        m = _STRING.match(self.text, i)
        if not m:
            self.fail("Unterminated string", i)
        raw = m.group(0)[1:-1]
        if "\\" not in raw:
            return raw, m.end()
        out, k = [], 0
        while k < len(raw):
            c = raw[k]
            if c == "\\" and k + 1 < len(raw):
                e = raw[k + 1]
                if e == "u" and k + 5 < len(raw):
                    try:
                        out.append(chr(int(raw[k + 2:k + 6], 16)))
                        k += 6
                        continue
                    except ValueError:
                        pass
                out.append(_ESCAPES.get(e, e))
                k += 2
            else:
                out.append(c)
                k += 1
        text = "".join(out)
        try:  # surrogate pairs from \uD83D\uDE00
            text = text.encode("utf-16", "surrogatepass").decode("utf-16")
        except UnicodeError:
            pass
        return text, m.end()

    def obj(self, i: int, depth: int) -> tuple[JDict, int]:
        d = JDict()
        d.line = self.line(i)
        i = self.ws(i + 1)
        while True:
            if i >= self.n:
                self.fail("Unterminated object", i)
            if self.text[i] == "}":
                d.end_line = self.line(i)
                return d, i + 1
            if self.text[i] != '"':
                self.fail("Expected a property name", i)
            key_line = self.line(i)
            key, i = self.string(i)
            i = self.ws(i)
            if i >= self.n or self.text[i] != ":":
                self.fail("Expected ':'", i)
            i = self.ws(i + 1)
            value, i = self.value(i, depth + 1)
            d[key] = value
            d.key_lines[key] = key_line
            i = self.ws(i)
            if i < self.n and self.text[i] == ",":
                i = self.ws(i + 1)
            elif i < self.n and self.text[i] != "}":
                self.fail("Expected ',' or '}'", i)

    def arr(self, i: int, depth: int) -> tuple[JList, int]:
        a = JList()
        a.line = self.line(i)
        i = self.ws(i + 1)
        while True:
            if i >= self.n:
                self.fail("Unterminated array", i)
            if self.text[i] == "]":
                a.end_line = self.line(i)
                return a, i + 1
            a.item_lines.append(self.line(i))
            value, i = self.value(i, depth + 1)
            a.append(value)
            i = self.ws(i)
            if i < self.n and self.text[i] == ",":
                i = self.ws(i + 1)
            elif i < self.n and self.text[i] != "]":
                self.fail("Expected ',' or ']'", i)


def parse_json(text: str) -> Any:
    return _JsonParser(text).parse()


# ---------------------------------------------------------------------------------------------- YAML


class _Loader(yaml.SafeLoader):
    pass


def _end_line(node: yaml.Node) -> int:
    end = node.end_mark
    return end.line if end.column == 0 and end.line > node.start_mark.line else end.line + 1


def _convert(node: yaml.Node, memo: dict[int, Any], depth: int = 0) -> Any:
    if id(node) in memo:
        return memo[id(node)]
    if depth > 200:
        return None
    if isinstance(node, yaml.MappingNode):
        d = JDict()
        d.line, d.end_line = node.start_mark.line + 1, _end_line(node)
        memo[id(node)] = d
        merges = []
        for knode, vnode in node.value:
            key = knode.value if isinstance(knode, yaml.ScalarNode) else f"<{knode.tag}>"
            if key == "<<" and knode.tag.endswith(":merge"):
                merges.append(vnode)
                continue
            d[key] = _convert(vnode, memo, depth + 1)
            d.key_lines[key] = knode.start_mark.line + 1
        for vnode in merges:
            for src in (vnode.value if isinstance(vnode, yaml.SequenceNode) else [vnode]):
                merged = _convert(src, memo, depth + 1)
                if isinstance(merged, JDict):
                    for k, v in merged.items():
                        if k not in d:
                            d[k] = v
                            d.key_lines[k] = merged.line_of(k)
        return d
    if isinstance(node, yaml.SequenceNode):
        a = JList()
        a.line, a.end_line = node.start_mark.line + 1, _end_line(node)
        memo[id(node)] = a
        for item in node.value:
            a.item_lines.append(item.start_mark.line + 1)
            a.append(_convert(item, memo, depth + 1))
        return a
    return node.value if isinstance(node, yaml.ScalarNode) else None


def parse_yaml(text: str) -> list[Any]:
    """Every document in the YAML text, converted to JDict / JList / str."""
    docs = []
    try:
        for node in yaml.compose_all(text.lstrip("\ufeff"), Loader=_Loader):
            if node is not None:
                docs.append(_convert(node, {}))
    except yaml.YAMLError as exc:
        mark = getattr(exc, "problem_mark", None) or getattr(exc, "context_mark", None)
        line = mark.line + 1 if mark is not None else 0
        raise ParseError(f"Invalid YAML{f' at line {line}' if line else ''}", line) from None
    except RecursionError:
        raise ParseError("YAML nested too deeply") from None
    return docs
