"""A small HCL (Terraform) and Bicep reader: blocks, attributes and their line numbers.

It is not a full HCL parser: attribute values are kept as the text written in the file, which is
what the rules need (references such as var.client_secret or azuread_service_principal.app.object_id,
literal strings, flags). Strings, ${...} interpolation, heredocs and comments are handled so that
braces inside them do not confuse the block structure.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field

_IDENT = re.compile(r"[A-Za-z_][A-Za-z0-9_\-]*")
_REF = re.compile(r"\b((?:var|local|module|data|azuread_[a-z_]+|azurerm_[a-z_]+|databricks_[a-z_]+)(?:\.[A-Za-z0-9_\-]+)+(?:\[[^\]]*\])?(?:\.[A-Za-z0-9_\-]+)*)")


@dataclass
class HAttr:
    name: str
    raw: str
    line: int
    end_line: int

    def string(self) -> str | None:
        """The value when it is a plain string literal without interpolation."""
        raw = self.raw.strip()
        if len(raw) >= 2 and raw[0] == raw[-1] == '"' and "${" not in raw and raw.count('"') == 2:
            return raw[1:-1]
        return None

    def flag(self) -> bool:
        return self.raw.strip().lower() == "true"

    def refs(self) -> list[str]:
        return _REF.findall(self.raw)


@dataclass
class HBlock:
    type: str
    labels: list[str]
    line: int
    end_line: int = 0
    attrs: dict[str, HAttr] = field(default_factory=dict)
    blocks: list["HBlock"] = field(default_factory=list)

    @property
    def name(self) -> str:
        return self.labels[-1] if self.labels else self.type

    @property
    def address(self) -> str:
        return ".".join([*(["data"] if self.type == "data" else []), *self.labels]) if self.labels else self.type

    def attr(self, name: str) -> HAttr | None:
        return self.attrs.get(name)

    def find(self, *types: str) -> list["HBlock"]:
        """Nested blocks of the given types, at any depth."""
        out = []
        for b in self.blocks:
            if b.type in types:
                out.append(b)
            out.extend(b.find(*types))
        return out

    def all_attrs(self) -> list[HAttr]:
        out = list(self.attrs.values())
        for b in self.blocks:
            out.extend(b.all_attrs())
        return out


class _Reader:
    def __init__(self, text: str):
        self.t = text
        self.n = len(text)
        self.i = 0
        self.line = 1

    def peek(self, k: int = 0) -> str:
        j = self.i + k
        return self.t[j] if j < self.n else ""

    def adv(self, k: int = 1) -> None:
        for _ in range(k):
            if self.i < self.n:
                if self.t[self.i] == "\n":
                    self.line += 1
                self.i += 1

    def skip_ws(self, newlines: bool = True) -> None:
        while self.i < self.n:
            c = self.t[self.i]
            if c in " \t\r" or (newlines and c == "\n"):
                self.adv()
            elif c == "#" or (c == "/" and self.peek(1) == "/"):
                while self.i < self.n and self.t[self.i] != "\n":
                    self.adv()
            elif c == "/" and self.peek(1) == "*":
                self.adv(2)
                while self.i < self.n and not (self.t[self.i] == "*" and self.peek(1) == "/"):
                    self.adv()
                self.adv(2)
            else:
                break

    def string(self, quote: str = '"') -> None:
        """Skip a string literal starting at the opening quote, including ${...} templates."""
        self.adv()
        while self.i < self.n:
            c = self.t[self.i]
            if c == "\\":
                self.adv(2)
            elif c in "$%" and self.peek(1) == "{":
                self.adv(2)
                self.balanced("}")
            elif c == quote:
                self.adv()
                return
            elif c == "\n" and quote == '"':  # unterminated: stop at the end of the line
                return
            else:
                self.adv()

    def heredoc(self) -> bool:
        m = re.match(r"<<-?([A-Za-z_][A-Za-z0-9_]*)[ \t]*\n", self.t[self.i:self.i + 200])
        if not m:
            return False
        marker = m.group(1)
        self.adv(m.end())
        while self.i < self.n:
            end = self.t.find("\n", self.i)
            end = self.n if end < 0 else end
            if self.t[self.i:end].strip() == marker:
                self.adv(end - self.i)
                return True
            self.adv(end - self.i + 1)
        return True

    def balanced(self, closer: str) -> None:
        """Skip to after the matching closer, honouring nested brackets, strings and comments."""
        pairs = {"{": "}", "[": "]", "(": ")"}
        stack = [closer]
        while self.i < self.n and stack:
            c = self.t[self.i]
            if c == '"':
                self.string('"')
            elif c == "#" or (c == "/" and self.peek(1) in "/*"):
                self.skip_ws()
            elif c == "<" and self.peek(1) == "<" and self.heredoc():
                continue
            elif c in pairs:
                stack.append(pairs[c])
                self.adv()
            elif c == stack[-1]:
                stack.pop()
                self.adv()
            else:
                self.adv()

    def expression(self) -> tuple[str, int]:
        """The value of an attribute: up to the end of the line, across brackets, strings and heredocs."""
        start, start_line, end = self.i, self.line, None
        pairs = {"{": "}", "[": "]", "(": ")"}
        while self.i < self.n:
            c = self.t[self.i]
            if c == "\n":
                break
            if c == '"':
                self.string()
            elif c == "#" or (c == "/" and self.peek(1) == "/"):
                end = self.i
                while self.i < self.n and self.t[self.i] != "\n":
                    self.adv()
                break
            elif c == "/" and self.peek(1) == "*":
                self.skip_ws(newlines=False)
            elif c == "<" and self.peek(1) == "<" and self.heredoc():
                break
            elif c in pairs:
                self.adv()
                self.balanced(pairs[c])
            elif c == "}":  # end of the enclosing block on the same line
                break
            else:
                self.adv()
        raw = self.t[start:self.i if end is None else end].rstrip().rstrip(",")
        return raw, start_line

    def body(self, block: HBlock | None, top: bool) -> list[HBlock]:
        blocks: list[HBlock] = []
        while True:
            self.skip_ws()
            if self.i >= self.n:
                return blocks
            c = self.t[self.i]
            if c == "}":
                if top:
                    self.adv()
                    continue
                return blocks
            m = _IDENT.match(self.t, self.i)
            if not m:
                self.adv()  # unexpected character: skip it
                continue
            name, line = m.group(0), self.line
            self.adv(m.end() - self.i)
            self.skip_ws(newlines=False)
            if self.peek() == "=" and self.peek(1) != "=":
                self.adv()
                self.skip_ws(newlines=False)
                raw, _ = self.expression()
                if block is not None:
                    block.attrs[name] = HAttr(name, raw, line, self.line)
                continue
            labels: list[str] = []
            while True:
                self.skip_ws(newlines=False)
                c = self.peek()
                if c == '"':
                    s = self.i
                    self.string()
                    labels.append(self.t[s + 1:self.i - 1])
                    continue
                m2 = _IDENT.match(self.t, self.i)
                if m2 and c != "{":
                    labels.append(m2.group(0))
                    self.adv(m2.end() - self.i)
                    continue
                break
            if self.peek() == "{":
                self.adv()
                child = HBlock(type=name, labels=labels, line=line)
                self.body(child, top=False)
                if self.peek() == "}":
                    self.adv()
                child.end_line = self.line
                (block.blocks if block is not None else blocks).append(child)
            else:  # not a block: skip the rest of the line
                while self.i < self.n and self.t[self.i] != "\n":
                    self.adv()
        return blocks


def parse_hcl(text: str) -> list[HBlock]:
    """Top-level blocks of a Terraform file (resource, data, provider, terraform, module, variable, ...)."""
    reader = _Reader(text.lstrip("\ufeff"))
    return reader.body(None, top=True)


# ---------------------------------------------------------------------------------------------- Bicep

_BICEP_RESOURCE = re.compile(
    r"^[ \t]*(resource|module)[ \t]+([A-Za-z_][A-Za-z0-9_]*)[ \t]+'([^']+)'[ \t]*(?:existing[ \t]*)?=[ \t]*", re.M)


@dataclass
class BicepResource:
    keyword: str  # resource | module
    symbol: str
    type: str  # e.g. Microsoft.DataFactory/factories/linkedservices@2018-06-01, or the module path
    line: int
    end_line: int

    @property
    def resource_type(self) -> str:
        return self.type.split("@")[0]


def bicep_resources(text: str) -> list[BicepResource]:
    """Top-level resource and module declarations with the lines their body spans."""
    out = []
    for m in _BICEP_RESOURCE.finditer(text):
        start = m.end()
        brace = text.find("{", start)
        if brace < 0:
            continue
        depth, j, n = 0, brace, len(text)
        while j < n:
            c = text[j]
            if c == "'":  # Bicep strings use single quotes; '' escapes are rare in resource bodies
                j += 1
                while j < n and text[j] != "'":
                    j += 2 if text[j] == "\\" else 1
            elif c == "/" and j + 1 < n and text[j + 1] == "/":
                j = text.find("\n", j)
                j = n if j < 0 else j
                continue
            elif c == "{":
                depth += 1
            elif c == "}":
                depth -= 1
                if depth == 0:
                    break
            j += 1
        line = text.count("\n", 0, m.start()) + 1
        out.append(BicepResource(m.group(1), m.group(2), m.group(3), line, text.count("\n", 0, j) + 1))
    return out
