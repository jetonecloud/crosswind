"""Reading a block's attributes, with the exact place each value sits.

`source.py` answers "which line opens this block". Writing a value into the
code needs more: which characters are the value, and whether they are a
literal at all. This reads that much of HCL and no more.

It understands the structure (attributes, nested blocks, lists, objects) and
four kinds of value: strings without interpolation, numbers, booleans and
`null`. Everything else, `var.size`, `jsonencode(...)`, `cond ? a : b`, a
heredoc, is `Opaque`: we know where it starts and ends and make no claim about
what it evaluates to. That is the line that matters. A value we cannot read is
a value we must not replace.

Nothing here evaluates, writes or runs anything. Text that does not follow the
grammar raises `HclError`, and the caller leaves that file alone.
"""

from __future__ import annotations

import json
import re
from collections.abc import Iterator
from dataclasses import dataclass, field

Value = str | int | float | bool | None

_IDENT = re.compile(r"[^\W\d][\w-]*")
_NUMBER = re.compile(r"-?\d+(?:\.\d+)?(?:[eE][+-]?\d+)?(?![\w.])")
_HEREDOC = re.compile(r"<<-?([^\W\d][\w-]*)[ \t]*\r?\n")
_ESCAPE = re.compile(r'\\(?:([nrt"\\])|u([0-9a-fA-F]{4})|U([0-9a-fA-F]{8}))|\$\$\{|%%\{')
_KEYWORDS: dict[str, Value] = {"true": True, "false": False, "null": None}
_SIMPLE = {"n": "\n", "r": "\r", "t": "\t", '"': '"', "\\": "\\"}
_BLANK = " \t\r\ufeff"
_CLOSERS = {"(": ")", "[": "]", "{": "}"}

#: Expressions nested deeper than this are not something a person wrote.
MAX_DEPTH = 100


class HclError(ValueError):
    """The text is not HCL this can follow."""


@dataclass(frozen=True)
class Scalar:
    """A literal: a plain string, a number, a boolean or `null`."""

    start: int
    end: int
    value: Value


@dataclass(frozen=True)
class Opaque:
    """An expression. Its text is known, its value is not."""

    start: int
    end: int


@dataclass(frozen=True)
class ListNode:
    start: int
    end: int
    items: tuple[Node, ...]


@dataclass(frozen=True)
class Entry:
    """One `key = value` in an object. `key` is `None` if it is computed."""

    start: int
    key: str | None
    value: Node

    @property
    def end(self) -> int:
        return self.value.end


@dataclass(frozen=True)
class ObjectNode:
    start: int
    end: int
    entries: tuple[Entry, ...]


Node = Scalar | Opaque | ListNode | ObjectNode


@dataclass(frozen=True)
class AttributeNode:
    name: str
    start: int
    value: Node


@dataclass
class Body:
    attributes: dict[str, AttributeNode] = field(default_factory=dict)
    blocks: list[Block] = field(default_factory=list)

    def of(self, kind: str) -> list[Block]:
        return [block for block in self.blocks if block.kind == kind]

    def find(self, kind: str, *labels: str) -> Block | None:
        """The one block with this type and these labels."""
        found = [block for block in self.of(kind) if block.labels == labels]
        return found[0] if len(found) == 1 else None


@dataclass(frozen=True)
class Block:
    kind: str
    labels: tuple[str, ...]
    start: int
    body: Body


def parse(text: str) -> Body:
    """Read a whole configuration file."""
    reader = _Reader(text)
    body, position = reader.body(0, 0)
    if position != len(text):
        raise HclError(f"unexpected `}}` on line {line_of(text, position)}")
    return body


def line_of(text: str, position: int) -> int:
    return text.count("\n", 0, position) + 1


def literal(value: Value) -> str:
    """`value` as HCL source."""
    if value is None:
        return "null"
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, int | float):
        return json.dumps(value)
    return '"' + "".join(_escaped(value)) + '"'


def _escaped(value: str) -> Iterator[str]:
    names = {char: f"\\{name}" for name, char in _SIMPLE.items()}
    for index, char in enumerate(value):
        if char in names:
            yield names[char]
        elif char in "$%" and value[index + 1 : index + 2] == "{":
            # `${` starts an interpolation, and doubling the sign is how HCL
            # writes the characters themselves.
            yield char * 2
        elif not char.isprintable():
            yield f"\\u{ord(char):04x}" if ord(char) < 0x10000 else f"\\U{ord(char):08x}"
        else:
            yield char


def _unescape(raw: str) -> str:
    def one(match: re.Match[str]) -> str:
        if match.group(1):
            return _SIMPLE[match.group(1)]
        code = match.group(2) or match.group(3)
        if code:
            try:
                return chr(int(code, 16))
            except (ValueError, OverflowError) as exc:
                raise HclError("bad escape in a string") from exc
        return match.group(0)[1:]

    return _ESCAPE.sub(one, raw)


class _Reader:
    def __init__(self, text: str) -> None:
        self.text = text

    def fail(self, position: int, what: str) -> HclError:
        return HclError(f"{what} on line {line_of(self.text, position)}")

    def char(self, position: int) -> str:
        return self.text[position : position + 1]

    def skip(self, position: int, *, newlines: bool) -> int:
        """Past blanks and comments, and past line ends if asked to."""
        text = self.text
        while position < len(text):
            char = text[position]
            if char in _BLANK or (newlines and char == "\n"):
                position += 1
            elif char == "#" or text.startswith("//", position):
                end = text.find("\n", position)
                position = len(text) if end < 0 else end
            elif text.startswith("/*", position):
                end = text.find("*/", position + 2)
                if end < 0:
                    raise self.fail(position, "unclosed comment")
                position = end + 2
            else:
                break
        return position

    # --- structure --------------------------------------------------------

    def body(self, position: int, depth: int) -> tuple[Body, int]:
        """Attributes and blocks up to a `}` or the end of the text."""
        if depth > MAX_DEPTH:
            raise self.fail(position, "blocks nested too deeply")
        body = Body()
        while True:
            position = self.skip(position, newlines=True)
            if position >= len(self.text) or self.char(position) == "}":
                return body, position
            match = _IDENT.match(self.text, position)
            if match is None:
                raise self.fail(position, "expected a name")
            start, name = position, match.group(0)
            position = self.skip(match.end(), newlines=False)
            if self.char(position) == "=" and self.char(position + 1) != "=":
                position = self.skip(position + 1, newlines=False)
                value = self.expression(position, "}", True, depth + 1)
                if name in body.attributes:
                    raise self.fail(start, f"`{name}` is set twice")
                body.attributes[name] = AttributeNode(name, start, value)
                position = value.end
                continue
            labels: list[str] = []
            while self.char(position) != "{":
                label = _IDENT.match(self.text, position)
                if label is not None:
                    labels.append(label.group(0))
                    position = label.end()
                elif self.char(position) == '"':
                    end = self.string_end(position)
                    labels.append(_unescape(self.text[position + 1 : end - 1]))
                    position = end
                else:
                    raise self.fail(position, f"expected `=` or a block after `{name}`")
                position = self.skip(position, newlines=False)
            inner, position = self.body(position + 1, depth + 1)
            if self.char(position) != "}":
                raise self.fail(start, f"`{name}` block is not closed")
            position += 1
            body.blocks.append(Block(name, tuple(labels), start, inner))

    # --- values -----------------------------------------------------------

    def expression(self, position: int, stops: str, newline_ends: bool, depth: int) -> Node:
        """A value, up to one of `stops` or, where that ends it, a newline.

        A literal only counts as one if nothing follows it: `"a" == var.x`
        starts with a string and is not a string.
        """
        if depth > MAX_DEPTH:
            raise self.fail(position, "expression nested too deeply")
        node = self.simple(position, depth)
        if node is not None:
            after = self.skip(node.end, newlines=not newline_ends)
            char = self.char(after)
            if not char or char in stops or (newline_ends and char == "\n"):
                return node
        end = self.opaque_end(position, stops, newline_ends)
        if end == position:
            raise self.fail(position, "expected a value")
        return Opaque(position, end)

    def simple(self, position: int, depth: int) -> Node | None:
        char = self.char(position)
        if char == '"':
            end = self.string_end(position)
            raw = self.text[position + 1 : end - 1]
            if _has_template(raw):
                return None
            return Scalar(position, end, _unescape(raw))
        if char == "[":
            return self.list_node(position, depth)
        if char == "{":
            return self.object_node(position, depth)
        number = _NUMBER.match(self.text, position)
        if number is not None:
            shown = number.group(0)
            whole = re.fullmatch(r"-?\d+", shown) is not None
            return Scalar(position, number.end(), int(shown) if whole else float(shown))
        word = _IDENT.match(self.text, position)
        if word is not None and word.group(0) in _KEYWORDS:
            return Scalar(position, word.end(), _KEYWORDS[word.group(0)])
        return None

    def is_for(self, position: int) -> bool:
        word = _IDENT.match(self.text, position)
        return word is not None and word.group(0) == "for"

    def list_node(self, start: int, depth: int) -> ListNode | None:
        items: list[Node] = []
        position = self.skip(start + 1, newlines=True)
        if self.is_for(position):
            return None
        while self.char(position) != "]":
            item = self.expression(position, ",]", False, depth + 1)
            items.append(item)
            position = self.skip(item.end, newlines=True)
            if self.char(position) == ",":
                position = self.skip(position + 1, newlines=True)
            elif self.char(position) != "]":
                raise self.fail(start, "list is not closed")
        return ListNode(start, position + 1, tuple(items))

    def object_node(self, start: int, depth: int) -> ObjectNode | None:
        entries: list[Entry] = []
        position = self.skip(start + 1, newlines=True)
        if self.is_for(position):
            return None
        while self.char(position) != "}":
            entry_start = position
            key, position = self.key(position)
            position = self.skip(position, newlines=False)
            if self.char(position) not in ("=", ":"):
                raise self.fail(position, "expected `=` in an object")
            position = self.skip(position + 1, newlines=True)
            value = self.expression(position, ",}", True, depth + 1)
            entries.append(Entry(entry_start, key, value))
            position = self.skip(value.end, newlines=True)
            if self.char(position) == ",":
                position = self.skip(position + 1, newlines=True)
        return ObjectNode(start, position + 1, tuple(entries))

    def key(self, position: int) -> tuple[str | None, int]:
        if self.char(position) == '"':
            end = self.string_end(position)
            raw = self.text[position + 1 : end - 1]
            return (None if _has_template(raw) else _unescape(raw)), end
        word = _IDENT.match(self.text, position)
        if word is not None and self.char(self.skip(word.end(), newlines=False)) in ("=", ":"):
            return word.group(0), word.end()
        end = self.opaque_end(position, "=:,}", True)
        if end == position:
            raise self.fail(position, "expected a key")
        return None, end

    def opaque_end(self, position: int, stops: str, newline_ends: bool) -> int:
        """Where an expression ends, minding brackets, strings and comments."""
        text = self.text
        open_brackets: list[str] = []
        end = position
        while position < len(text):
            char = text[position]
            if not open_brackets and (char in stops or (newline_ends and char == "\n")):
                break
            if char == '"':
                position = end = self.string_end(position)
                continue
            heredoc = _HEREDOC.match(text, position)
            if heredoc is not None:
                position = end = self.heredoc_end(heredoc)
                continue
            if char == "#" or text.startswith(("//", "/*"), position):
                position = self.skip(position, newlines=False)
                continue
            if char in _CLOSERS:
                open_brackets.append(_CLOSERS[char])
            elif char in ")]}" and (not open_brackets or open_brackets.pop() != char):
                raise self.fail(position, f"unexpected `{char}`")
            position += 1
            if not char.isspace():
                end = position
        if open_brackets:
            raise self.fail(position, "unclosed bracket")
        return end

    def heredoc_end(self, opening: re.Match[str]) -> int:
        position = opening.end()
        while position < len(self.text):
            end = self.text.find("\n", position)
            end = len(self.text) if end < 0 else end
            if self.text[position:end].strip() == opening.group(1):
                return end
            position = end + 1
        raise self.fail(opening.start(), "heredoc is not closed")

    def string_end(self, start: int) -> int:
        """Past the closing quote, through any `${ ... }` with its own quotes."""
        text = self.text
        position = start + 1
        while position < len(text):
            char = text[position]
            if char == "\\":
                position += 2
            elif text.startswith(("$${", "%%{"), position):
                position += 3
            elif text.startswith(("${", "%{"), position):
                position = self.template_end(position + 2)
            elif char == '"':
                return position + 1
            elif char == "\n":
                break
            else:
                position += 1
        raise self.fail(start, "string is not closed")

    def template_end(self, position: int) -> int:
        depth = 1
        while position < len(self.text):
            char = self.text[position]
            if char == '"':
                position = self.string_end(position)
                continue
            depth += {"{": 1, "}": -1}.get(char, 0)
            position += 1
            if not depth:
                return position
        raise self.fail(position, "interpolation is not closed")


def _has_template(raw: str) -> bool:
    """Is anything in this string evaluated? `$$${` is unclear, so it counts."""
    if re.search(r"\$\$\$\{|%%%\{", raw):
        return True
    return re.search(r"[$%]\{", raw.replace("$${", "").replace("%%{", "")) is not None


__all__ = [
    "AttributeNode",
    "Block",
    "Body",
    "Entry",
    "HclError",
    "ListNode",
    "Node",
    "ObjectNode",
    "Opaque",
    "Scalar",
    "Value",
    "line_of",
    "literal",
    "parse",
]
