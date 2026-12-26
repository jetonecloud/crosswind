"""Writing drift into the code: the edits that make the `.tf` files agree.

Half of what Crosswind recommends is "update the code". This works out what
that means, attribute by attribute, from a JSON report and the configuration
it was made from, and gives back a patch. It changes no file. `git apply`
does that, after somebody has read it.

The rule everything here follows: **an edit is only made when the code proves
it is the right one.** The literal in the code has to be the value the state
had. If it is an expression, if two blocks could be the one, if the block
makes several instances, if several workspaces or modules share the code, or
if the report does not have the whole value, the change is handed back as one
to make by hand, with the reason. A patch that is quietly wrong would be
worse than none: it would be reviewed as a formality.

What it relies on:

- State paths index into lists (`ingress.0.from_port`), but most nested blocks
  are sets, whose order in state has nothing to do with the code. So a block
  is found by the values it had, never by its number.
- A module's own code belongs to everybody who calls it, so it is not edited.
  When it only passes on an input, the `module` block that sets that input is
  the stack's, and the edit goes there.
- Two spellings of one value are the same value: Terraform converts `"8080"`
  and `8080` to whatever the provider asked for.
"""

from __future__ import annotations

import re
from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass, field, replace
from enum import Enum
from pathlib import Path
from typing import Any

from crosswind.core import hcl
from crosswind.core.accept import findings_in, select
from crosswind.core.findings import DriftKind, Recommendation
from crosswind.core.hcl import (
    Block,
    Body,
    Entry,
    HclError,
    ListNode,
    Node,
    ObjectNode,
    Opaque,
    Scalar,
)
from crosswind.core.source import (
    CONFIG_SUFFIXES,
    Declaration,
    Locator,
    Trace,
    repository_prefix,
)

EXIT_DONE = 0
EXIT_BY_HAND = 1

_VARIABLE = re.compile(r"var\.([^\W\d][\w-]*)")
_BARE_KEY = re.compile(r"[^\W\d][\w-]*")
_NUMERIC = re.compile(r"-?\d+(\.\d+)?")


class Status(Enum):
    #: The patch makes this change.
    EDITED = "edited"
    #: The code has the new value already.
    ALREADY = "already"
    #: Somebody has to make this change, and `note` says why.
    BY_HAND = "by_hand"


@dataclass(frozen=True)
class Change:
    """One drifted attribute, as the report recorded it."""

    path: str
    before: Any
    after: Any
    redacted: bool = False

    @property
    def steps(self) -> tuple[str, ...]:
        return tuple(self.path.split("."))


@dataclass(frozen=True)
class Item:
    """What became of one change."""

    change: Change
    status: Status
    note: str | None = None
    #: The file, relative to the root of the patch, and the line in it.
    file: str | None = None
    line: int | None = None


@dataclass(frozen=True)
class Adoption:
    """One finding and what became of each of its changes."""

    finding: Mapping[str, Any]
    items: tuple[Item, ...]

    @property
    def id(self) -> str:
        return str(self.finding.get("id"))

    def of(self, status: Status) -> tuple[Item, ...]:
        return tuple(item for item in self.items if item.status is status)


@dataclass(frozen=True)
class FileChange:
    path: str
    before: str
    after: str


@dataclass(frozen=True)
class Plan:
    """Everything a renderer needs."""

    adoptions: tuple[Adoption, ...]
    files: tuple[FileChange, ...]
    #: Findings nobody named, whose recommendation is not to update the code.
    left_alone: tuple[Mapping[str, Any], ...] = ()

    def items(self, status: Status) -> tuple[Item, ...]:
        return tuple(item for adoption in self.adoptions for item in adoption.of(status))

    @property
    def exit_code(self) -> int:
        return EXIT_BY_HAND if self.items(Status.BY_HAND) else EXIT_DONE


@dataclass(frozen=True)
class _Edit:
    start: int
    end: int
    text: str


class _ByHand(Exception):  # noqa: N818 - an answer, not an error
    """This change cannot be made safely, and this is why."""


def adopt(report: Mapping[str, Any], root: Path, wanted: Sequence[str] = ()) -> Plan:
    """Plan the edits for `wanted`, or for every finding to update the code for.

    Without names, only findings whose recommendation is `update_code` are
    taken. A security group open to the internet is drift too, and writing
    that into the code should take somebody asking for it by name. Accepted
    findings are left out as well: they have been decided on.
    """
    everything = findings_in(report)
    if wanted:
        chosen = _unique(select(report, name) for name in wanted)
        left_alone: list[Mapping[str, Any]] = []
    else:
        current = [item for item in everything if not _accepted(item)]
        chosen = [item for item in current if _to_update(item)]
        left_alone = [item for item in current if not _to_update(item)]

    planner = _Planner(report, root)
    adoptions = tuple(planner.finding(item) for item in chosen)
    return Plan(adoptions, planner.files(), tuple(left_alone))


def _unique(findings: Iterable[Mapping[str, Any]]) -> list[Mapping[str, Any]]:
    return list({str(item.get("id")): item for item in findings}.values())


def _to_update(finding: Mapping[str, Any]) -> bool:
    return finding.get("recommendation") == Recommendation.UPDATE_CODE.value


def _accepted(finding: Mapping[str, Any]) -> bool:
    acceptance = finding.get("acceptance")
    return isinstance(acceptance, dict) and acceptance.get("status") == "active"


@dataclass
class _Source:
    """One configuration file and the edits planned for it."""

    path: Path
    label: str
    text: str
    body: Body
    edits: list[_Edit] = field(default_factory=list)


@dataclass
class _Work:
    """The edits and answers of one finding, before they are committed."""

    items: list[Item] = field(default_factory=list)
    edits: list[tuple[_Source, _Edit]] = field(default_factory=list)

    def done(
        self, source: _Source, changes: Iterable[Change], position: int, status: Status
    ) -> None:
        line = hcl.line_of(source.text, position)
        self.items.extend(Item(change, status, None, source.label, line) for change in changes)

    def by_hand(
        self,
        changes: Iterable[Change],
        note: str,
        source: _Source | None = None,
        position: int = 0,
    ) -> None:
        label = source.label if source else None
        line = hcl.line_of(source.text, position) if source else None
        self.items.extend(Item(change, Status.BY_HAND, note, label, line) for change in changes)


class _Planner:
    def __init__(self, report: Mapping[str, Any], root: Path) -> None:
        self.root = root.resolve()
        # `git apply` reads paths from the top of the repository, wherever it
        # is run, and silently skips what does not match.
        self.prefix = repository_prefix(root) or ""
        self.locator = Locator(root)
        self.sources: dict[Path, _Source] = {}
        stacks = report.get("stacks")
        self.stacks: dict[str, Mapping[str, Any]] = {
            str(item["path"]): item
            for item in (stacks if isinstance(stacks, list) else [])
            if isinstance(item, dict) and "path" in item
        }

    # --- one finding ------------------------------------------------------

    def finding(self, finding: Mapping[str, Any]) -> Adoption:
        changes = _changes(finding)
        work = _Work()
        try:
            self._plan(finding, changes, work)
            self._commit(work)
        except _ByHand as exc:
            where = work.items[0] if work.items else None
            work = _Work()
            work.by_hand(changes, str(exc))
            if where is not None and where.file:
                work.items = [replace(i, file=where.file, line=where.line) for i in work.items]
        order = {change.path: index for index, change in enumerate(changes)}
        items = sorted(work.items, key=lambda item: order[item.change.path])
        return Adoption(finding, tuple(items))

    def _plan(self, finding: Mapping[str, Any], changes: list[Change], work: _Work) -> None:
        if finding.get("drift_kind") == DriftKind.DELETED.value:
            raise _ByHand(
                "the resource is gone. Remove its block, or let Terraform create it again"
            )
        stack = self._stack(str(finding.get("stack", "")))
        address = str(finding["address"])
        if "[" in address:
            raise _ByHand("one block makes several instances, and an edit would change them all")
        trace = self._trace(stack, address)
        if trace is None or trace.declaration is None:
            raise _ByHand("the block that declares it was not found in the code under --path")
        source, block = self._block(
            trace.declaration, trace.address.mode, trace.address.resource_type, trace.address.name
        )
        for name in ("count", "for_each"):
            if name in block.body.attributes:
                raise _ByHand(f"the block uses `{name}`, and an edit would change every instance")

        usable = [change for change in changes if not change.redacted]
        work.by_hand(
            [change for change in changes if change.redacted],
            "the report leaves the value out, because it is sensitive or long",
            source,
            block.start,
        )
        usable = self._tags_all(usable, work, source, block)
        self._body(_Place(source, trace, len(trace.directories) - 1), block, usable, work)

    def _stack(self, label: str) -> Path:
        """The directory a stack's label names, if its code is its own."""
        result = self.stacks.get(label, {})
        workspace = result.get("workspace")
        directory = label
        if isinstance(workspace, str) and label.endswith(f"@{workspace}"):
            directory = label.removesuffix(f"@{workspace}")
        shared = bool(result.get("unchecked_workspaces")) or any(
            other != label and other.startswith(f"{directory}@") for other in self.stacks
        )
        if shared or directory != label:
            raise _ByHand(
                "the stack's workspaces share this code, and an edit would change them all"
            )
        path = (self.root / directory).resolve()
        if not path.is_dir() or not path.is_relative_to(self.root):
            raise _ByHand(f"there is no `{directory}` under --path. Give the path that was scanned")
        return path

    def _trace(self, stack: Path, address: str) -> Trace | None:
        try:
            return self.locator.trace(stack, address)
        except (OSError, ValueError, RecursionError) as exc:
            raise _ByHand("the stack's code could not be read") from exc

    def _block(self, declaration: Declaration, kind: str, *labels: str) -> tuple[_Source, Block]:
        source = self._source(declaration.file)
        block = source.body.find(kind, *labels)
        if block is None:
            raise _ByHand(f"`{source.label}` does not have exactly one block for it")
        return source, block

    def _source(self, path: Path) -> _Source:
        resolved = path.resolve()
        if resolved in self.sources:
            return self.sources[resolved]
        if not resolved.is_relative_to(self.root):
            raise _ByHand("its code is outside --path")
        relative = resolved.relative_to(self.root).as_posix()
        label = f"{self.prefix}/{relative}" if self.prefix else relative
        if path.name.endswith(".json"):
            raise _ByHand(f"`{label}` is JSON, which this does not edit")
        if not label.isprintable() or '"' in label or "\\" in label:
            raise _ByHand("its file has a name that a patch cannot carry")
        try:
            # Decoded by hand: text mode would turn CRLF into LF, and the
            # patch has to match the file byte for byte.
            text = resolved.read_bytes().decode("utf-8")
            body = hcl.parse(text)
        except (OSError, UnicodeDecodeError, HclError, RecursionError) as exc:
            raise _ByHand(f"`{label}` could not be read: {exc}") from exc
        source = _Source(resolved, label, text, body)
        self.sources[resolved] = source
        return source

    # --- blocks -----------------------------------------------------------

    def _tags_all(
        self, changes: list[Change], work: _Work, source: _Source, block: Block
    ) -> list[Change]:
        """Drop `tags_all.X` where `tags.X` says the same.

        The AWS provider reports every tag twice: as written, and merged with
        its `default_tags`. The second is computed and is never in the code.
        """
        own = {change.path: change for change in changes if change.path.startswith("tags.")}
        kept: list[Change] = []
        for change in changes:
            if not change.path.startswith("tags_all."):
                kept.append(change)
                continue
            twin = own.get("tags." + change.path.removeprefix("tags_all."))
            if twin is None or not _same(twin.after, change.after):
                work.by_hand(
                    [change], "it comes from the provider's `default_tags`", source, block.start
                )
        return kept

    def _body(self, place: _Place, block: Block, changes: list[Change], work: _Work) -> None:
        """Place each change in a block's attributes or its nested blocks."""
        source = place.source
        by_name: dict[str, list[Change]] = {}
        for change in changes:
            by_name.setdefault(place.rest(change)[0], []).append(change)

        for name, group in by_name.items():
            attribute = block.body.attributes.get(name)
            nested = block.body.of(name)
            if attribute is not None:
                inner = place.into(1)
                if (
                    len(group) == 1
                    and not place.depth
                    and not inner.rest(group[0])
                    and group[0].after is None
                    and _same_node(attribute.value, group[0].before)
                ):
                    self._unset(source, attribute.start, attribute.value, group[0], work)
                else:
                    self._value(inner, attribute.value, group, work)
            elif any(inner.labels == (name,) for inner in block.body.of("dynamic")):
                work.by_hand(group, f"the `{name}` blocks are `dynamic`", source, block.start)
            elif nested:
                self._nested(place, block, nested, group, work)
            else:
                work.by_hand(
                    group,
                    f"`{name}` is not set in the block. The provider may compute it",
                    source,
                    block.start,
                )

    def _nested(
        self, place: _Place, block: Block, nested: list[Block], changes: list[Change], work: _Work
    ) -> None:
        """Find which nested block each index in the state is."""
        name = nested[0].kind
        inner = place.into(2)
        by_index: dict[str, list[Change]] = {}
        for change in changes:
            rest = place.rest(change)
            by_index.setdefault(rest[1] if len(rest) > 2 else "", []).append(change)

        picks: dict[str, Block] = {}
        for index, group in by_index.items():
            if not index.isdigit():
                work.by_hand(group, f"`{name}` is not laid out as expected", place.source)
                continue
            for value, word in (("before", "added"), ("after", "removed")):
                if len(group) > 1 and all(getattr(change, value) is None for change in group):
                    note = f"a whole `{name}` block was {word}"
                    work.by_hand(group, note, place.source, block.start)
                    break
            else:
                fitting = [
                    candidate
                    for candidate in nested
                    if all(_fits(candidate.body, inner.rest(c), c) for c in group)
                ]
                if len(fitting) == 1:
                    left = len(fitting[0].body.attributes) - len(group)
                    if left <= 0 and all(change.after is None for change in group):
                        note = f"a whole `{name}` block was removed, or everything in it"
                        work.by_hand(group, note, place.source, fitting[0].start)
                        continue
                    picks[index] = fitting[0]
                    continue
                note = (
                    f"{len(fitting)} `{name}` blocks could be the one"
                    if fitting
                    else f"no `{name}` block has the values the state had"
                )
                work.by_hand(group, note, place.source, block.start)

        for index, found in picks.items():
            if sum(other is found for other in picks.values()) > 1:
                note = f"it is not clear which `{name}` block this is"
                work.by_hand(by_index[index], note, place.source, found.start)
            else:
                self._body(inner, found, by_index[index], work)

    # --- values -----------------------------------------------------------

    def _unset(self, source: _Source, start: int, value: Node, change: Change, work: _Work) -> None:
        """The attribute has no value any more, so its line goes."""
        line = _whole_line(source.text, start, value.end)
        edit = _Edit(*line, "") if line else _Edit(value.start, value.end, "null")
        work.edits.append((source, edit))
        work.done(source, [change], start, Status.EDITED)

    def _value(self, place: _Place, node: Node, changes: list[Change], work: _Work) -> None:
        """Change a value that is somewhere under `node`."""
        source = place.source
        if isinstance(node, Opaque):
            self._expression(place, node, changes, work)
            return
        if place.depth:
            work.by_hand(
                changes,
                "it is set inside a module, and an edit would change every use of the module",
                source,
                node.start,
            )
            return
        if isinstance(node, Scalar):
            for change in changes:
                self._scalar(place, node, change, work)
        elif isinstance(node, ListNode):
            self._list(place, node, changes, work)
        else:
            self._object(place, node, changes, work)

    def _expression(self, place: _Place, node: Opaque, changes: list[Change], work: _Work) -> None:
        shown = _short(place.source.text[node.start : node.end])
        variable = _VARIABLE.fullmatch(place.source.text, node.start, node.end)
        if variable is None or not place.depth:
            work.by_hand(
                changes, f"it is set by an expression: `{shown}`", place.source, node.start
            )
            return

        name = variable.group(1)
        if self._uses(place.trace.directories[place.depth], name) != 1:
            note = f"the module uses its input `{name}` in more than one place"
            work.by_hand(changes, note, place.source, node.start)
            return
        module = place.trace.address.modules[place.depth - 1]
        source, call = self._block(place.trace.calls[place.depth - 1], "module", module)
        if {"count", "for_each"} & call.body.attributes.keys():
            note = "the module is called several times by one block"
            work.by_hand(changes, note, source, call.start)
            return
        given = call.body.attributes.get(name)
        if given is None:
            note = f"the module call does not set `{name}`, so the module's default applies"
            work.by_hand(changes, note, source, call.start)
            return
        self._value(
            replace(place, source=source, depth=place.depth - 1), given.value, changes, work
        )

    def _uses(self, directory: Path, name: str) -> int:
        """How often a module's code mentions an input, comments included."""
        pattern = re.compile(rf"\bvar\.{re.escape(name)}(?![\w-])")
        try:
            return sum(
                len(pattern.findall(file.read_text(encoding="utf-8", errors="replace")))
                for file in sorted(directory.iterdir())
                if file.is_file() and file.name.endswith(CONFIG_SUFFIXES)
            )
        except OSError as exc:
            raise _ByHand("the module's code could not be read") from exc

    def _scalar(self, place: _Place, node: Scalar, change: Change, work: _Work) -> None:
        source = place.source
        if place.rest(change):
            work.by_hand([change], "the code has a single value here", source, node.start)
        elif _same(node.value, change.after):
            work.done(source, [change], node.start, Status.ALREADY)
        elif not _same(node.value, change.before):
            work.by_hand([change], _mismatch(source, node), source, node.start)
        else:
            text = _spelled(change.after, like=node)
            work.edits.append((source, _Edit(node.start, node.end, text)))
            work.done(source, [change], node.start, Status.EDITED)

    def _list(self, place: _Place, node: ListNode, changes: list[Change], work: _Work) -> None:
        source = place.source
        plain = all(len(rest) == 1 and rest[0].isdigit() for rest in map(place.rest, changes))
        if not plain:
            if len(node.items) == 1 and all(place.rest(c)[:1] == ("0",) for c in changes):
                self._value(place.into(1), node.items[0], changes, work)
            else:
                work.by_hand(changes, "it is inside a list of objects", source, node.start)
            return

        swaps: dict[int, str] = {}
        gone: set[int] = set()
        added: list[str] = []
        done: list[Change] = []
        for change in changes:
            values = [item.value if isinstance(item, Scalar) else _UNKNOWN for item in node.items]
            if change.before is None:
                if any(_same(value, change.after) for value in values):
                    work.done(source, [change], node.start, Status.ALREADY)
                else:
                    added.append(_spelled(change.after))
                    done.append(change)
                continue
            index = _index_of(values, change.before, int(place.rest(change)[0]), swaps, gone)
            if index is None:
                if change.after is not None and any(_same(v, change.after) for v in values):
                    work.done(source, [change], node.start, Status.ALREADY)
                else:
                    work.by_hand([change], _mismatch(source, node), source, node.start)
                continue
            done.append(change)
            if change.after is None:
                gone.add(index)
            else:
                swaps[index] = _spelled(change.after, like=node.items[index])
        spans = [(item.start, item.end) for item in node.items]
        self._container(source, node, spans, (swaps, gone, added), done, work)

    def _object(self, place: _Place, node: ObjectNode, changes: list[Change], work: _Work) -> None:
        source = place.source
        swaps: dict[int, str] = {}
        gone: set[int] = set()
        added: list[str] = []
        done: list[Change] = []
        inside: dict[int, list[Change]] = {}
        computed = any(entry.key is None for entry in node.entries)
        flat = all(isinstance(entry.value, Scalar | Opaque) for entry in node.entries)
        for change in changes:
            index, used = _entry_for(node.entries, place.rest(change))
            if index is None:
                if change.after is None:
                    work.done(source, [change], node.start, Status.ALREADY)
                elif change.before is not None or computed or not flat:
                    work.by_hand([change], _mismatch(source, node), source, node.start)
                else:
                    key = ".".join(place.rest(change))
                    added.append(_new_entry(source.text, node, key, _spelled(change.after)))
                    done.append(change)
                continue
            entry = node.entries[index]
            whole = used == len(place.rest(change))
            if whole and change.after is None and _same_node(entry.value, change.before):
                gone.add(index)
                done.append(change)
            elif (
                whole
                and isinstance(entry.value, Scalar)
                and _same(entry.value.value, change.before)
                and not _same(entry.value.value, change.after)
            ):
                text = source.text[entry.start : entry.value.start]
                swaps[index] = text + _spelled(change.after, like=entry.value)
                done.append(change)
            else:
                inside.setdefault(index, []).append(change)
        for index, group in inside.items():
            _, used = _entry_for(node.entries, place.rest(group[0]))
            self._value(place.into(used), node.entries[index].value, group, work)
        spans = [(entry.start, entry.end) for entry in node.entries]
        self._container(source, node, spans, (swaps, gone, added), done, work)

    def _container(
        self,
        source: _Source,
        node: ListNode | ObjectNode,
        spans: list[tuple[int, int]],
        what: tuple[dict[int, str], set[int], list[str]],
        changes: list[Change],
        work: _Work,
    ) -> None:
        if not changes:
            return
        edits = _rewrite(source.text, node, spans, *what)
        if edits is None:
            note = "the list is laid out in a way this does not edit"
            work.by_hand(changes, note, source, node.start)
            return
        work.edits.extend((source, edit) for edit in edits)
        work.done(source, changes, node.start, Status.EDITED)

    # --- the result -------------------------------------------------------

    def _commit(self, work: _Work) -> None:
        """Keep a finding's edits, if together they still make sense."""
        planned: dict[Path, list[_Edit]] = {}
        for source, edit in work.edits:
            planned.setdefault(source.path, list(source.edits)).append(edit)
        for path, edits in planned.items():
            try:
                hcl.parse(_edited(self.sources[path].text, edits))
            except (HclError, RecursionError) as exc:
                raise _ByHand("it overlaps another change to the same code") from exc
        for path, edits in planned.items():
            self.sources[path].edits = edits

    def files(self) -> tuple[FileChange, ...]:
        changed = [
            FileChange(source.label, source.text, _edited(source.text, source.edits))
            for source in self.sources.values()
            if source.edits
        ]
        return tuple(sorted(changed, key=lambda item: item.path))


@dataclass(frozen=True)
class _Place:
    """Where in the code we are, and how much of a change's path that used up."""

    source: _Source
    trace: Trace
    #: How many modules deep this code is. Zero is the stack's own.
    depth: int
    used: int = 0

    def into(self, steps: int) -> _Place:
        return replace(self, used=self.used + steps)

    def rest(self, change: Change) -> tuple[str, ...]:
        return change.steps[self.used :]


#: Stands for a list element that is an expression. Equal to nothing.
_UNKNOWN = object()


def _changes(finding: Mapping[str, Any]) -> list[Change]:
    raw = finding.get("changes")
    return [
        Change(
            path=str(item.get("path")),
            before=item.get("before"),
            after=item.get("after"),
            redacted=bool(item.get("redacted") or item.get("provider_sensitive")),
        )
        for item in (raw if isinstance(raw, list) else [])
        if isinstance(item, dict)
    ]


def _plain(value: Any) -> str | None:
    if value is None:
        return None
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, float) and value.is_integer():
        return str(int(value))
    return str(value)


def _same(one: Any, other: Any) -> bool:
    """The same value to Terraform, which converts between spellings."""
    return one is not _UNKNOWN and other is not _UNKNOWN and _plain(one) == _plain(other)


def _same_node(node: Node, value: Any) -> bool:
    return isinstance(node, Scalar) and _same(node.value, value)


def _spelled(value: Any, like: Node | None = None) -> str:
    """`value` as source, bare if the literal it replaces was bare."""
    if isinstance(value, str) and isinstance(like, Scalar):
        old = like.value
        if isinstance(old, bool) and value in ("true", "false"):
            return value
        if isinstance(old, int | float) and not isinstance(old, bool) and _NUMERIC.fullmatch(value):
            return value
    text = hcl.literal(value)
    try:
        written = hcl.parse(f"x = {text}\n").attributes["x"].value
    except HclError:
        written = None
    if written is None or not _same_node(written, value):
        raise _ByHand("the new value cannot be written as a plain literal")
    return text


def _mismatch(source: _Source, node: Node) -> str:
    shown = _short(source.text[node.start : node.end])
    return f"the code says `{shown}`, which is not what the state had"


def _short(text: str, limit: int = 60) -> str:
    joined = " ".join(text.split()).replace("`", "'")
    return joined if len(joined) <= limit else joined[: limit - 3] + "..."


def _index_of(
    values: Sequence[Any], wanted: Any, hint: int, swaps: Mapping[int, str], gone: set[int]
) -> int | None:
    """Which element had the value `wanted`: the one at `hint`, or the only one."""
    free = [
        index
        for index, value in enumerate(values)
        if _same(value, wanted) and index not in swaps and index not in gone
    ]
    if hint in free:
        return hint
    return free[0] if len(free) == 1 else None


def _entry_for(entries: Sequence[Entry], rest: Sequence[str]) -> tuple[int | None, int]:
    """The entry a path leads to, and how many steps its key takes up.

    A map key can have dots in it (`kubernetes.io/name`), which the path does
    not mark, so the longest key that fits wins.
    """
    for used in range(len(rest), 0, -1):
        key = ".".join(rest[:used])
        for index, entry in enumerate(entries):
            if entry.key == key:
                return index, used
    return None, 0


def _fits(body: Body, rest: tuple[str, ...], change: Change) -> bool:
    """Could this block be the one that had `change.before`?

    Only a literal with another value says no. What we cannot read says
    maybe, so that it keeps two candidates from looking like one.
    """
    if not rest:
        return False
    attribute = body.attributes.get(rest[0])
    if attribute is not None:
        return _could_be(attribute.value, rest[1:], change)
    nested = body.of(rest[0])
    return not nested or any(_fits(inner.body, rest[2:], change) for inner in nested)


def _could_be(node: Node, rest: tuple[str, ...], change: Change) -> bool:
    if isinstance(node, Opaque):
        return True
    if isinstance(node, Scalar):
        return not rest and (_same(node.value, change.before) or _same(node.value, change.after))
    if change.before is None:
        return True
    if isinstance(node, ListNode):
        return any(_could_be(item, rest[1:], change) for item in node.items)
    index, used = _entry_for(node.entries, rest)
    if index is None:
        return any(entry.key is None for entry in node.entries)
    return _could_be(node.entries[index].value, rest[used:], change)


# --- editing text ---------------------------------------------------------


def _edited(text: str, edits: Sequence[_Edit]) -> str:
    ordered = sorted(edits, key=lambda edit: (edit.start, edit.end))
    pieces: list[str] = []
    position = 0
    for edit in ordered:
        if edit.start < position:
            raise HclError("two edits overlap")
        pieces.extend((text[position : edit.start], edit.text))
        position = edit.end
    return "".join([*pieces, text[position:]])


def _line_start(text: str, position: int) -> int:
    return text.rfind("\n", 0, position) + 1


def _whole_line(text: str, start: int, end: int) -> tuple[int, int] | None:
    """The full lines `start` to `end` are on, if nothing else is on them.

    A comma after it goes too, and so does a comment on the same line, which
    was about the thing being removed.
    """
    first = _line_start(text, start)
    rest = re.compile(r"[ \t]*,?[ \t]*(?:(?:#|//)[^\n]*)?\r?(?:\n|$)").match(text, end)
    if text[first:start].strip() or rest is None:
        return None
    return first, rest.end()


def _rewrite(
    text: str,
    node: ListNode | ObjectNode,
    spans: Sequence[tuple[int, int]],
    swaps: Mapping[int, str],
    gone: set[int],
    added: Sequence[str],
) -> list[_Edit] | None:
    """Change, remove and add elements, keeping the layout. `None` if unsure."""
    swapped = [_Edit(*spans[index], new) for index, new in swaps.items()]
    if not gone and not added:
        return swapped

    inside = text[node.start + 1 : node.end - 1]
    if "\n" not in inside or not spans:
        if inside.strip() and not spans or "/*" in inside:
            return None  # A comment, which rewriting would lose.
        kept = [
            swaps.get(index, text[start:end])
            for index, (start, end) in enumerate(spans)
            if index not in gone
        ]
        joined = ", ".join([*kept, *added])
        padding = " " if isinstance(node, ObjectNode) and joined else ""
        opening, closing = text[node.start], text[node.end - 1]
        whole = f"{opening}{padding}{joined}{padding}{closing}"
        return [_Edit(node.start, node.end, whole)]

    lines = [_whole_line(text, *span) for span in spans]
    known = [line for line in lines if line is not None]
    if len(known) != len(lines) or any(a[1] > b[0] for a, b in zip(known, known[1:], strict=False)):
        return None
    edits = swapped + [_Edit(*known[index], "") for index in sorted(gone)]
    if not added:
        return edits

    closing_line = _line_start(text, node.end - 1)
    if text[closing_line : node.end - 1].strip():
        return None
    last_start, last_end = spans[-1]
    indent = text[_line_start(text, last_start) : last_start]
    comma = re.compile(r"[ \t]*,").match(text, last_end) is not None
    is_list = isinstance(node, ListNode)
    kept_indexes = [index for index in range(len(spans)) if index not in gone]
    if is_list and not comma and kept_indexes and kept_indexes[-1] == len(spans) - 1:
        if len(spans) - 1 in swaps:
            edits = [edit for edit in edits if edit.start != last_start]
            edits.append(_Edit(last_start, last_end, swaps[len(spans) - 1] + ","))
        else:
            edits.append(_Edit(last_end, last_end, ","))
    end_of_line = "\r\n" if "\r\n" in inside else "\n"
    tail = "," if is_list or comma else ""
    new = "".join(f"{indent}{item}{tail}{end_of_line}" for item in added)
    return [*edits, _Edit(closing_line, closing_line, new)]


def _new_entry(text: str, node: ObjectNode, key: str, value: str) -> str:
    """`key = value`, spelled and lined up like the entry above it."""
    quoted = any(text[entry.start] == '"' for entry in node.entries)
    name = key if _BARE_KEY.fullmatch(key) and not quoted else hcl.literal(key)
    if node.entries and "\n" in text[node.start : node.end]:
        last = node.entries[-1]
        head = re.fullmatch(r"(.*?\s*)([=:])(\s*)", text[last.start : last.value.start], re.S)
        if head is not None and len(name) < len(head.group(1)):
            return f"{name.ljust(len(head.group(1)))}{head.group(2)}{head.group(3)}{value}"
    return f"{name} = {value}"


__all__ = [
    "Adoption",
    "Change",
    "FileChange",
    "Item",
    "Plan",
    "Status",
    "adopt",
]
