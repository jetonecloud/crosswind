"""Where in the code a drifted resource is declared.

A finding says `module.network.aws_security_group.api` drifted in
`infra/prod`. The person who has to act on it wants the file and the line,
whether they are reverting the change by hand or writing it into the code.
This module finds them, by reading the configuration and nothing else.

It is **not** an HCL parser, and does not try to be one. It scans each file
for the top-level block headers it cares about — `resource`, `data` and
`module` — keeping track of strings, comments, heredocs and brace depth so a
`resource "x" "y"` inside a string or a nested block is not mistaken for one.
That is enough to answer "which line opens this block", and a real parser
would be a dependency for a feature that is only ever a pointer.

Three rules:

- **A location is a pointer, never a verdict.** Nothing here changes what is
  reported, how it is scored or whether a stack counts as checked. Every
  failure — an unreadable file, a module from the registry, a block we did not
  recognise — degrades to a less precise location or to none.
- **Say how precise it is.** A location is `resource` when we found the block
  itself, `module` when the closest we could get is the `module` call that
  creates it (a registry or git source we do not have), and `stack` when we
  found neither and can only name the stack's main file.
- **Read-only.** Files are opened for reading. Nothing is written, nothing is
  run, and a module source outside the scan root is not followed.
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from pathlib import Path

from crosswind.core.findings import SourceLocation

#: The files Terraform and OpenTofu read configuration from.
CONFIG_SUFFIXES = (".tf", ".tofu", ".tf.json", ".tofu.json")

#: How deep `module` calls are followed. Real configurations rarely nest past
#: three; the limit is there so a module that calls itself cannot loop.
MAX_MODULE_DEPTH = 8

#: Files bigger than this are skipped. Configuration is small; a multi-megabyte
#: `.tf` file is generated, and not where a human will go to make a fix.
MAX_FILE_BYTES = 2 * 1024 * 1024

_HEADER = re.compile(
    r'(resource|data)\s+"([^"]+)"\s+"([^"]+)"\s*\{'
    r'|(module)\s+"([^"]+)"\s*\{'
)
_SOURCE = re.compile(r'source\s*=\s*"([^"]*)"')
_IDENT = re.compile(r"[A-Za-z_][A-Za-z0-9_-]*")


@dataclass(frozen=True)
class Declaration:
    """One top-level block: where it starts, and for a module, its source."""

    file: Path
    line: int
    source: str | None = None


@dataclass
class _Directory:
    """The blocks declared in one directory of configuration."""

    resources: dict[tuple[str, str, str], Declaration] = field(default_factory=dict)
    modules: dict[str, Declaration] = field(default_factory=dict)
    main_file: Path | None = None


@dataclass(frozen=True)
class Trace:
    """The code behind an address, one step per module on the way to it.

    `directories` starts with the stack's own and has one more for each local
    module; `calls[i]` is the `module` block in `directories[i]` that leads to
    `directories[i + 1]`. `declaration` is `None` when the way there leaves
    the code we can read.
    """

    address: Address
    directories: tuple[Path, ...]
    calls: tuple[Declaration, ...]
    declaration: Declaration | None


@dataclass(frozen=True)
class Address:
    """A resource address, split into the parts that name code.

    `module.a["x"].module.b[0].aws_s3_bucket.logs["k"]` becomes modules
    `("a", "b")`, mode `resource`, type `aws_s3_bucket`, name `logs`. Instance
    keys are dropped: `count` and `for_each` instances share one block.
    """

    modules: tuple[str, ...]
    mode: str
    resource_type: str
    name: str


def parse_address(address: str) -> Address | None:
    """Split a Terraform resource address, or `None` if it does not parse."""
    parts: list[str] = []
    position = 0
    length = len(address)
    while position < length:
        match = _IDENT.match(address, position)
        if match is None:
            return None
        parts.append(match.group(0))
        position = match.end()
        if position < length and address[position] == "[":
            end = _skip_index(address, position)
            if end is None:
                return None
            position = end
        if position < length:
            if address[position] != ".":
                return None
            position += 1
            if position == length:
                return None

    modules: list[str] = []
    while len(parts) >= 2 and parts[0] == "module":
        modules.append(parts[1])
        parts = parts[2:]
    mode = "resource"
    if parts and parts[0] == "data":
        mode = "data"
        parts = parts[1:]
    if len(parts) != 2:
        return None
    return Address(tuple(modules), mode, parts[0], parts[1])


def _skip_index(text: str, start: int) -> int | None:
    """The position just past the `[...]` that opens at `start`."""
    position = start + 1
    in_string = False
    while position < len(text):
        char = text[position]
        if in_string:
            if char == "\\":
                position += 2
                continue
            if char == '"':
                in_string = False
        elif char == '"':
            in_string = True
        elif char == "]":
            return position + 1
        position += 1
    return None


class Locator:
    """Finds declarations under one scan root, reading each directory once.

    Not shared between threads: the scan makes one per stack.
    """

    def __init__(self, root: Path) -> None:
        self.root = root.resolve()
        self._directories: dict[Path, _Directory] = {}

    def locate(self, stack: Path, address: str) -> SourceLocation | None:
        """Where `address` is declared, as precisely as the code lets us say.

        Never raises. A location is a convenience; failing to find one must
        not cost anybody a finding.
        """
        try:
            return self._locate(stack.resolve(), address)
        except (OSError, ValueError, RecursionError):
            return self.stack_file(stack)

    def stack_file(self, stack: Path) -> SourceLocation | None:
        """The stack's main file, line 1: the least precise useful answer."""
        try:
            directory = self._directory(stack.resolve())
        except OSError:
            return None
        if directory.main_file is None:
            return None
        return self._location(directory.main_file, 1, "stack")

    def trace(self, stack: Path, address: str) -> Trace | None:
        """Every block between the stack and `address`, for changing the code.

        `locate` settles for the nearest useful line. This does not: a block
        that was not found is `None`, and an address we cannot split is too.
        """
        parsed = parse_address(address)
        if parsed is None:
            return None
        directories = [stack.resolve()]
        calls: list[Declaration] = []
        for module in parsed.modules[:MAX_MODULE_DEPTH]:
            call = self._directory(directories[-1]).modules.get(module)
            target = self._module_dir(directories[-1], call.source) if call else None
            if call is not None:
                calls.append(call)
            if target is None:
                return Trace(parsed, tuple(directories), tuple(calls), None)
            directories.append(target)
        if len(calls) < len(parsed.modules):
            return Trace(parsed, tuple(directories), tuple(calls), None)
        key = (parsed.mode, parsed.resource_type, parsed.name)
        found = self._directory(directories[-1]).resources.get(key)
        return Trace(parsed, tuple(directories), tuple(calls), found)

    def _locate(self, stack: Path, address: str) -> SourceLocation | None:
        parsed = parse_address(address)
        if parsed is None:
            return self.stack_file(stack)

        directory_path = stack
        closest: SourceLocation | None = None
        for depth, module in enumerate(parsed.modules):
            call = self._directory(directory_path).modules.get(module)
            if call is None:
                return closest or self.stack_file(stack)
            closest = self._location(call.file, call.line, "module")
            target = self._module_dir(directory_path, call.source)
            if target is None or depth >= MAX_MODULE_DEPTH:
                return closest or self.stack_file(stack)
            directory_path = target

        key = (parsed.mode, parsed.resource_type, parsed.name)
        found = self._directory(directory_path).resources.get(key)
        if found is not None:
            located = self._location(found.file, found.line, "resource")
            if located is not None:
                return located
        return closest or self.stack_file(stack)

    def _module_dir(self, caller: Path, source: str | None) -> Path | None:
        """A local module's directory, if it is one we may read.

        Only `./` and `../` sources are followed: anything else lives in a
        registry or a repository we do not have. A local source that leaves
        the scan root is not followed either, so a location never points at a
        file outside what the user asked us to look at.
        """
        if not source or not source.startswith(("./", "../")):
            return None
        target = (caller / source).resolve()
        if not target.is_dir() or not target.is_relative_to(self.root):
            return None
        return target

    def _location(self, file: Path, line: int, precision: str) -> SourceLocation | None:
        try:
            relative = file.resolve().relative_to(self.root).as_posix()
        except ValueError:
            return None
        return SourceLocation(file=relative, line=line, precision=precision)

    def _directory(self, path: Path) -> _Directory:
        cached = self._directories.get(path)
        if cached is not None:
            return cached
        directory = _Directory()
        files = sorted(
            child
            for child in path.iterdir()
            if child.is_file() and child.name.endswith(CONFIG_SUFFIXES)
        )
        for file in files:
            try:
                if file.stat().st_size > MAX_FILE_BYTES:
                    continue
                text = file.read_text(encoding="utf-8", errors="replace")
            except OSError:
                continue
            declarations = (
                _json_declarations(file, text)
                if file.name.endswith(".json")
                else _hcl_declarations(file, text)
            )
            for kind, key, declaration in declarations:
                if kind == "module":
                    directory.modules.setdefault(key[0], declaration)
                else:
                    directory.resources.setdefault((kind, key[0], key[1]), declaration)
        directory.main_file = _main_file(files)
        self._directories[path] = directory
        return directory


def _main_file(files: list[Path]) -> Path | None:
    """The file a reader would open first: `main.tf` if there is one."""
    for name in ("main.tf", "main.tofu"):
        for file in files:
            if file.name == name:
                return file
    return files[0] if files else None


Found = tuple[str, tuple[str, ...], Declaration]


def _hcl_declarations(file: Path, text: str) -> list[Found]:
    """Top-level `resource`, `data` and `module` blocks in one HCL file.

    A module's `source` is read from the first `source = "..."` line directly
    inside its block, or from the header line itself for a one-line block.
    """
    found: list[Found] = []
    #: Index in `found` of the module block we are inside, until its source.
    open_module: int | None = None
    for line_number, depth, code in _top_level_code(text):
        stripped = code.strip()
        if depth == 0:
            open_module = None
            match = _HEADER.match(stripped)
            if match is None:
                continue
            declaration = Declaration(file=file, line=line_number)
            if match.group(1):
                found.append((match.group(1), (match.group(2), match.group(3)), declaration))
                continue
            found.append(("module", (match.group(5),), declaration))
            open_module = len(found) - 1
            stripped = stripped[match.end() :]
        elif depth != 1 or open_module is None:
            continue
        source = _SOURCE.search(stripped) if depth == 0 else _SOURCE.match(stripped)
        if source is not None and open_module is not None:
            kind, key, declaration = found[open_module]
            found[open_module] = (kind, key, _with_source(declaration, source))
            open_module = None
    return found


def _with_source(declaration: Declaration, match: re.Match[str]) -> Declaration:
    return Declaration(file=declaration.file, line=declaration.line, source=match.group(1))


def _top_level_code(text: str) -> list[tuple[int, int, str]]:
    """Each line's code, with the brace depth at its start.

    Strings, comments and heredoc bodies are skipped when counting, so a
    brace inside one of them changes nothing, and a heredoc body or a line
    inside a block comment is never returned as code. `${...}` inside a
    string is skipped with it: it can hold braces, but never a block header.
    """
    lines = text.splitlines()
    result: list[tuple[int, int, str]] = []
    depth = 0
    in_comment = False
    heredoc: str | None = None
    for number, raw in enumerate(lines, start=1):
        if heredoc is not None:
            if raw.strip() == heredoc:
                heredoc = None
            continue
        start_depth = depth
        started_in_comment = in_comment
        position = 0
        while position < len(raw):
            char = raw[position]
            if in_comment:
                if raw.startswith("*/", position):
                    in_comment = False
                    position += 2
                else:
                    position += 1
                continue
            if raw.startswith("/*", position):
                in_comment = True
                position += 2
                continue
            if char == "#" or raw.startswith("//", position):
                break
            if char == '"':
                position = _string_end(raw, position)
                continue
            if raw.startswith("<<", position):
                match = re.match(r"<<-?([A-Za-z_][A-Za-z0-9_]*)\s*$", raw[position:])
                if match:
                    heredoc = match.group(1)
                    break
            if char == "{":
                depth += 1
            elif char == "}":
                depth = max(0, depth - 1)
            position += 1
        # Depth is counted with strings blanked out, but a header has to be
        # read with its strings intact, so the line is returned from the raw
        # text up to any trailing comment.
        result.append((number, start_depth, "" if started_in_comment else _code_with_strings(raw)))
    return result


def _code_with_strings(raw: str) -> str:
    """The line up to any trailing comment, strings kept."""
    position = 0
    while position < len(raw):
        char = raw[position]
        if char == '"':
            position = _string_end(raw, position)
            continue
        if char == "#" or raw.startswith("//", position) or raw.startswith("/*", position):
            return raw[:position]
        position += 1
    return raw


def _string_end(raw: str, start: int) -> int:
    """The position just past the string that opens at `start`.

    Handles escapes and `${ ... }` interpolation, which may itself contain
    quotes. An unterminated string runs to the end of the line, which is
    what HCL requires of a quoted string anyway.
    """
    position = start + 1
    nested = 0
    while position < len(raw):
        char = raw[position]
        if char == "\\":
            position += 2
            continue
        if raw.startswith("${", position) or raw.startswith("%{", position):
            nested += 1
            position += 2
            continue
        if nested and char == "}":
            nested -= 1
        elif not nested and char == '"':
            return position + 1
        position += 1
    return len(raw)


def _json_declarations(file: Path, text: str) -> list[Found]:
    """Blocks in a `.tf.json` file.

    JSON configuration has no line numbers we can get from a parse, so a
    block's line is the first line naming it after its type. Close enough to
    open the right place in an editor, and a `.tf.json` file is nearly always
    generated anyway.
    """
    try:
        payload = json.loads(text)
    except ValueError:
        return []
    if not isinstance(payload, dict):
        return []
    found: list[Found] = []
    lines = text.splitlines()

    def line_of(*needles: str) -> int:
        line = 0
        for needle in needles:
            quoted = json.dumps(needle)
            for index in range(line, len(lines)):
                if quoted in lines[index]:
                    line = index
                    break
            else:
                return 1
        return line + 1

    for mode in ("resource", "data"):
        blocks = payload.get(mode)
        if not isinstance(blocks, dict):
            continue
        for resource_type, named in blocks.items():
            if not isinstance(named, dict):
                continue
            for name in named:
                declaration = Declaration(file=file, line=line_of(mode, resource_type, name))
                found.append((mode, (resource_type, name), declaration))
    modules = payload.get("module")
    if isinstance(modules, dict):
        for name, body in modules.items():
            source = body.get("source") if isinstance(body, dict) else None
            declaration = Declaration(
                file=file,
                line=line_of("module", name),
                source=source if isinstance(source, str) else None,
            )
            found.append(("module", (name,), declaration))
    return found


def repository_root(root: Path) -> Path | None:
    """The top of the git repository `root` is in, or `None` outside one.

    Found by looking for `.git` in the root and its parents; nothing is run.
    """
    try:
        resolved = root.resolve()
    except OSError:
        return None
    for candidate in (resolved, *resolved.parents):
        if (candidate / ".git").exists():
            return candidate
    return None


def repository_prefix(root: Path) -> str | None:
    """The scan root's path inside its git repository, or `None`.

    `""` when the scan root is the repository root. Code scanning resolves a
    SARIF location against the repository, so a scan of `infra/prod` has to
    say `infra/prod/network/main.tf`, not `network/main.tf`.
    """
    top = repository_root(root)
    if top is None:
        return None
    relative = root.resolve().relative_to(top).as_posix()
    return "" if relative == "." else relative
