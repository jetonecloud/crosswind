"""Whose code a drifted resource is, from the repository's CODEOWNERS file.

CloudTrail says who made a change, when it can. This answers a different
question that always has an answer in the repository: who looks after the
code, and so who to ask when the "who" is unknown or has left.

The two are never mixed. An owner is not evidence of anything, so it does not
touch attribution, severity or the exit code.

The rules are GitHub's, because that is whose file it is:

- The first of `.github/CODEOWNERS`, `CODEOWNERS` and `docs/CODEOWNERS` is
  used, and the others are not read.
- The **last** matching line wins, and a line with a pattern and no owners
  means nobody owns those paths.
- A line GitHub would reject is skipped, and reported, since the line above
  it then decides instead of the one somebody wrote.

The file comes from the repository being scanned, so it is untrusted. Patterns
are matched segment by segment rather than compiled into one regular
expression, which a line of `**/**/**` could make take for ever.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from fnmatch import fnmatchcase
from pathlib import Path

from crosswind.core.findings import CodeOwners

#: Where GitHub looks, in its order.
LOCATIONS = (".github/CODEOWNERS", "CODEOWNERS", "docs/CODEOWNERS")

#: GitHub does not load a bigger file, so neither do we.
MAX_FILE_BYTES = 3 * 1024 * 1024

#: A run of anything but whitespace, where a backslash keeps the next character.
_TOKEN = re.compile(r"(?:\\.|[^\s\\])+")
#: Plain ASCII only, since a name goes to a terminal as it is written.
_OWNER = re.compile(
    r"@[A-Za-z0-9_-]+(?:/[A-Za-z0-9._-]+)?|[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}"
)
#: The longest an email address can be, and far longer than a team name.
_OWNER_LENGTH = 320


@dataclass(frozen=True)
class Rule:
    """One line of the file: a pattern, already split, and who it names."""

    segments: tuple[str, ...]
    owners: tuple[str, ...]
    line: int

    def matches(self, path: str) -> bool:
        return _match(tuple(path.split("/")), self.segments)


@dataclass(frozen=True)
class OwnersFile:
    """A CODEOWNERS file that was read. `source` is relative to the repository."""

    source: str
    rules: tuple[Rule, ...]
    #: Line numbers that were skipped because GitHub would not accept them.
    skipped: tuple[int, ...] = ()

    def owners_of(self, path: str) -> CodeOwners | None:
        """Who owns `path`, given from the top of the repository.

        `None` when no line matches. A line that matches and names nobody is
        an answer too, and comes back with no names.
        """
        for rule in reversed(self.rules):
            if rule.matches(path):
                return CodeOwners(names=rule.owners, source=self.source, line=rule.line)
        return None


def load(repository: Path) -> OwnersFile | None:
    """The repository's CODEOWNERS file, or `None` without a usable one."""
    for name in LOCATIONS:
        file = repository / name
        try:
            if not file.is_file():
                continue
            # A link out of the repository is not the repository's own file.
            if not file.resolve().is_relative_to(repository.resolve()):
                return None
            if file.stat().st_size > MAX_FILE_BYTES:
                return None
            text = file.read_text(encoding="utf-8-sig", errors="replace")
        except OSError:
            return None
        return parse(text, name)
    return None


def parse(text: str, source: str = "CODEOWNERS") -> OwnersFile:
    """Read the file's lines, leaving out the ones GitHub would."""
    rules: list[Rule] = []
    skipped: list[int] = []
    for number, raw in enumerate(text.split("\n"), start=1):
        tokens: list[str] = []
        for token in _TOKEN.findall(raw):
            if token.startswith("#"):
                break
            tokens.append(token)
        if not tokens:
            continue
        pattern, owners = tokens[0], tuple(tokens[1:])
        segments = _segments(pattern)
        if segments is None or not all(map(_is_owner, owners)):
            skipped.append(number)
            continue
        rules.append(Rule(segments, owners, number))
    return OwnersFile(source, tuple(rules), tuple(skipped))


def _is_owner(text: str) -> bool:
    return len(text) <= _OWNER_LENGTH and _OWNER.fullmatch(text) is not None


def _segments(pattern: str) -> tuple[str, ...] | None:
    """A pattern as path segments, with what gitignore leaves implicit spelled out.

    `**` stands for any number of directories, including none. A pattern with
    no slash before its end matches at any depth; one that names a directory
    covers everything below it. `docs/*` is the exception GitHub documents: the
    files directly in `docs`, and nothing deeper.
    """
    # Valid in a .gitignore, and documented as not working in CODEOWNERS.
    if pattern.startswith(("!", "\\#")) or "[" in pattern or "]" in pattern:
        return None
    pattern = re.sub(r"\\(.)", r"\1", pattern)
    parts = [part for part in pattern.split("/") if part]
    if not parts:
        return None

    anchored = "/" in pattern.rstrip("/")
    if pattern.endswith("/") or parts[-1] == "**":
        parts += ["**", "*"]
    elif not (anchored and parts[-1] == "*"):
        parts.append("**")
    if not anchored:
        parts.insert(0, "**")
    return tuple(parts)


def _match(path: tuple[str, ...], pattern: tuple[str, ...]) -> bool:
    """Match whole segments, going back only to the latest `**`.

    Going back further can never help, which keeps this at worst the length
    of the path times the length of the pattern.
    """
    at = position = 0
    resume: tuple[int, int] | None = None
    while at < len(path):
        if position < len(pattern) and pattern[position] == "**":
            position += 1
            resume = (at, position)
        elif position < len(pattern) and fnmatchcase(path[at], pattern[position]):
            at += 1
            position += 1
        elif resume is not None:
            at, position = resume[0] + 1, resume[1]
            resume = (at, position)
        else:
            return False
    return all(segment == "**" for segment in pattern[position:])
