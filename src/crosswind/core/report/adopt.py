"""Rendering an adoption: the patch, and what is left for a person to do.

The patch goes to stdout alone, so it can be piped or redirected, and the
words go to stderr. Values in the words come from the report and were
redacted there. The patch is made of the user's own code, context lines
included, so it holds whatever that file holds.
"""

from __future__ import annotations

import difflib
from collections.abc import Iterator

from crosswind.core.adopt import FileChange, Item, Plan, Status
from crosswind.core.report.history_words import plural


def render_adopt_patch(plan: Plan) -> str:
    """A unified diff that `git apply` and `patch -p1` both take."""
    return "".join(piece for file in plan.files for piece in _diff(file))


def _diff(file: FileChange) -> Iterator[str]:
    # A name with a space in it needs a tab after it, or `git apply` reads
    # the rest of the line as a timestamp.
    end = "\t" if " " in file.path else ""
    lines = difflib.unified_diff(
        _lines(file.before),
        _lines(file.after),
        f"a/{file.path}{end}",
        f"b/{file.path}{end}",
    )
    for line in lines:
        yield line if line.endswith("\n") else f"{line}\n\\ No newline at end of file\n"


def _lines(text: str) -> list[str]:
    """Split on `\\n` alone. `splitlines` also splits on characters git does not."""
    pieces = text.split("\n")
    lines = [f"{piece}\n" for piece in pieces[:-1]]
    return [*lines, pieces[-1]] if pieces[-1] else lines


def headline(plan: Plan) -> str:
    """How much of it the patch covers, in one sentence."""
    edited, by_hand = len(plan.items(Status.EDITED)), len(plan.items(Status.BY_HAND))
    if not plan.adoptions:
        return "No findings to adopt."
    if not edited and not by_hand:
        return "The code already has every one of these values."
    if not edited:
        return f"No patch: {plural(by_hand, 'change has', 'changes have')} to be made by hand."
    text = f"The patch makes {plural(edited, 'change', 'changes')}"
    text += f" in {plural(len(plan.files), 'file', 'files')}."
    if by_hand:
        text += f" {plural(by_hand, 'more has', 'more have')} to be made by hand."
    return text


def left_alone(plan: Plan) -> str | None:
    """Findings passed over because nobody asked for them."""
    count = len(plan.left_alone)
    if not count:
        return None
    return (
        f"{plural(count, 'finding was', 'findings were')} left out: the advice is not to "
        f"update the code. Name one to adopt it anyway."
    )


def render_adopt_words(plan: Plan) -> str:
    """The summary for the terminal."""
    lines = [headline(plan)]
    for adoption in plan.adoptions:
        items = adoption.of(Status.BY_HAND)
        if items:
            lines.extend(["", f"  {adoption.id}"])
            lines.extend(_by_hand(items))
    passed = left_alone(plan)
    if passed:
        lines.extend(["", passed])
    if plan.files:
        lines.extend(["", "No file was changed. Read the patch, then run `git apply` on it."])
    return "\n".join(lines) + "\n"


def _by_hand(items: tuple[Item, ...]) -> Iterator[str]:
    """Each reason once, with the changes it is about."""
    for (note, where), group in _grouped(items).items():
        for item in group:
            change = item.change
            yield f"      {change.path}: {_shown(change.before)} -> {_shown(change.after)}"
        yield f"        {note}" + (f" ({where})" if where else "")


def _grouped(items: tuple[Item, ...]) -> dict[tuple[str, str], list[Item]]:
    groups: dict[tuple[str, str], list[Item]] = {}
    for item in items:
        where = f"{item.file}:{item.line}" if item.file else ""
        groups.setdefault((item.note or "", where), []).append(item)
    return groups


def _shown(value: object) -> str:
    if value is None:
        return "(none)"
    if isinstance(value, bool):
        return "true" if value else "false"
    return " ".join(str(value).split()) or '""'


__all__ = [
    "headline",
    "left_alone",
    "render_adopt_patch",
    "render_adopt_words",
]
