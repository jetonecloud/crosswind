"""Rendering a history: a series of reports as one timeline.

The order is the one the comparison uses, for the same reason: what the
latest run could not check, then what is open, then what nobody has
confirmed either way, and only then what was dealt with.

No attribute values are shown. A history is about when, how long and who; the
scan reports it was built from have the what.
"""

from __future__ import annotations

import json
from collections.abc import Callable

from crosswind.core.findings import Severity
from crosswind.core.history import History, Standing
from crosswind.core.report.compare import MAX_CHARS
from crosswind.core.report.history_html import render_history_html
from crosswind.core.report.history_words import (
    EXPLAINERS,
    HEADINGS,
    ORDER,
    details,
    facts,
    headline,
    moment,
    plural,
    span,
    unchecked,
    verdict,
)
from crosswind.core.report.markdown import _cell

#: Findings per section in the terminal.
TERMINAL_LIMIT = 15

#: Findings per section, and reports on the trend, in Markdown.
MARKDOWN_LIMIT = 50

#: Reports on the terminal's trend, most recent last.
TREND_LIMIT = 14

_RULE = "-" * 72


# --- terminal -------------------------------------------------------------


def render_history_terminal(history: History) -> str:
    lines: list[str] = ["", "crosswind - drift history", _RULE, f"  {span(history)}", ""]

    if history.failed_stacks:
        lines.append(f"COULD NOT CHECK {plural(len(history.failed_stacks), 'STACK', 'STACKS')}")
        lines.append("  In the latest report. Nothing below can promise anything about these.")
        lines.append("")
        lines.extend(f"  ! {path}" for path in history.failed_stacks)
        lines.extend(["", _RULE, ""])

    lines.append(headline(history))
    lines.extend(f"  {fact}" for fact in facts(history))
    lines.append("")
    lines.extend(_trend(history))

    for standing in ORDER:
        items = history.of(standing)
        if not items:
            continue
        lines.append(_RULE)
        lines.append(f"{HEADINGS[standing].upper()} ({len(items)})")
        lines.append(f"  {EXPLAINERS[standing]}")
        lines.append("")
        for item in items[:TERMINAL_LIMIT]:
            lines.append(f"  [{item.severity.value.upper()}] {item.address}")
            lines.append(f"      stack: {item.stack}")
            lines.extend(f"      {detail}" for detail in details(history, item))
        if len(items) > TERMINAL_LIMIT:
            lines.append(f"  ... and {len(items) - TERMINAL_LIMIT} more (see --format json)")
        lines.append("")

    lines.append(_RULE)
    lines.extend(f"  Note: {note}" for note in history.notes)
    lines.append(f"  {verdict(history)}")
    return "\n".join(lines).rstrip() + "\n"


def _trend(history: History) -> list[str]:
    points = history.points[-TREND_LIMIT:]
    lines = [
        _RULE,
        "TREND",
        f"  {'report':<16}  {'critical':>8}  {'high':>4}  {'medium':>6}  {'low':>4}"
        f"  {'total':>5}  {'accepted':>8}",
    ]
    if len(history.points) > len(points):
        lines.append(f"  ... {len(history.points) - len(points)} earlier (see --format json)")
    for point in points:
        counts = [point.counts[level.value] for level in Severity]
        gap = f"  {unchecked(point)}" if point.failed_stacks else ""
        lines.append(
            f"  {moment(point.generated_at):<16}  {counts[0]:>8}  {counts[1]:>4}  "
            f"{counts[2]:>6}  {counts[3]:>4}  {point.total:>5}  {point.accepted:>8}{gap}"
        )
    return [*lines, ""]


# --- markdown -------------------------------------------------------------


def render_history_markdown(history: History) -> str:
    blocks: list[str] = [f"## Crosswind history: {headline(history)}", span(history) + "."]

    if history.failed_stacks:
        rows = "\n".join(f"- `{_cell(path)}`" for path in history.failed_stacks)
        blocks.append(
            f"> [!WARNING]\n> **{plural(len(history.failed_stacks), 'stack')} could not be "
            f"checked in the latest report.** Nothing here can promise anything about "
            f"them.\n\n{rows}"
        )

    if found := facts(history):
        blocks.append("\n".join(f"- {_cell(fact)}" for fact in found))

    for standing in ORDER:
        items = history.of(standing)
        if not items:
            continue
        rows = "\n".join(
            f"| {item.severity.value} | `{_cell(item.address)}` | `{_cell(item.stack)}` | "
            f"{'<br>'.join(_cell(detail) for detail in details(history, item))} |"
            for item in items[:MARKDOWN_LIMIT]
        )
        body = (
            f"{EXPLAINERS[standing]}\n\n"
            f"| Severity | Resource | Stack | Timeline |\n|---|---|---|---|\n{rows}"
        )
        if len(items) > MARKDOWN_LIMIT:
            body += f"\n\n_{len(items) - MARKDOWN_LIMIT} more in the JSON history._"
        title = f"{HEADINGS[standing]} ({len(items)})"
        blocks.append(
            _collapsed(title, body) if standing is Standing.RESOLVED else f"### {title}\n\n{body}"
        )

    blocks.append(_collapsed("Trend", _trend_table(history)))
    if history.notes:
        blocks.append("\n>\n".join(f"> {_cell(note)}" for note in history.notes))
    blocks.append(f"_{verdict(history)}_")

    text = "\n\n".join(blocks).rstrip() + "\n"
    if len(text) > MAX_CHARS:
        cut = text[:MAX_CHARS].rsplit("\n\n", 1)[0]
        text = cut + "\n\n> Truncated to fit GitHub's job summary limit. The JSON has it all.\n"
    return text


def _collapsed(title: str, body: str) -> str:
    return f"<details><summary>{title}</summary>\n\n{body}\n\n</details>"


def _trend_table(history: History) -> str:
    points = history.points[-MARKDOWN_LIMIT:]
    rows = [
        "| Report | Critical | High | Medium | Low | Total | Accepted | |",
        "|---|---:|---:|---:|---:|---:|---:|---|",
    ]
    for point in points:
        counts = " | ".join(str(point.counts[level.value]) for level in Severity)
        gap = unchecked(point) if point.failed_stacks else ""
        when = moment(point.generated_at)
        rows.append(f"| {when} | {counts} | {point.total} | {point.accepted} | {gap} |")
    if len(history.points) > len(points):
        rows.append(f"\n_{len(history.points) - len(points)} earlier in the JSON history._")
    return "\n".join(rows)


# --- json -----------------------------------------------------------------


def render_history_json(history: History) -> str:
    return (
        json.dumps(history.to_dict(), indent=2, sort_keys=True, ensure_ascii=False, default=str)
        + "\n"
    )


#: Format name to renderer, validated by the CLI like `RENDERERS`.
HISTORY_RENDERERS: dict[str, Callable[[History], str]] = {
    "terminal": render_history_terminal,
    "markdown": render_history_markdown,
    "html": render_history_html,
    "json": render_history_json,
}

HISTORY_FORMATS = tuple(HISTORY_RENDERERS)


__all__ = [
    "HISTORY_FORMATS",
    "HISTORY_RENDERERS",
    "render_history_json",
    "render_history_markdown",
    "render_history_terminal",
]
