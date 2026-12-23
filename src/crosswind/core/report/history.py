"""Rendering a history: a series of reports as one timeline.

The order is the one the comparison uses, for the same reason: what the
latest run could not check, then what is open, then what nobody has
confirmed either way, and only then what was dealt with.

No attribute values are shown. A history is about when, how long and who; the
scan reports it was built from have the what.

Every age is worded as the lower bound it is. "Open 23 days" is only said
when an earlier report ruled the drift out; otherwise it is "at least".
"""

from __future__ import annotations

import json
from collections.abc import Callable
from datetime import datetime

from crosswind.core.accept import describe as describe_acceptance
from crosswind.core.compare import unverified_reason
from crosswind.core.findings import Severity
from crosswind.core.history import History, Point, Standing, Timeline

#: Findings per section in the terminal.
TERMINAL_LIMIT = 15

#: Reports on the terminal's trend, most recent last.
TREND_LIMIT = 14

_RULE = "-" * 72

HEADINGS: dict[Standing, str] = {
    Standing.OPEN: "Open",
    Standing.UNVERIFIED: "Not verified",
    Standing.ACCEPTED: "Accepted for now",
    Standing.RESOLVED: "Resolved",
}

EXPLAINERS: dict[Standing, str] = {
    Standing.OPEN: "In the latest report.",
    Standing.UNVERIFIED: "Not in the latest report, but no report has confirmed a fix.",
    Standing.ACCEPTED: "Still drift. Somebody has accepted it until a set date.",
    Standing.RESOLVED: "A later report checked the stack and the drift was gone.",
}

ORDER = (Standing.OPEN, Standing.UNVERIFIED, Standing.ACCEPTED, Standing.RESOLVED)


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


# --- json -----------------------------------------------------------------


def render_history_json(history: History) -> str:
    return (
        json.dumps(history.to_dict(), indent=2, sort_keys=True, ensure_ascii=False, default=str)
        + "\n"
    )


# --- shared wording -------------------------------------------------------


def headline(history: History) -> str:
    counts = [(len(history.of(standing)), HEADINGS[standing].lower()) for standing in ORDER]
    parts = [f"{count} {label}" for count, label in counts if count]
    return ", ".join(parts) if parts else "no drift in any report"


def span(history: History) -> str:
    """How many reports, over how long."""
    start, end = history.start.date().isoformat(), history.end.date().isoformat()
    when = start if start == end else f"{start} to {end}"
    return f"{plural(len(history.points), 'report')}, {when}"


def facts(history: History) -> list[str]:
    """The answers a reader came for, one line each."""
    found: list[str] = []
    if history.max_age_days is not None:
        found.append(
            f"Open for more than {plural(history.max_age_days, 'day')}, "
            f"{history.age_threshold.value} or above: {len(history.overdue)}"
        )
    oldest = history.oldest_open
    if oldest is not None:
        found.append(f"Open longest: {oldest.address}, {age(oldest)}")
    if history.recurring:
        found.append(f"Came back after being fixed: {len(history.recurring)}")
    middle = history.median_days_to_resolve
    if middle is not None:
        count = len(history.resolve_times)
        found.append(
            f"Median time to resolve: {middle:g} day{'s' if middle != 1 else ''} "
            f"(from {plural(count, 'finding')} seen both appearing and gone)"
        )
    return found


def age(item: Timeline) -> str:
    """The current episode's length, honest about being a lower bound."""
    days = plural(item.current.days, "day")
    return days if item.current.clear_before else f"at least {days}"


def details(history: History, item: Timeline) -> list[str]:
    """What is known about one finding, in the order a reader needs it."""
    episode = item.current
    lines: list[str] = []
    since = moment(episode.first_seen)
    if item.standing is Standing.RESOLVED:
        assert episode.resolved_at is not None
        lines.append(f"seen: {since} to {moment(episode.last_seen)}")
        lines.append(f"confirmed gone: {moment(episode.resolved_at)}")
    elif item.standing is Standing.UNVERIFIED:
        lines.append(f"seen: {since} to {moment(episode.last_seen)}")
        lines.append(f"why not resolved: {unverified_reason(item.reason)}")
    else:
        start = (
            f"first seen {since}, clear on {moment(episode.clear_before)}"
            if episode.clear_before
            else f"first seen {since}, and no earlier report rules it out"
        )
        lines.append(f"open: {age(item)} ({start})")
    if history.is_overdue(item):
        lines.append(f"over the limit of {plural(history.max_age_days or 0, 'day')}")
    if item.standing is Standing.ACCEPTED:
        acceptance = item.latest.get("acceptance")
        if isinstance(acceptance, dict):
            lines.append(describe_acceptance(acceptance))
    if item.recurrences:
        previous = item.episodes[-2]
        assert previous.resolved_at is not None
        lines.append(
            f"came back {times(item.recurrences)}, last confirmed gone "
            f"{moment(previous.resolved_at)}"
        )
    if episode.revisions:
        lines.append(f"the drift itself changed {times(episode.revisions)} while open")
    if who := culprit(item):
        lines.append(f"who: {who}")
    return lines


def culprit(item: Timeline) -> str:
    """Who, and which report said so when it was not the latest sighting."""
    known = item.culprit
    if known is None:
        return ""
    text = known.actor
    if known.event_name:
        text += f" via {known.event_name}"
    text += f" ({known.confidence} confidence"
    if known.reported_at != item.current.last_seen:
        text += f", from the {known.reported_at.date().isoformat()} report"
    return text + ")"


def unchecked(point: Point) -> str:
    return f"{plural(len(point.failed_stacks), 'stack')} not checked"


def verdict(history: History) -> str:
    if history.failed_stacks:
        return "Exit 2: the latest report has stacks it could not check."
    if history.max_age_days is not None:
        limit = plural(history.max_age_days, "day")
        level = history.age_threshold.value
        if history.overdue:
            count = plural(len(history.overdue), "finding")
            return f"Exit 1: {count} at or above {level} open for more than {limit}."
        return f"Exit 0: nothing at or above {level} has been open for more than {limit}."
    return "Exit 0: every stack in the latest report was checked."


def moment(value: datetime) -> str:
    return value.strftime("%Y-%m-%d %H:%M")


def plural(count: int, one: str, many: str | None = None) -> str:
    return f"{count} {one if count == 1 else many or one + 's'}"


def times(count: int) -> str:
    return "once" if count == 1 else f"{count} times"


#: Format name to renderer, validated by the CLI like `RENDERERS`.
HISTORY_RENDERERS: dict[str, Callable[[History], str]] = {
    "terminal": render_history_terminal,
    "json": render_history_json,
}

HISTORY_FORMATS = tuple(HISTORY_RENDERERS)


__all__ = [
    "HISTORY_FORMATS",
    "HISTORY_RENDERERS",
    "render_history_json",
    "render_history_terminal",
]
