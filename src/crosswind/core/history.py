"""Many scans in a row: how long drift has been open, and whether it came back.

A scan says what is drifted now, and a comparison says what moved between two
runs. Neither can answer the questions a team is asked at the end of a month:
how long has that been open, did we actually fix it, and are we keeping up?
The answers are already on disk, because a scheduled scan leaves a JSON
report behind every time.

This lines up a series of those reports and works out a timeline per finding.
The rule it is built on is the one `compare` uses: **a finding missing from a
report has only gone if that report looked and would have shown it.** So:

- An episode ends at the first report that checked the stack and came back
  without the finding. A failed stack, a stack that was not scanned, a higher
  `--min-severity` and a new ignore rule do not end one.
- An episode that was seen, lost from view and seen again is **one** episode.
  Calling it two would report a recurrence nobody can vouch for.
- An age is a **lower bound**. Drift starts some time before the first report
  that shows it. When an earlier report ruled it out, that date is given too;
  when none did, the drift may be older than the whole series, and says so.

Time is measured from report to report and never against the clock, so the
same files give the same answer whenever they are read.

CloudTrail forgets after 90 days and reports do not. The person named for a
finding here comes from the most recent report that could name one for the
drift as it is now, even if later runs could not.
"""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from datetime import UTC, datetime
from enum import Enum
from pathlib import Path
from statistics import median
from typing import Any

from crosswind.core.accept import fingerprint_of
from crosswind.core.compare import (
    CompareError,
    ReportFile,
    absence_reason,
    is_accepted,
    load_report,
    severity_of,
)
from crosswind.core.findings import Confidence, Severity
from crosswind.core.scan import EXIT_CLEAN, EXIT_DRIFT, EXIT_ERROR

#: The history's own JSON contract, versioned the same way as the report.
HISTORY_SCHEMA_VERSION = "1.0"

_DAY_SECONDS = 86_400

#: Files skipped in a directory that are named one by one before the rest
#: are only counted.
SKIPPED_LIMIT = 5


class HistoryError(Exception):
    """The reports cannot be put on one timeline."""


class Standing(Enum):
    """Where a finding stands at the end of the series."""

    #: In the latest report, and counted.
    OPEN = "open"
    #: In the latest report, with an acceptance in force.
    ACCEPTED = "accepted"
    #: Not in the latest report, and no report since has ruled it out.
    UNVERIFIED = "unverified"
    #: A report checked its stack after it was last seen, and it was gone.
    RESOLVED = "resolved"

    @property
    def label(self) -> str:
        return self.value


@dataclass(frozen=True)
class Culprit:
    """Who made the drift, and which report was able to say so."""

    actor: str
    confidence: str
    event_name: str | None
    event_time: str | None
    #: When the report that names them was generated.
    reported_at: datetime

    def to_dict(self) -> dict[str, Any]:
        return {
            "actor": self.actor,
            "confidence": self.confidence,
            "event_name": self.event_name,
            "event_time": self.event_time,
            "reported_at": self.reported_at.isoformat(),
        }


@dataclass(frozen=True)
class Episode:
    """One stretch of a resource being drifted, from first to last sighting."""

    first_seen: datetime
    last_seen: datetime
    #: The last report before `first_seen` that would have shown it and did
    #: not. `None` when no report rules it out, so it may be older.
    clear_before: datetime | None = None
    #: The first report after `last_seen` that confirmed it was gone.
    resolved_at: datetime | None = None
    #: How many times the drift itself changed while it was open.
    revisions: int = 0

    @property
    def days(self) -> int:
        """Whole days it is known to have been open. A lower bound."""
        return whole_days(self.first_seen, self.last_seen)

    @property
    def days_to_resolve(self) -> int | None:
        """First sighting to confirmed gone, when both ends were observed."""
        if self.resolved_at is None or self.clear_before is None:
            return None
        return whole_days(self.first_seen, self.resolved_at)

    def to_dict(self) -> dict[str, Any]:
        return {
            "first_seen": self.first_seen.isoformat(),
            "last_seen": self.last_seen.isoformat(),
            "clear_before": self.clear_before.isoformat() if self.clear_before else None,
            "resolved_at": self.resolved_at.isoformat() if self.resolved_at else None,
            "days": self.days,
            "days_to_resolve": self.days_to_resolve,
            "revisions": self.revisions,
        }


@dataclass(frozen=True)
class Timeline:
    """Everything the series knows about one finding."""

    id: str
    standing: Standing
    #: The finding as the most recent report that has it recorded it.
    latest: Mapping[str, Any]
    #: Oldest first, never empty.
    episodes: tuple[Episode, ...]
    #: For `UNVERIFIED`: one of `compare.UNVERIFIED_REASONS`.
    reason: str | None = None
    culprit: Culprit | None = None

    @property
    def stack(self) -> str:
        return str(self.latest.get("stack", ""))

    @property
    def address(self) -> str:
        return str(self.latest.get("address", ""))

    @property
    def severity(self) -> Severity:
        return severity_of(self.latest)

    @property
    def current(self) -> Episode:
        """The most recent episode, which may be over."""
        return self.episodes[-1]

    @property
    def recurrences(self) -> int:
        """Times it came back after a report had confirmed it gone."""
        return len(self.episodes) - 1

    def to_dict(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "stack": self.stack,
            "address": self.address,
            "resource_type": self.latest.get("resource_type"),
            "severity": self.severity.value,
            "fingerprint": fingerprint_of(self.latest),
            "standing": self.standing.value,
            "reason": self.reason,
            "days": self.current.days,
            "recurrences": self.recurrences,
            "attribution": self.culprit.to_dict() if self.culprit else None,
            "episodes": [episode.to_dict() for episode in self.episodes],
        }


@dataclass(frozen=True)
class Point:
    """One report on the trend."""

    source: str
    generated_at: datetime
    min_severity: Severity
    #: Findings that counted, per severity, with all four keys.
    counts: Mapping[str, int]
    accepted: int
    stacks_checked: int
    failed_stacks: tuple[str, ...] = ()

    @property
    def total(self) -> int:
        return sum(self.counts.values())

    def to_dict(self) -> dict[str, Any]:
        return {
            "source": self.source,
            "generated_at": self.generated_at.isoformat(),
            "min_severity": self.min_severity.value,
            "findings": self.total,
            "by_severity": dict(self.counts),
            "accepted": self.accepted,
            "stacks_checked": self.stacks_checked,
            "stacks_failed": len(self.failed_stacks),
        }


@dataclass(frozen=True)
class History:
    """A series of reports, as one timeline."""

    #: One per report, oldest first, never empty.
    points: tuple[Point, ...]
    timelines: tuple[Timeline, ...]
    account: str | None = None
    notes: tuple[str, ...] = ()
    #: Drift known to have been open for more days than this is overdue.
    #: `None` when no limit was asked for.
    max_age_days: int | None = None
    #: Only findings at or above this can be overdue.
    age_threshold: Severity = Severity.LOW

    def of(self, standing: Standing) -> tuple[Timeline, ...]:
        return tuple(item for item in self.timelines if item.standing is standing)

    @property
    def start(self) -> datetime:
        return self.points[0].generated_at

    @property
    def end(self) -> datetime:
        return self.points[-1].generated_at

    @property
    def failed_stacks(self) -> tuple[str, ...]:
        """Stacks the latest report could not check."""
        return self.points[-1].failed_stacks

    @property
    def recurring(self) -> tuple[Timeline, ...]:
        return tuple(item for item in self.timelines if item.recurrences)

    @property
    def oldest_open(self) -> Timeline | None:
        return max(self.of(Standing.OPEN), key=lambda item: item.current.days, default=None)

    @property
    def resolve_times(self) -> tuple[int, ...]:
        """Days to resolve, for every episode with both ends observed."""
        return tuple(
            episode.days_to_resolve
            for item in self.timelines
            for episode in item.episodes
            if episode.days_to_resolve is not None
        )

    @property
    def median_days_to_resolve(self) -> float | None:
        times = self.resolve_times
        return float(median(times)) if times else None

    def is_overdue(self, item: Timeline) -> bool:
        """Has this been open longer than the limit?

        Drift that dropped out of sight still counts, by the time it is known
        to have been open. Otherwise a stack left out of the latest run would
        be a way to meet the limit. Accepted drift does not: somebody has
        already put a date on it.
        """
        return (
            self.max_age_days is not None
            and item.standing in (Standing.OPEN, Standing.UNVERIFIED)
            and not is_accepted(item.latest)
            and item.severity.at_least(self.age_threshold)
            and item.current.days > self.max_age_days
        )

    @property
    def overdue(self) -> tuple[Timeline, ...]:
        return tuple(item for item in self.timelines if self.is_overdue(item))

    @property
    def exit_code(self) -> int:
        """0, 1 if anything is overdue, 2 if the latest report has a hole.

        2 beats 1 as it does in `scan` and `compare`.
        """
        if self.failed_stacks:
            return EXIT_ERROR
        return EXIT_DRIFT if self.overdue else EXIT_CLEAN

    def summary(self) -> dict[str, Any]:
        oldest = self.oldest_open
        return {
            "reports": len(self.points),
            "days": whole_days(self.start, self.end),
            "open": len(self.of(Standing.OPEN)),
            "accepted": len(self.of(Standing.ACCEPTED)),
            "unverified": len(self.of(Standing.UNVERIFIED)),
            "resolved": len(self.of(Standing.RESOLVED)),
            "recurring": len(self.recurring),
            "overdue": len(self.overdue),
            "oldest_open_days": oldest.current.days if oldest else None,
            "median_days_to_resolve": self.median_days_to_resolve,
            "episodes_timed": len(self.resolve_times),
            "stacks_failed": len(self.failed_stacks),
            "exit_code": self.exit_code,
        }

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema_version": HISTORY_SCHEMA_VERSION,
            "tool": "crosswind",
            "kind": "history",
            "from": self.start.isoformat(),
            "to": self.end.isoformat(),
            "account": self.account,
            "max_age_days": self.max_age_days,
            "age_threshold": self.age_threshold.value,
            "summary": self.summary(),
            "notes": list(self.notes),
            "failed_stacks": list(self.failed_stacks),
            "trend": [point.to_dict() for point in self.points],
            "findings": [
                {**item.to_dict(), "overdue": self.is_overdue(item)} for item in self.timelines
            ],
        }


@dataclass(frozen=True)
class _Snapshot:
    """A report with the lookups done once, since every finding needs them."""

    file: ReportFile
    at: datetime
    findings: Mapping[str, Mapping[str, Any]]
    stacks: Mapping[str, Mapping[str, Any]]
    floor: Severity

    def rules_out(self, finding: Mapping[str, Any], seen_in: _Snapshot) -> bool:
        """Would this report have shown `finding`, had it still been there?"""
        return self.why_not(finding, seen_in) is None

    def why_not(self, finding: Mapping[str, Any], seen_in: _Snapshot) -> str | None:
        return absence_reason(finding, seen_in.stacks, self.stacks, self.floor)


def build_history(
    reports: Sequence[ReportFile],
    *,
    notes: Sequence[str] = (),
    max_age_days: int | None = None,
    age_threshold: Severity = Severity.LOW,
) -> History:
    """Put reports on one timeline, in whatever order they were given."""
    if not reports:
        raise HistoryError("there are no reports to build a history from.")

    snapshots, dropped = _ordered(reports)
    account = _one_estate(snapshots)

    sightings: dict[str, list[int]] = {}
    for index, snapshot in enumerate(snapshots):
        for key in snapshot.findings:
            sightings.setdefault(key, []).append(index)

    timelines = [_timeline(key, seen, snapshots) for key, seen in sightings.items()]
    timelines.sort(key=_sort_key)

    return History(
        points=tuple(_point(snapshot) for snapshot in snapshots),
        timelines=tuple(timelines),
        account=account,
        notes=(*notes, *_notes(snapshots, dropped)),
        max_age_days=max_age_days,
        age_threshold=age_threshold,
    )


def collect_reports(paths: Sequence[Path]) -> tuple[list[ReportFile], tuple[str, ...]]:
    """Read reports from files and directories, with notes on what was skipped.

    A file named outright has to be a report, so a problem with one is an
    error. A directory is searched for `*.json` at any depth, which is how a
    set of downloaded CI artifacts is laid out, and will have other things in
    it. Those are skipped, and named: a report that could not be read is a
    gap in the timeline, and the reader should know it is there.
    """
    reports: list[ReportFile] = []
    skipped: list[str] = []
    seen: set[Path] = set()
    for path in paths:
        if not path.is_dir():
            if _unseen(path, seen):
                reports.append(load_report(path))
            continue
        found = 0
        for candidate in sorted(path.rglob("*.json")):
            if not candidate.is_file():
                continue
            if not _unseen(candidate, seen):
                found += 1
                continue
            try:
                reports.append(load_report(candidate))
                found += 1
            except CompareError as exc:
                skipped.append(str(exc))
        if not found:
            raise HistoryError(
                f"no scan reports found under {path}. Save them with "
                f"`crosswind scan --format json`."
            )
    return reports, _skipped_notes(skipped)


def _unseen(path: Path, seen: set[Path]) -> bool:
    resolved = path.resolve()
    if resolved in seen:
        return False
    seen.add(resolved)
    return True


def _skipped_notes(skipped: Sequence[str]) -> tuple[str, ...]:
    notes = [f"Skipped: {message}" for message in skipped[:SKIPPED_LIMIT]]
    if len(skipped) > SKIPPED_LIMIT:
        notes.append(f"Skipped {len(skipped) - SKIPPED_LIMIT} more files that are not reports.")
    return tuple(notes)


def _ordered(reports: Sequence[ReportFile]) -> tuple[list[_Snapshot], int]:
    """Oldest first, with copies of the same report dropped."""
    snapshots: list[_Snapshot] = []
    dropped = 0
    for report in reports:
        at = report.generated_at
        if at is None:
            raise HistoryError(
                f"{report.source} does not say when it was generated, so it has no "
                f"place on a timeline."
            )
        if any(report.data == other.file.data for other in snapshots):
            dropped += 1
            continue
        snapshots.append(
            _Snapshot(
                file=report,
                at=at.replace(tzinfo=UTC) if at.tzinfo is None else at.astimezone(UTC),
                findings=report.findings,
                stacks=report.stacks,
                floor=report.min_severity,
            )
        )
    snapshots.sort(key=lambda item: (item.at, item.file.source))
    return snapshots, dropped


def _one_estate(snapshots: Sequence[_Snapshot]) -> str | None:
    """Refuse a mixture of estates, and return the account if one is known.

    A finding's id is its stack path and address. Two accounts, or two scan
    roots, can both have a `network::aws_security_group.api`, and joining
    those would invent a history for a resource that does not have one.
    """
    accounts = sorted({item.file.account for item in snapshots if item.file.account})
    if len(accounts) > 1:
        raise HistoryError(
            f"these reports are from different AWS accounts ({', '.join(accounts)}). "
            f"Build one history per account."
        )
    roots = sorted(
        {root for item in snapshots if isinstance(root := item.file.data.get("source_root"), str)}
    )
    if len(roots) > 1:
        named = ", ".join(root or "the repository root" for root in roots)
        raise HistoryError(
            f"these reports scanned different directories ({named}), so the same "
            f"stack path can mean different stacks. Build one history per --path."
        )
    return accounts[0] if accounts else None


def _timeline(key: str, seen: Sequence[int], snapshots: Sequence[_Snapshot]) -> Timeline:
    first, last = seen[0], seen[-1]

    def finding(index: int) -> Mapping[str, Any]:
        return snapshots[index].findings[key]

    def ruled_out(index: int, *sighted: int) -> bool:
        return all(snapshots[index].rules_out(finding(s), snapshots[s]) for s in sighted)

    # Sightings grouped into episodes: a gap splits one only if some report
    # inside it would have shown the drift on either side of the gap.
    groups: list[list[int]] = [[first]]
    clear = [index for index in range(first) if ruled_out(index, first)]
    clear_before: list[int | None] = [clear[-1] if clear else None]
    resolved: list[int | None] = []
    for left, right in zip(seen, seen[1:], strict=False):
        gone = [index for index in range(left + 1, right) if ruled_out(index, left, right)]
        if gone:
            resolved.append(gone[0])
            clear_before.append(gone[-1])
            groups.append([])
        groups[-1].append(right)
    after = [index for index in range(last + 1, len(snapshots)) if ruled_out(index, last)]
    resolved.append(after[0] if after else None)

    episodes = tuple(
        Episode(
            first_seen=snapshots[group[0]].at,
            last_seen=snapshots[group[-1]].at,
            clear_before=snapshots[start].at if start is not None else None,
            resolved_at=snapshots[end].at if end is not None else None,
            revisions=_revisions([finding(index) for index in group]),
        )
        for group, start, end in zip(groups, clear_before, resolved, strict=True)
    )

    latest = finding(last)
    reason = None
    if last == len(snapshots) - 1:
        standing = Standing.ACCEPTED if is_accepted(latest) else Standing.OPEN
    elif after:
        standing = Standing.RESOLVED
    else:
        standing = Standing.UNVERIFIED
        reason = snapshots[-1].why_not(latest, snapshots[last])

    return Timeline(
        id=key,
        standing=standing,
        latest=latest,
        episodes=episodes,
        reason=reason,
        culprit=_culprit([(snapshots[index].at, finding(index)) for index in groups[-1]]),
    )


def _revisions(findings: Sequence[Mapping[str, Any]]) -> int:
    prints = [fingerprint_of(item) for item in findings]
    return sum(1 for old, new in zip(prints, prints[1:], strict=False) if old != new)


def _culprit(sightings: Sequence[tuple[datetime, Mapping[str, Any]]]) -> Culprit | None:
    """The latest name on record for the drift as it stands now.

    Only sightings with the current fingerprint count. If the resource was
    changed again since, whoever made the earlier change did not make this
    one, and naming them would be a guess.
    """
    current = fingerprint_of(sightings[-1][1])
    for at, finding in reversed(sightings):
        if fingerprint_of(finding) != current:
            return None
        attribution = finding.get("attribution")
        if not isinstance(attribution, dict):
            continue
        actor, confidence = attribution.get("actor"), attribution.get("confidence")
        if not isinstance(actor, str) or confidence == Confidence.UNKNOWN.value:
            continue
        event = attribution.get("event")
        event = event if isinstance(event, dict) else {}
        return Culprit(
            actor=actor,
            confidence=str(confidence),
            event_name=_text(event.get("event_name")),
            event_time=_text(event.get("event_time")),
            reported_at=at,
        )
    return None


def _point(snapshot: _Snapshot) -> Point:
    counts = {level.value: 0 for level in Severity}
    accepted = 0
    for finding in snapshot.findings.values():
        if is_accepted(finding):
            accepted += 1
        else:
            counts[severity_of(finding).value] += 1
    failed = sorted(
        path for path, stack in snapshot.stacks.items() if stack.get("status") == "failed"
    )
    return Point(
        source=snapshot.file.source,
        generated_at=snapshot.at,
        min_severity=snapshot.floor,
        counts=counts,
        accepted=accepted,
        stacks_checked=len(snapshot.stacks) - len(failed),
        failed_stacks=tuple(failed),
    )


def _notes(snapshots: Sequence[_Snapshot], dropped: int) -> list[str]:
    """What stops the points on the trend being like for like."""
    notes: list[str] = []
    if dropped:
        notes.append(
            f"{dropped} report{'s were copies' if dropped != 1 else ' was a copy'} of "
            f"another and counted once."
        )
    if len(snapshots) == 1:
        notes.append("There is only one report, so nothing has an age yet.")
    floors = {item.floor for item in snapshots}
    if len(floors) > 1:
        named = ", ".join(level.value for level in sorted(floors, key=lambda level: level.rank))
        notes.append(
            f"The runs used different --min-severity values ({named}), so a rise or "
            f"fall in the trend may only be the threshold."
        )
    if len({frozenset(item.stacks) for item in snapshots}) > 1:
        notes.append(
            "The runs did not all cover the same stacks, so a rise or fall in the "
            "trend may only be the coverage."
        )
    return notes


_STANDING_ORDER = {
    Standing.OPEN: 0,
    Standing.UNVERIFIED: 1,
    Standing.ACCEPTED: 2,
    Standing.RESOLVED: 3,
}


def _sort_key(item: Timeline) -> tuple[Any, ...]:
    """What needs attention first: standing, then severity, then age."""
    return (
        _STANDING_ORDER[item.standing],
        item.severity.rank,
        -item.current.days,
        item.stack,
        item.address,
    )


def whole_days(start: datetime, end: datetime) -> int:
    return int((end - start).total_seconds() // _DAY_SECONDS)


def _text(value: Any) -> str | None:
    return value if isinstance(value, str) else None


__all__ = [
    "HISTORY_SCHEMA_VERSION",
    "Culprit",
    "Episode",
    "History",
    "HistoryError",
    "Point",
    "Standing",
    "Timeline",
    "build_history",
    "collect_reports",
    "whole_days",
]
