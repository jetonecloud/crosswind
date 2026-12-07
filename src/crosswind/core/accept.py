"""Accepting drift for a while, on the record.

Some drift is real, known, and staying for now. A partner needs a wider
security group until their migration finishes. A database was resized during
an incident and the code change is in review. Until now the choices were to
let the scheduled scan fail every morning, which teaches people to mute it,
or to add a `.crosswindignore` line, which hides the drift from every report
for ever and records neither who decided nor why.

`.crosswind-accept.yml` is the third option:

    accepted:
      - stack: infra/prod/network
        address: aws_security_group.api
        fingerprint: "3f9a1c2e7b10"
        reason: Partner cutover, see OPS-412
        owner: dmitri
        expires: 2027-01-15

While it holds, the finding is still in every report, in its own section,
with the reason beside it. It just does not count towards the exit code.

**What makes it different from an ignore rule, and each is deliberate.**

*It ends.* `expires` is required and cannot be more than a year away. The
day after, the finding counts again, and says its acceptance ran out.

*It names one resource.* No globs. A pattern that covers resources nobody
has looked at yet is an ignore rule, and should be written as one.

*It can be pinned to the exact drift.* With a `fingerprint`, an acceptance
covers the change somebody actually reviewed. If the security group is
opened further next week, that is different drift and it is reported.

*It needs a reason.* An entry without one is not applied.

**A broken entry is never applied.** The file comes from the repository
being scanned. Anything wrong with an entry, from a typo in the date to a
missing reason, means the entry is skipped and the report says so, because
the consequence is that a finding appears. Guessing what was meant could
hide one.

`crosswind accept` prints an entry for you to paste. Crosswind does not
write the file: it does not write to your repository at all.
"""

from __future__ import annotations

import json
from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass, replace
from datetime import date, datetime, timedelta
from pathlib import Path
from typing import Any

import yaml

from crosswind.core.findings import (
    FINGERPRINT_LENGTH,
    Acceptance,
    AcceptanceStatus,
    Finding,
    drift_fingerprint,
    stack_label,
)

ACCEPT_FILENAME = ".crosswind-accept.yml"

#: Alternative name, as for the config file.
ACCEPT_FILENAME_ALT = ".crosswind-accept.yaml"

#: The longest an acceptance can run. One with no real end is an ignore rule
#: wearing a date, so past this the entry is refused rather than trusted.
MAX_DAYS = 365

#: Inside this many days a report points out that an acceptance is about to
#: lapse, so the finding coming back is not a surprise on a Monday.
EXPIRING_SOON_DAYS = 7

#: What `crosswind accept` uses when neither `--expires` nor `--days` is given.
DEFAULT_DAYS = 30

_TOP_LEVEL_KEYS = frozenset({"version", "accepted"})
_ENTRY_KEYS = frozenset({"stack", "address", "fingerprint", "reason", "owner", "expires"})


@dataclass(frozen=True)
class Entry:
    """One valid entry from an acceptance file."""

    stack: str
    address: str
    reason: str
    expires: date
    owner: str | None = None
    fingerprint: str | None = None
    #: The file it came from, as shown in a report.
    source: str = ACCEPT_FILENAME
    #: Its position in that file, counted from one, for pointing at it.
    position: int = 1

    @property
    def id(self) -> str:
        return f"{self.stack}::{self.address}"

    @property
    def where(self) -> str:
        return f"{self.source} entry {self.position}"

    def to_dict(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "stack": self.stack,
            "address": self.address,
            "reason": self.reason,
            "owner": self.owner,
            "expires": self.expires.isoformat(),
            "fingerprint": self.fingerprint,
            "source": self.source,
            "position": self.position,
        }


@dataclass(frozen=True)
class AcceptFile:
    """The usable entries from one or more files, and what was wrong with the rest."""

    entries: tuple[Entry, ...] = ()
    #: One sentence per entry or file that could not be used. Shown in the
    #: report: an acceptance somebody believes is in force and is not is the
    #: kind of thing they need telling.
    problems: tuple[str, ...] = ()

    @property
    def active(self) -> bool:
        return bool(self.entries)


@dataclass(frozen=True)
class Outcome:
    """What applying the acceptances did."""

    findings: tuple[Finding, ...]
    #: Entries that matched no finding. The drift they were written for is
    #: gone, so they can be deleted.
    unused: tuple[Entry, ...] = ()


def parse(
    text: str,
    *,
    source: str = ACCEPT_FILENAME,
    default_stack: str | None = None,
    today: date | None = None,
) -> AcceptFile:
    """Parse acceptance-file text. Never raises: a bad entry is a problem line.

    `default_stack` is the stack an entry without a `stack` key belongs to.
    It is set for a file sitting in a stack's own directory and `None` for
    one at the scan root, where leaving the stack out would make one entry
    cover the same address in dev and prod alike.

    `today` is only used to refuse an expiry too far in the future.
    """
    try:
        raw = yaml.safe_load(text)
    except yaml.YAMLError as exc:
        detail = str(exc).splitlines()[0] if str(exc) else "could not be parsed"
        return AcceptFile(
            problems=(f"{source} is not valid YAML ({detail}). Nothing in it applies.",)
        )

    if raw is None:
        return AcceptFile()
    if not isinstance(raw, dict):
        return AcceptFile(
            problems=(
                f"{source} should be a mapping with an `accepted` list. Nothing in it applies.",
            )
        )

    problems = [
        f"{source}: unknown key `{key}` was ignored." for key in raw if key not in _TOP_LEVEL_KEYS
    ]
    items = raw.get("accepted")
    if items is None:
        return AcceptFile(problems=tuple(problems))
    if not isinstance(items, list):
        problems.append(f"{source}: `accepted` should be a list. Nothing in it applies.")
        return AcceptFile(problems=tuple(problems))

    entries: list[Entry] = []
    for position, item in enumerate(items, start=1):
        result = _entry(
            item, source=source, position=position, default_stack=default_stack, today=today
        )
        if isinstance(result, Entry):
            entries.append(result)
            problems.extend(
                f"{result.where}: unknown key `{key}` was ignored."
                for key in item
                if key not in _ENTRY_KEYS
            )
        else:
            problems.append(f"{source} entry {position} was not applied: {result}")
    return AcceptFile(entries=tuple(entries), problems=tuple(problems))


def _entry(
    item: Any,
    *,
    source: str,
    position: int,
    default_stack: str | None,
    today: date | None,
) -> Entry | str:
    """One entry, or the sentence saying why it is not usable."""
    if not isinstance(item, dict):
        return "it should be a mapping with `address`, `reason` and `expires`."

    address = _text(item.get("address"))
    if address is None:
        return "it has no `address`."
    if any(char in address for char in "*?"):
        return (
            f"`{address}` looks like a pattern. An acceptance names one resource; "
            f"use .crosswindignore for a pattern."
        )

    stack_given = _text(item.get("stack"))
    stack = _normalise_stack(stack_given) if stack_given is not None else default_stack
    if stack is None:
        return (
            f"it has no `stack`. In a file at the scan root every entry says which "
            f"stack `{address}` is in."
        )

    reason = _text(item.get("reason"))
    if reason is None:
        return f"`{address}` has no `reason`. Say why the drift is being accepted."

    if "expires" not in item or item["expires"] is None:
        return f"`{address}` has no `expires` date. An acceptance has to end."
    expires = _date(item["expires"])
    if expires is None:
        return f"`{address}` has an `expires` that is not a date. Use YYYY-MM-DD."
    if today is not None and expires > today + timedelta(days=MAX_DAYS):
        return (
            f"`{address}` expires on {expires.isoformat()}, more than {MAX_DAYS} days "
            f"away. Pick a nearer date and renew it if it is still needed."
        )

    fingerprint: str | None = None
    if item.get("fingerprint") is not None:
        value = item["fingerprint"]
        # YAML reads an unquoted `123456789012` as a number and `0123...` as
        # octal, so anything that is not a string has already been mangled.
        if not isinstance(value, str):
            return f'`{address}` has a `fingerprint` that is not quoted. Write it as "{value}".'
        fingerprint = value.strip().lower()
        if len(fingerprint) != FINGERPRINT_LENGTH or not _is_hex(fingerprint):
            return (
                f"`{address}` has a `fingerprint` that is not {FINGERPRINT_LENGTH} hex "
                f"characters. Copy it from the report."
            )

    owner_value = item.get("owner")
    owner = str(owner_value).strip() or None if owner_value is not None else None

    return Entry(
        stack=stack,
        address=address,
        reason=reason,
        expires=expires,
        owner=owner,
        fingerprint=fingerprint,
        source=source,
        position=position,
    )


def load(
    stacks: Iterable[tuple[str, Path]], root: Path, *, today: date | None = None
) -> AcceptFile:
    """Collect the acceptance files for a scan.

    Looked for in the scan root and in each stack's own directory. `stacks`
    is `(label, directory)` for each stack, the label being how the stack is
    named in the report. A file in a stack's directory may leave `stack` out
    of its entries; a file at the root may not, unless the root is itself
    the one stack being scanned.
    """
    entries: list[Entry] = []
    problems: list[str] = []
    seen: set[Path] = set()

    candidates: list[tuple[Path, str | None]] = [(directory, label) for label, directory in stacks]
    candidates.append((root, None))

    for directory, label in candidates:
        for name in (ACCEPT_FILENAME, ACCEPT_FILENAME_ALT):
            candidate = (directory / name).resolve()
            if candidate in seen or not candidate.is_file():
                continue
            seen.add(candidate)
            source = stack_label(candidate, root)
            try:
                text = candidate.read_text(encoding="utf-8")
            except OSError as exc:
                problems.append(f"{source} could not be read ({exc.strerror or exc}).")
                continue
            parsed = parse(text, source=source, default_stack=label, today=today)
            entries.extend(parsed.entries)
            problems.extend(parsed.problems)

    return AcceptFile(entries=tuple(entries), problems=tuple(problems))


def judge(entry: Entry, finding: Finding, today: date) -> Acceptance:
    """How `entry` stands against `finding` on `today`."""
    if today > entry.expires:
        status = AcceptanceStatus.EXPIRED
    elif entry.fingerprint is not None and entry.fingerprint != finding.fingerprint:
        status = AcceptanceStatus.CHANGED
    else:
        status = AcceptanceStatus.ACTIVE
    return Acceptance(
        status=status,
        reason=entry.reason,
        expires=entry.expires,
        days_left=(entry.expires - today).days,
        owner=entry.owner,
        fingerprint=entry.fingerprint,
        source=entry.source,
    )


#: When several entries name one resource, the one that is in force wins,
#: and otherwise the one that says more about what happened.
_PREFERENCE = {
    AcceptanceStatus.ACTIVE: 0,
    AcceptanceStatus.CHANGED: 1,
    AcceptanceStatus.EXPIRED: 2,
}


def attach(
    findings: Sequence[Finding],
    entries: Sequence[Entry],
    today: date,
    *,
    checked_stacks: Iterable[str] | None = None,
) -> Outcome:
    """Attach each finding's acceptance, and work out which entries are unused.

    An entry is only called unused if its stack is in `checked_stacks`: a
    stack that failed or was not part of this run says nothing about whether
    the drift is still there. `None` means every stack counts.
    """
    by_id: dict[str, list[Entry]] = {}
    for entry in entries:
        by_id.setdefault(entry.id, []).append(entry)

    matched: set[str] = set()
    updated: list[Finding] = []
    for finding in findings:
        candidates = by_id.get(finding.id)
        if not candidates:
            updated.append(finding)
            continue
        matched.add(finding.id)
        verdicts = [judge(entry, finding, today) for entry in candidates]
        best = min(verdicts, key=lambda verdict: (_PREFERENCE[verdict.status], -verdict.days_left))
        updated.append(replace(finding, acceptance=best))

    checked = set(checked_stacks) if checked_stacks is not None else None
    unused = tuple(
        entry
        for entry in entries
        if entry.id not in matched and (checked is None or entry.stack in checked)
    )
    return Outcome(findings=tuple(updated), unused=unused)


def render_entry(
    *,
    stack: str,
    address: str,
    reason: str,
    expires: date,
    fingerprint: str | None = None,
    owner: str | None = None,
) -> str:
    """One entry as YAML, ready to paste under `accepted:`.

    Written by hand rather than through `yaml.dump` so the key order is the
    order a person reads it in, and so every string is quoted: a fingerprint
    made only of digits has to stay a string, and an address can contain
    brackets, quotes and colons.
    """
    lines = [f"  - stack: {_quote(stack)}", f"    address: {_quote(address)}"]
    if fingerprint:
        lines.append(f"    fingerprint: {_quote(fingerprint)}")
    lines.append(f"    reason: {_quote(reason)}")
    if owner:
        lines.append(f"    owner: {_quote(owner)}")
    lines.append(f"    expires: {expires.isoformat()}")
    return "\n".join(lines) + "\n"


class AcceptError(ValueError):
    """`crosswind accept` was asked for something it cannot write an entry for."""


def findings_in(report: Mapping[str, Any]) -> list[Mapping[str, Any]]:
    """Every finding a JSON report recorded, whatever list it ended up in.

    Read from the per-stack lists rather than the top-level one, which only
    holds what was at or above that run's `--min-severity` and not already
    accepted. Somebody renewing an acceptance needs to find the finding too.
    """
    found: list[Mapping[str, Any]] = []
    stacks = report.get("stacks")
    for stack in stacks if isinstance(stacks, list) else []:
        items = stack.get("findings") if isinstance(stack, dict) else None
        for item in items if isinstance(items, list) else []:
            if isinstance(item, dict) and isinstance(item.get("address"), str):
                found.append(item)
    return found


def select(report: Mapping[str, Any], wanted: str) -> Mapping[str, Any]:
    """The one finding in `report` that `wanted` names.

    `wanted` is a finding id (`stack::address`) or, when only one stack has
    that address, the address alone. Anything that matches several findings
    is refused: an acceptance written for the wrong stack is exactly the
    mistake this file must not make easy.
    """
    findings = findings_in(report)
    exact = [item for item in findings if item.get("id") == wanted]
    if len(exact) == 1:
        return exact[0]
    by_address = [item for item in findings if item.get("address") == wanted]
    if len(by_address) == 1:
        return by_address[0]
    if len(by_address) > 1:
        ids = ", ".join(sorted(str(item.get("id")) for item in by_address))
        raise AcceptError(f"`{wanted}` is in more than one stack. Use the full id: {ids}.")
    if not findings:
        raise AcceptError("that report has no findings to accept.")
    known = ", ".join(sorted(str(item.get("id")) for item in findings)[:8])
    more = " ..." if len(findings) > 8 else ""
    raise AcceptError(f"no finding called `{wanted}` in that report. It has: {known}{more}")


def fingerprint_of(finding: Mapping[str, Any]) -> str:
    """A report finding's fingerprint, worked out if the report predates it."""
    recorded = finding.get("fingerprint")
    if isinstance(recorded, str) and recorded:
        return recorded
    changes = finding.get("changes")
    rows = [
        (str(item.get("path")), item.get("before"), item.get("after"))
        for item in (changes if isinstance(changes, list) else [])
        if isinstance(item, dict)
    ]
    return drift_fingerprint(str(finding.get("drift_kind", "")), rows)


def resolve_expiry(expires: str | None, days: int | None, today: date) -> date:
    """The date an acceptance written today should end, from the two flags."""
    if expires is not None and days is not None:
        raise AcceptError("give --expires or --days, not both.")
    if expires is not None:
        chosen = _date(expires)
        if chosen is None:
            raise AcceptError(f"`{expires}` is not a date. Use YYYY-MM-DD.")
    else:
        length = DEFAULT_DAYS if days is None else days
        if length < 1:
            raise AcceptError("--days should be at least 1.")
        chosen = today + timedelta(days=length)
    if chosen < today:
        raise AcceptError(f"{chosen.isoformat()} has already passed.")
    if chosen > today + timedelta(days=MAX_DAYS):
        raise AcceptError(
            f"{chosen.isoformat()} is more than {MAX_DAYS} days away. An acceptance "
            f"has to come up for review; pick a nearer date and renew it."
        )
    return chosen


def _quote(value: str) -> str:
    # A JSON string is a valid YAML double-quoted scalar.
    return json.dumps(value, ensure_ascii=False)


def _text(value: Any) -> str | None:
    """A non-empty string, or None. Numbers and booleans are not names."""
    if not isinstance(value, str):
        return None
    return value.strip() or None


def _date(value: Any) -> date | None:
    # `datetime` is a `date`, so it has to be checked first.
    if isinstance(value, datetime):
        return value.date()
    if isinstance(value, date):
        return value
    if isinstance(value, str):
        try:
            return date.fromisoformat(value.strip())
        except ValueError:
            return None
    return None


def _normalise_stack(value: str) -> str:
    """A stack as the report names it: no `./`, no trailing slash."""
    return Path(value).as_posix().rstrip("/") or "."


def _is_hex(value: str) -> bool:
    return all(char in "0123456789abcdef" for char in value)


def describe(acceptance: Mapping[str, Any] | Acceptance) -> str:
    """An acceptance in one line, from a `Finding` or from a JSON report.

    One wording for the terminal, Markdown, HTML and the comparison, so the
    same situation is not described four ways.
    """
    data = acceptance.to_dict() if isinstance(acceptance, Acceptance) else acceptance
    status = data.get("status")
    expires = data.get("expires")
    owner = data.get("owner")
    by = f" by {owner}" if owner else ""
    if status == AcceptanceStatus.EXPIRED.value:
        return f"acceptance{by} expired on {expires}"
    if status == AcceptanceStatus.CHANGED.value:
        return f"accepted{by} until {expires}, but the drift has changed since"
    days = data.get("days_left")
    soon = ""
    if isinstance(days, int) and 0 <= days <= EXPIRING_SOON_DAYS:
        soon = " (last day)" if days == 0 else f" ({days} day{'s' if days != 1 else ''} left)"
    return f"accepted{by} until {expires}{soon}"


__all__ = [
    "ACCEPT_FILENAME",
    "AcceptError",
    "DEFAULT_DAYS",
    "EXPIRING_SOON_DAYS",
    "MAX_DAYS",
    "AcceptFile",
    "Entry",
    "Outcome",
    "attach",
    "describe",
    "findings_in",
    "fingerprint_of",
    "judge",
    "load",
    "parse",
    "render_entry",
    "resolve_expiry",
    "select",
]
