"""Wording shared by every renderer.

The machine-readable reason codes (`no_matching_events`, `lookup_denied`)
are the JSON contract and must not change casually. The sentences people read
are here, in one place, so the terminal, the Markdown and the HTML cannot
drift apart and describe the same situation three different ways.
"""

from __future__ import annotations

from collections.abc import Sequence

from crosswind.core.findings import Finding, SourceLocation

#: Attribution reason codes in words. The code is what a consumer branches
#: on; this is what a person reads.
REASONS: dict[str, str] = {
    "no_matching_events": "CloudTrail has no matching event",
    "unmapped_resource_type": "no CloudTrail mapping for this resource type yet",
    "no_lookup_value": "the state has no identifier CloudTrail would know",
    "outside_cloudtrail_retention": "older than CloudTrail's 90-day history",
    "below_confidence_floor": "no candidate event was convincing enough",
    "attribution_disabled": "attribution was not run",
    "not_attempted": "attribution was not run",
    "lookup_denied": "no permission for cloudtrail:LookupEvents",
    "credentials_expired": "AWS credentials expired",
    "credentials_invalid": "AWS credentials were rejected",
    "credentials_denied": "AWS denied these credentials",
    "credentials_unavailable": "no usable AWS credentials",
    "throttled": "CloudTrail throttled the lookup",
    "lookup_failed": "the CloudTrail lookup failed",
}

#: Said in every format. The product's central claim, in one sentence.
READ_ONLY_NOTE = (
    "Crosswind is read-only: it ran `plan -refresh-only` and changed nothing. "
    "Recommendations are for a human to carry out."
)

#: What a "could not check" stack means, in case the phrase is not enough.
FAILED_NOTE = "These were not scanned. They are not known to be clean."


#: Above the accepted findings in every format. They are not good news and
#: not resolved, and a reader skimming should not take them for either.
ACCEPTED_NOTE = (
    "Still drift. Somebody has accepted each of these until a set date, so they "
    "are not counted. They count again when the date passes or the drift changes."
)


def reason(code: str | None) -> str:
    """A reason code as a sentence fragment.

    An unrecognised code is passed through rather than hidden: a new code
    reaching a report is a gap in this table, and showing it is how anyone
    finds out.
    """
    if code is None:
        return "no evidence"
    return REASONS.get(code, code)


def describe_location(location: SourceLocation) -> str:
    """Where to go in the code, saying how close the pointer is.

    A `module` location is the call that creates the resource, because the
    module's own code was not ours to read; a `stack` location is only the
    stack's main file. Either is still where somebody starts looking, but a
    reader who lands on line 1 should not be left wondering why.
    """
    if location.precision == "module":
        return f"{location.label} (the module call; the module is not local)"
    if location.precision == "stack":
        return f"{location.file} (the stack's main file; the block was not found)"
    return location.label


def owner_names(finding: Finding) -> tuple[str, ...]:
    """Who CODEOWNERS says to ask. Empty when it names nobody."""
    return finding.code_owners.names if finding.code_owners else ()


def owner_counts(findings: Sequence[Finding]) -> list[tuple[str, int]]:
    """How many findings each owner has, most first, and how many have none.

    A finding with two owners counts for both, so these can add up to more
    than the findings there are. Empty when no finding has an owner: a
    repository without a CODEOWNERS file does not need telling.
    """
    counts: dict[str, int] = {}
    unowned = 0
    for finding in findings:
        names = dict.fromkeys(owner_names(finding))
        unowned += not names
        for name in names:
            counts[name] = counts.get(name, 0) + 1
    if not counts:
        return []
    ranked = sorted(counts.items(), key=lambda item: (-item[1], item[0]))
    return [*ranked, *([("no owner", unowned)] if unowned else [])]
