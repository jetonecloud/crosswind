"""The drift fingerprint: the same for the same drift, different otherwise.

Acceptances are pinned to this value, so the two directions both matter. If
it moved when nothing changed, an accepted finding would come back every
morning. If it stayed put when something changed, an acceptance written for
one change would silently cover a different one.
"""

from __future__ import annotations

import json
from dataclasses import replace

from crosswind.core.findings import (
    FINGERPRINT_LENGTH,
    AttributeChange,
    Attribution,
    DriftKind,
    Finding,
    Recommendation,
    Severity,
    drift_fingerprint,
)


def finding(*changes: AttributeChange, kind: DriftKind = DriftKind.CHANGED) -> Finding:
    return Finding(
        stack="infra/prod",
        address="aws_security_group.web",
        resource_type="aws_security_group",
        kind=kind,
        changes=changes
        or (
            AttributeChange(path="ingress.0.cidr_blocks.0", before="10.0.0.0/8", after="0.0.0.0/0"),
        ),
        severity=Severity.CRITICAL,
        severity_rule="sg-ingress-public",
        severity_reason="An inbound rule now accepts traffic from the whole internet.",
        recommendation=Recommendation.REVERT,
        recommendation_reason="Revert unless this was deliberate.",
        attribution=Attribution.unknown("no_matching_events"),
    )


def test_it_is_short_hex_and_stable() -> None:
    first = finding().fingerprint
    assert len(first) == FINGERPRINT_LENGTH
    assert int(first, 16) >= 0
    assert finding().fingerprint == first


def test_a_different_value_is_a_different_fingerprint() -> None:
    narrow = finding(AttributeChange(path="cidr", before="10.0.0.0/8", after="10.1.0.0/16"))
    wide = finding(AttributeChange(path="cidr", before="10.0.0.0/8", after="0.0.0.0/0"))
    assert narrow.fingerprint != wide.fingerprint


def test_another_attribute_drifting_changes_it() -> None:
    one = finding(AttributeChange(path="a", before=1, after=2))
    two = finding(
        AttributeChange(path="a", before=1, after=2),
        AttributeChange(path="b", before="x", after="y"),
    )
    assert one.fingerprint != two.fingerprint


def test_the_drift_kind_is_part_of_it() -> None:
    change = AttributeChange(path="a", before=1, after=None)
    assert (
        finding(change, kind=DriftKind.CHANGED).fingerprint
        != finding(change, kind=DriftKind.DELETED).fingerprint
    )


def test_the_order_changes_are_listed_in_does_not_matter() -> None:
    a = AttributeChange(path="a", before=1, after=2)
    b = AttributeChange(path="b", before=3, after=4)
    assert finding(a, b).fingerprint == finding(b, a).fingerprint


def test_opinions_about_the_drift_are_not_part_of_it() -> None:
    """A rule edit or a new CloudTrail event must not look like new drift."""
    base = finding()
    rescored = replace(
        base,
        severity=Severity.LOW,
        severity_rule="something-else",
        recommendation=Recommendation.INVESTIGATE,
        attribution=Attribution.unknown("throttled"),
    )
    assert rescored.fingerprint == base.fingerprint


def test_a_type_change_is_a_change() -> None:
    """`"1"` and `1` are different values in state, so they are different drift."""
    text = finding(AttributeChange(path="a", before="1", after="2"))
    number = finding(AttributeChange(path="a", before=1, after=2))
    assert text.fingerprint != number.fingerprint


def test_it_survives_a_round_trip_through_the_json_report() -> None:
    """`crosswind accept` recomputes it from a report file, so this must hold."""
    original = finding(
        AttributeChange(path="tags", before={"b": 1, "a": [1, 2]}, after={"a": [2, 1], "b": None}),
        AttributeChange(path="name", before="café", after="thé"),
    )
    written = json.loads(json.dumps(original.to_dict(), ensure_ascii=False))
    assert written["fingerprint"] == original.fingerprint
    recomputed = drift_fingerprint(
        written["drift_kind"],
        ((item["path"], item["before"], item["after"]) for item in written["changes"]),
    )
    assert recomputed == original.fingerprint
