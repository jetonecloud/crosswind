"""Acceptance files: parsing, matching, and refusing to guess.

The direction of every failure here matters. A broken entry that is skipped
means a finding appears. A broken entry that is applied anyway means one is
hidden. So most of these tests are about entries that must *not* apply.
"""

from __future__ import annotations

from datetime import date, timedelta
from pathlib import Path

import pytest
import yaml

from crosswind.core import accept
from crosswind.core.findings import (
    AcceptanceStatus,
    AttributeChange,
    Attribution,
    DriftKind,
    Finding,
    Recommendation,
    Severity,
)

TODAY = date(2026, 12, 7)


def finding(
    address: str = "aws_security_group.api",
    *,
    stack: str = "infra/prod",
    after: str = "0.0.0.0/0",
) -> Finding:
    return Finding(
        stack=stack,
        address=address,
        resource_type="aws_security_group",
        kind=DriftKind.CHANGED,
        changes=(
            AttributeChange(path="ingress.0.cidr_blocks.0", before="10.0.0.0/8", after=after),
        ),
        severity=Severity.CRITICAL,
        severity_rule="sg-ingress-public",
        severity_reason="An inbound rule now accepts traffic from the whole internet.",
        recommendation=Recommendation.REVERT,
        recommendation_reason="Revert unless this was deliberate.",
        attribution=Attribution.unknown("no_matching_events"),
    )


def entry(
    address: str = "aws_security_group.api",
    *,
    stack: str = "infra/prod",
    expires: date = TODAY + timedelta(days=30),
    fingerprint: str | None = None,
    owner: str | None = "dmitri",
) -> accept.Entry:
    return accept.Entry(
        stack=stack,
        address=address,
        reason="Partner cutover, OPS-412",
        expires=expires,
        owner=owner,
        fingerprint=fingerprint,
    )


GOOD = """\
accepted:
  - stack: infra/prod
    address: aws_security_group.api
    fingerprint: "3f9a1c2e7b10"
    reason: Partner cutover, OPS-412
    owner: dmitri
    expires: 2027-01-15
"""


# --- parsing --------------------------------------------------------------


def test_a_complete_entry_parses() -> None:
    parsed = accept.parse(GOOD, today=TODAY)
    assert parsed.problems == ()
    (only,) = parsed.entries
    assert only.id == "infra/prod::aws_security_group.api"
    assert only.fingerprint == "3f9a1c2e7b10"
    assert only.reason == "Partner cutover, OPS-412"
    assert only.owner == "dmitri"
    assert only.expires == date(2027, 1, 15)
    assert only.position == 1


def test_an_empty_file_is_no_entries_and_no_problems() -> None:
    for text in ("", "# nothing yet\n", "accepted:\n", "accepted: []\n"):
        parsed = accept.parse(text)
        assert parsed.entries == ()
        assert parsed.problems == ()
        assert not parsed.active


def test_a_quoted_date_is_accepted() -> None:
    parsed = accept.parse(GOOD.replace("2027-01-15", '"2027-01-15"'), today=TODAY)
    assert parsed.entries[0].expires == date(2027, 1, 15)


def test_owner_and_fingerprint_are_optional() -> None:
    text = "accepted:\n  - {stack: a, address: x.y, reason: because, expires: 2027-01-01}\n"
    (only,) = accept.parse(text, today=TODAY).entries
    assert only.owner is None
    assert only.fingerprint is None


@pytest.mark.parametrize(
    ("mutation", "expected"),
    [
        (lambda e: e.pop("address"), "no `address`"),
        (lambda e: e.pop("reason"), "no `reason`"),
        (lambda e: e.update(reason="   "), "no `reason`"),
        (lambda e: e.pop("expires"), "no `expires`"),
        (lambda e: e.update(expires=None), "no `expires`"),
        (lambda e: e.update(expires="next friday"), "not a date"),
        (lambda e: e.update(expires=20270115), "not a date"),
        (lambda e: e.update(expires="2028-06-01"), "more than 365 days"),
        (lambda e: e.update(address="aws_security_group.*"), "looks like a pattern"),
        (lambda e: e.update(address=42), "no `address`"),
        (lambda e: e.update(fingerprint=123456789012), "not quoted"),
        (lambda e: e.update(fingerprint="3f9a"), "not 12 hex"),
        (lambda e: e.update(fingerprint="zzzzzzzzzzzz"), "not 12 hex"),
    ],
)
def test_a_broken_entry_is_not_applied_and_says_why(mutation, expected: str) -> None:  # type: ignore[no-untyped-def]
    raw = yaml.safe_load(GOOD)
    mutation(raw["accepted"][0])
    parsed = accept.parse(yaml.safe_dump(raw), today=TODAY)
    assert parsed.entries == ()
    (problem,) = parsed.problems
    assert "entry 1 was not applied" in problem
    assert expected in problem


def test_one_broken_entry_does_not_take_the_others_with_it() -> None:
    text = GOOD + "  - address: aws_db_instance.primary\n    reason: resize in review\n"
    parsed = accept.parse(text, default_stack="infra/prod", today=TODAY)
    assert [item.address for item in parsed.entries] == ["aws_security_group.api"]
    assert len(parsed.problems) == 1
    assert "entry 2" in parsed.problems[0]


@pytest.mark.parametrize(
    "text",
    [
        "accepted: [unclosed",
        "- just\n- a list\n",
        "accepted: yes please\n",
        "accepted:\n  - nope\n",
    ],
)
def test_a_malformed_file_applies_nothing(text: str) -> None:
    parsed = accept.parse(text)
    assert parsed.entries == ()
    assert parsed.problems


def test_unknown_keys_are_reported_but_the_entry_still_applies() -> None:
    text = GOOD + "    ticket: OPS-412\nextra: 1\n"
    parsed = accept.parse(text, today=TODAY)
    assert len(parsed.entries) == 1
    assert any("`ticket`" in problem for problem in parsed.problems)
    assert any("`extra`" in problem for problem in parsed.problems)


def test_a_root_file_entry_must_name_its_stack() -> None:
    """Otherwise one line would accept the same address in dev and in prod."""
    text = "accepted:\n  - {address: x.y, reason: because, expires: 2027-01-01}\n"
    parsed = accept.parse(text, default_stack=None, today=TODAY)
    assert parsed.entries == ()
    assert "no `stack`" in parsed.problems[0]


def test_a_stack_file_entry_inherits_its_stack() -> None:
    text = "accepted:\n  - {address: x.y, reason: because, expires: 2027-01-01}\n"
    (only,) = accept.parse(text, default_stack="infra/dev", today=TODAY).entries
    assert only.stack == "infra/dev"


def test_stack_paths_are_normalised() -> None:
    text = "accepted:\n  - {stack: ./infra/prod/, address: x.y, reason: r, expires: 2027-01-01}\n"
    (only,) = accept.parse(text, today=TODAY).entries
    assert only.stack == "infra/prod"


# --- loading --------------------------------------------------------------


def test_load_reads_the_root_and_each_stack(tmp_path: Path) -> None:
    prod = tmp_path / "infra" / "prod"
    prod.mkdir(parents=True)
    (tmp_path / accept.ACCEPT_FILENAME).write_text(GOOD, encoding="utf-8")
    (prod / accept.ACCEPT_FILENAME).write_text(
        "accepted:\n  - {address: aws_db_instance.primary, reason: r, expires: 2027-01-01}\n",
        encoding="utf-8",
    )
    loaded = accept.load([("infra/prod", prod)], tmp_path, today=TODAY)
    assert loaded.problems == ()
    assert {item.id for item in loaded.entries} == {
        "infra/prod::aws_security_group.api",
        "infra/prod::aws_db_instance.primary",
    }
    # Named relative to the scan root, never as an absolute path.
    assert {item.source for item in loaded.entries} == {
        ".crosswind-accept.yml",
        "infra/prod/.crosswind-accept.yml",
    }


def test_load_reads_a_file_once_when_the_root_is_the_stack(tmp_path: Path) -> None:
    (tmp_path / accept.ACCEPT_FILENAME).write_text(
        "accepted:\n  - {address: x.y, reason: r, expires: 2027-01-01}\n", encoding="utf-8"
    )
    loaded = accept.load([(".", tmp_path)], tmp_path, today=TODAY)
    assert [item.id for item in loaded.entries] == [".::x.y"]
    assert loaded.problems == ()


def test_load_with_no_files_is_empty(tmp_path: Path) -> None:
    loaded = accept.load([(".", tmp_path)], tmp_path)
    assert loaded.entries == ()
    assert loaded.problems == ()


# --- judging and applying -------------------------------------------------


def test_an_entry_in_date_is_active() -> None:
    verdict = accept.judge(entry(), finding(), TODAY)
    assert verdict.status is AcceptanceStatus.ACTIVE
    assert verdict.active
    assert verdict.days_left == 30


def test_the_expiry_date_is_the_last_day_it_holds() -> None:
    last_day = accept.judge(entry(expires=TODAY), finding(), TODAY)
    assert last_day.active
    assert last_day.days_left == 0

    day_after = accept.judge(entry(expires=TODAY - timedelta(days=1)), finding(), TODAY)
    assert day_after.status is AcceptanceStatus.EXPIRED
    assert day_after.days_left == -1


def test_a_pinned_entry_holds_only_for_the_drift_it_names() -> None:
    reviewed = finding(after="203.0.113.0/24")
    pinned = entry(fingerprint=reviewed.fingerprint)
    assert accept.judge(pinned, reviewed, TODAY).active

    opened_further = finding(after="0.0.0.0/0")
    verdict = accept.judge(pinned, opened_further, TODAY)
    assert verdict.status is AcceptanceStatus.CHANGED
    assert not verdict.active


def test_an_unpinned_entry_covers_whatever_drift_is_there() -> None:
    assert accept.judge(entry(), finding(after="203.0.113.0/24"), TODAY).active
    assert accept.judge(entry(), finding(after="0.0.0.0/0"), TODAY).active


def test_expired_wins_over_changed() -> None:
    stale = entry(fingerprint="000000000000", expires=TODAY - timedelta(days=3))
    assert accept.judge(stale, finding(), TODAY).status is AcceptanceStatus.EXPIRED


def test_attach_matches_on_stack_and_address_exactly() -> None:
    mine = finding()
    other_stack = finding(stack="infra/dev")
    other_address = finding("aws_security_group.api2")
    outcome = accept.attach([mine, other_stack, other_address], [entry()], TODAY)
    accepted = [item.id for item in outcome.findings if item.accepted]
    assert accepted == [mine.id]
    assert outcome.findings[1].acceptance is None
    assert outcome.findings[2].acceptance is None
    assert outcome.unused == ()


def test_an_expired_entry_is_attached_but_the_finding_is_not_accepted() -> None:
    outcome = accept.attach([finding()], [entry(expires=TODAY - timedelta(days=1))], TODAY)
    (only,) = outcome.findings
    assert only.acceptance is not None
    assert only.acceptance.status is AcceptanceStatus.EXPIRED
    assert not only.accepted


def test_an_active_entry_wins_over_an_expired_one_for_the_same_resource() -> None:
    entries = [entry(expires=TODAY - timedelta(days=5)), entry(expires=TODAY + timedelta(days=5))]
    (only,) = accept.attach([finding()], entries, TODAY).findings
    assert only.accepted
    assert only.acceptance is not None
    assert only.acceptance.days_left == 5


def test_entries_that_match_nothing_are_unused() -> None:
    gone = entry("aws_db_instance.primary")
    outcome = accept.attach([finding()], [entry(), gone], TODAY)
    assert outcome.unused == (gone,)


def test_an_entry_is_not_called_unused_when_its_stack_was_not_checked() -> None:
    """A failed stack says nothing about whether the drift is still there."""
    elsewhere = entry("aws_db_instance.primary", stack="infra/legacy")
    here = entry("aws_db_instance.primary")
    outcome = accept.attach([], [elsewhere, here], TODAY, checked_stacks=["infra/prod"])
    assert outcome.unused == (here,)


# --- writing and describing -----------------------------------------------


def test_a_rendered_entry_parses_back_to_the_same_thing() -> None:
    awkward = 'module.api["eu-west-1"].aws_security_group.this[0]'
    text = "accepted:\n" + accept.render_entry(
        stack="infra/prod",
        address=awkward,
        reason='Partner: "cutover" # not a comment',
        expires=date(2027, 1, 15),
        fingerprint="123456789012",
        owner="dmitri",
    )
    parsed = accept.parse(text, today=TODAY)
    assert parsed.problems == ()
    (only,) = parsed.entries
    assert only.address == awkward
    assert only.reason == 'Partner: "cutover" # not a comment'
    assert only.fingerprint == "123456789012"
    assert only.expires == date(2027, 1, 15)


def test_describe_says_what_state_the_acceptance_is_in() -> None:
    active = accept.judge(entry(), finding(), TODAY)
    assert accept.describe(active) == "accepted by dmitri until 2027-01-06"

    soon = accept.judge(entry(expires=TODAY + timedelta(days=3), owner=None), finding(), TODAY)
    assert accept.describe(soon) == "accepted until 2026-12-10 (3 days left)"

    last = accept.judge(entry(expires=TODAY), finding(), TODAY)
    assert "(last day)" in accept.describe(last)

    expired = accept.judge(entry(expires=TODAY - timedelta(days=1)), finding(), TODAY)
    assert accept.describe(expired) == "acceptance by dmitri expired on 2026-12-06"

    changed = accept.judge(entry(fingerprint="000000000000"), finding(), TODAY)
    assert "the drift has changed since" in accept.describe(changed)
    # The same words from a finding read back out of a JSON report.
    assert accept.describe(changed.to_dict()) == accept.describe(changed)
