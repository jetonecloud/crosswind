"""Timelines across many reports.

Most of these are about not claiming more than the reports show: an episode
ends only when a report looked, a recurrence needs a confirmed fix in the
middle, and an age is a lower bound.
"""

from __future__ import annotations

import json
from datetime import datetime
from pathlib import Path
from typing import Any

import pytest

from crosswind.core.compare import CompareError, parse_report
from crosswind.core.findings import Severity
from crosswind.core.history import (
    History,
    HistoryError,
    Standing,
    Timeline,
    build_history,
    collect_reports,
)

ADDRESS = "aws_security_group.web"


def finding(
    address: str = ADDRESS,
    *,
    severity: str = "critical",
    after: str = "0.0.0.0/0",
    actor: str | None = None,
    accepted: bool = False,
) -> dict[str, Any]:
    return {
        "id": f"infra/prod::{address}",
        "stack": "infra/prod",
        "address": address,
        "severity": severity,
        "drift_kind": "changed",
        "changes": [{"path": "cidr", "before": "10.0.0.0/8", "after": after}],
        "attribution": {
            "confidence": "high" if actor else "unknown",
            "actor": actor,
            "event": {"event_name": "Authorize", "event_time": "2026-11-01T08:00:00+00:00"}
            if actor
            else None,
        },
        "acceptance": {"status": "active", "expires": "2027-01-01"} if accepted else None,
    }


def day(
    number: int,
    *findings: dict[str, Any],
    status: str = "drifted",
    ignored: int = 0,
    path: str = "infra/prod",
    **extra: Any,
) -> dict[str, Any]:
    """The report from day `number` of November."""
    return {
        "schema_version": "1.2",
        "tool": "crosswind",
        "generated_at": f"2026-11-{number:02d}T09:00:00+00:00",
        "min_severity": "low",
        "account": None,
        "stacks": [{"path": path, "status": status, "ignored": ignored}],
        "findings": [item for item in findings if not item["acceptance"]],
        "accepted": [item for item in findings if item["acceptance"]],
        **extra,
    }


def history(*reports: dict[str, Any], **kwargs: Any) -> History:
    return build_history(
        [parse_report(data, source=f"{index}.json") for index, data in enumerate(reports)],
        **kwargs,
    )


def only(*reports: dict[str, Any]) -> Timeline:
    (timeline,) = history(*reports).timelines
    return timeline


def at(number: int) -> datetime:
    return datetime.fromisoformat(f"2026-11-{number:02d}T09:00:00+00:00")


# --- ages -----------------------------------------------------------------


def test_an_open_finding_is_as_old_as_its_first_sighting() -> None:
    item = only(day(1), day(3, finding()), day(9, finding()))
    assert item.standing is Standing.OPEN
    assert (item.current.first_seen, item.current.clear_before) == (at(3), at(1))
    assert item.current.days == 6


def test_drift_in_the_first_report_may_be_older_than_the_series() -> None:
    assert only(day(1, finding()), day(9, finding())).current.clear_before is None


@pytest.mark.parametrize(
    "earlier",
    [
        day(1, status="failed"),
        day(1, path="infra/other"),
        day(1, ignored=1),
    ],
)
def test_a_report_that_did_not_look_does_not_date_the_start(earlier: dict[str, Any]) -> None:
    assert only(earlier, day(3, finding())).current.clear_before is None


def test_a_report_that_would_have_hidden_it_does_not_date_the_start() -> None:
    item = only(day(1, min_severity="high"), day(3, finding(severity="low")))
    assert item.current.clear_before is None


def test_reports_are_ordered_by_when_they_were_generated() -> None:
    item = only(day(9, finding()), day(1), day(3, finding()))
    assert (item.current.clear_before, item.current.days) == (at(1), 6)


# --- resolved, or only out of sight ---------------------------------------


def test_the_first_report_to_confirm_it_gone_ends_the_episode() -> None:
    item = only(day(1), day(2, finding()), day(3, status="failed"), day(5), day(9))
    assert item.standing is Standing.RESOLVED
    assert item.current.resolved_at == at(5)
    assert item.current.days_to_resolve == 3


def test_a_failed_stack_never_resolves_anything() -> None:
    item = only(day(1, finding()), day(2, status="failed"))
    assert (item.standing, item.reason) == (Standing.UNVERIFIED, "stack_failed")
    assert item.current.resolved_at is None


def test_a_finding_confirmed_gone_stays_resolved_when_the_stack_later_fails() -> None:
    result = history(day(1, finding()), day(2), day(3, status="failed"))
    assert result.timelines[0].standing is Standing.RESOLVED
    assert result.failed_stacks == ("infra/prod",)


def test_time_to_resolve_needs_both_ends() -> None:
    """Drift that predates the series has no known start to measure from."""
    result = history(day(1, finding()), day(5))
    assert result.timelines[0].standing is Standing.RESOLVED
    assert result.median_days_to_resolve is None


def test_median_is_over_timed_episodes() -> None:
    result = history(
        day(1),
        day(2, finding("a.a"), finding("a.b")),
        day(4, finding("a.b")),
        day(10),
    )
    assert sorted(result.resolve_times) == [2, 8]
    assert result.median_days_to_resolve == 5.0


# --- coming back ----------------------------------------------------------


def test_drift_that_returns_after_a_confirmed_fix_is_a_recurrence() -> None:
    result = history(day(1), day(2, finding()), day(4), day(6), day(7, finding()), day(8))
    (item,) = result.timelines
    assert item.recurrences == 1
    assert item.episodes[0].resolved_at == at(4)
    assert item.episodes[1].clear_before == at(6)
    assert result.recurring == (item,)


@pytest.mark.parametrize(
    "gap",
    [day(4, status="failed"), day(4, path="infra/other"), day(4, ignored=3)],
)
def test_a_gap_nobody_looked_into_is_not_a_recurrence(gap: dict[str, Any]) -> None:
    item = only(day(2, finding()), gap, day(7, finding()))
    assert item.recurrences == 0
    assert item.current.days == 5


def test_a_severity_drop_behind_a_threshold_is_not_a_recurrence() -> None:
    """Critical, then hidden by `--min-severity high`, then seen as low.

    The middle report rules out the critical version and not the low one, so
    it cannot show there was ever a fix.
    """
    item = only(
        day(1, finding()),
        day(2, min_severity="high"),
        day(3, finding(severity="low")),
    )
    assert item.recurrences == 0


# --- acceptance and change ------------------------------------------------


def test_accepted_drift_is_still_there_and_not_open() -> None:
    result = history(day(1, finding()), day(5, finding(accepted=True)))
    assert result.timelines[0].standing is Standing.ACCEPTED
    assert result.timelines[0].current.days == 4
    assert result.oldest_open is None
    assert [(point.total, point.accepted) for point in result.points] == [(1, 0), (0, 1)]


def test_revisions_count_changes_to_the_drift_itself() -> None:
    item = only(
        day(1, finding()),
        day(2, finding(severity="high")),
        day(3, finding(after="192.0.2.0/24")),
    )
    assert item.current.revisions == 1


# --- who ------------------------------------------------------------------


def test_a_name_outlives_cloudtrail() -> None:
    item = only(day(1, finding(actor="dmitri")), day(9, finding()))
    assert item.culprit is not None
    assert (item.culprit.actor, item.culprit.reported_at) == ("dmitri", at(1))


def test_a_name_is_not_carried_onto_a_different_change() -> None:
    item = only(day(1, finding(actor="dmitri")), day(9, finding(after="192.0.2.0/24")))
    assert item.culprit is None


def test_a_name_is_not_carried_across_a_fix() -> None:
    item = only(day(1, finding(actor="dmitri")), day(5), day(9, finding()))
    assert item.culprit is None


# --- what can share a timeline --------------------------------------------


def test_two_accounts_are_refused() -> None:
    with pytest.raises(HistoryError, match="different AWS accounts"):
        history(day(1, account="111111111111"), day(2, account="222222222222"))


def test_two_scan_roots_are_refused() -> None:
    with pytest.raises(HistoryError, match="different directories"):
        history(day(1, source_root="infra/prod"), day(2, source_root="infra/staging"))


def test_a_run_without_credentials_shares_the_known_account() -> None:
    assert history(day(1, account="111111111111"), day(2)).account == "111111111111"


def test_a_report_without_a_date_is_refused() -> None:
    with pytest.raises(HistoryError, match="when it was generated"):
        history(day(1, generated_at=None))


def test_no_reports_is_refused() -> None:
    with pytest.raises(HistoryError):
        build_history([])


def test_copies_are_counted_once() -> None:
    result = history(day(1, finding()), day(1, finding()), day(2, finding()))
    assert len(result.points) == 2
    assert "1 report was a copy" in result.notes[0]


def test_a_time_without_a_zone_is_read_as_utc() -> None:
    item = only(day(1, finding(), generated_at="2026-11-01T09:00:00"), day(3, finding()))
    assert item.current.days == 2


def test_notes_say_when_the_trend_is_not_like_for_like() -> None:
    notes = " ".join(history(day(1), day(2, path="infra/other", min_severity="high")).notes)
    assert "--min-severity" in notes
    assert "same stacks" in notes


def test_open_and_critical_sorts_first() -> None:
    result = history(
        day(1, finding("a.gone")),
        day(2, finding("a.low", severity="low"), finding("a.crit")),
    )
    assert [item.address for item in result.timelines] == ["a.crit", "a.low", "a.gone"]


# --- the age limit --------------------------------------------------------


@pytest.mark.parametrize(("limit", "code"), [(7, 1), (8, 0), (None, 0)])
def test_the_limit_is_more_than_not_at_least(limit: int | None, code: int) -> None:
    result = history(day(1, finding()), day(9, finding()), max_age_days=limit)
    assert result.exit_code == code


def test_only_findings_at_the_threshold_can_be_overdue() -> None:
    old = finding(severity="low")
    result = history(day(1, old), day(9, old), max_age_days=1, age_threshold=Severity.HIGH)
    assert result.overdue == ()


def test_accepted_drift_is_never_overdue() -> None:
    result = history(day(1, finding()), day(9, finding(accepted=True)), max_age_days=1)
    assert result.exit_code == 0


def test_resolved_drift_is_never_overdue() -> None:
    assert history(day(1, finding()), day(9, finding()), day(10), max_age_days=1).exit_code == 0


def test_leaving_a_stack_out_does_not_meet_the_limit() -> None:
    result = history(
        day(1, finding()), day(9, finding()), day(10, path="infra/other"), max_age_days=7
    )
    assert result.exit_code == 1


def test_a_fix_restarts_the_clock() -> None:
    result = history(day(1, finding()), day(8), day(9, finding()), max_age_days=7)
    assert result.exit_code == 0


def test_a_hole_beats_an_overdue_finding() -> None:
    result = history(day(1, finding()), day(9, finding()), day(10, status="failed"), max_age_days=1)
    assert (len(result.overdue), result.exit_code) == (1, 2)


# --- reading a directory --------------------------------------------------


def save(path: Path, data: Any) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(data if isinstance(data, str) else json.dumps(data), encoding="utf-8")
    return path


def test_a_directory_is_searched_at_any_depth(tmp_path: Path) -> None:
    save(tmp_path / "run-1" / "crosswind-report.json", day(1))
    save(tmp_path / "run-2" / "crosswind-report.json", day(2))
    reports, notes = collect_reports([tmp_path])
    assert len(reports) == 2
    assert notes == ()


def test_other_json_in_a_directory_is_skipped_and_named(tmp_path: Path) -> None:
    save(tmp_path / "report.json", day(1))
    save(tmp_path / "package.json", {"name": "other"})
    save(tmp_path / "cut-short.json", '{"tool": "crossw')
    reports, notes = collect_reports([tmp_path])
    assert len(reports) == 1
    assert len(notes) == 2
    assert any("cut-short.json" in note for note in notes)


def test_many_skipped_files_are_summed_up(tmp_path: Path) -> None:
    save(tmp_path / "report.json", day(1))
    for index in range(9):
        save(tmp_path / f"other-{index}.json", {})
    _, notes = collect_reports([tmp_path])
    assert len(notes) == 6
    assert "4 more" in notes[-1]


def test_a_file_named_outright_must_be_a_report(tmp_path: Path) -> None:
    with pytest.raises(CompareError):
        collect_reports([save(tmp_path / "package.json", {})])


def test_a_directory_with_no_reports_is_an_error(tmp_path: Path) -> None:
    save(tmp_path / "package.json", {})
    with pytest.raises(HistoryError, match="no scan reports"):
        collect_reports([tmp_path])


def test_a_file_reached_twice_is_read_once(tmp_path: Path) -> None:
    path = save(tmp_path / "report.json", day(1))
    assert len(collect_reports([path, tmp_path])[0]) == 1
