"""Rendering a history.

What must survive into every format: a stack the latest run could not check,
a finding nobody has confirmed as fixed, and an age that is only a minimum.
"""

from __future__ import annotations

import json
from typing import Any

import pytest

from crosswind.core.compare import parse_report
from crosswind.core.history import History, build_history
from crosswind.core.report import history as history_report
from crosswind.core.report import history_html
from crosswind.core.report.history import (
    HISTORY_FORMATS,
    HISTORY_RENDERERS,
    render_history_json,
    render_history_markdown,
    render_history_terminal,
)
from crosswind.core.report.history_html import _scale, render_history_html


def finding(
    address: str,
    *,
    stack: str = "infra/prod",
    severity: str = "high",
    actor: str | None = None,
    accepted: bool = False,
) -> dict[str, Any]:
    return {
        "id": f"{stack}::{address}",
        "stack": stack,
        "address": address,
        "severity": severity,
        "drift_kind": "changed",
        "changes": [{"path": "description", "before": "VALUE-BEFORE", "after": "VALUE-AFTER"}],
        "attribution": {
            "confidence": "high" if actor else "unknown",
            "actor": actor,
            "event": {"event_name": "PutThing"} if actor else None,
        },
        "acceptance": {"status": "active", "expires": "2027-01-15", "owner": "dana"}
        if accepted
        else None,
    }


def report(day: int, *findings: dict[str, Any], failed: tuple[str, ...] = ()) -> dict[str, Any]:
    return {
        "schema_version": "1.2",
        "tool": "crosswind",
        "generated_at": f"2026-11-{day:02d}T09:00:00+00:00",
        "min_severity": "low",
        "account": "111111111111",
        "stacks": [
            {"path": path, "status": "failed" if path in failed else "drifted", "ignored": 0}
            for path in ("infra/prod", "infra/legacy")
        ],
        "findings": [item for item in findings if not item["acceptance"]],
        "accepted": [item for item in findings if item["acceptance"]],
    }


def build(*reports: dict[str, Any], **kwargs: Any) -> History:
    return build_history([parse_report(data, source="r.json") for data in reports], **kwargs)


def sample() -> History:
    """One of everything: open, back again, lost from view, accepted, fixed."""
    old = finding("aws_db_instance.old", actor="dmitri")
    back = finding("aws_iam_role.back", severity="critical")
    lost = finding("aws_instance.lost", stack="infra/legacy", severity="medium")
    kept = finding("aws_lb.kept", accepted=True)
    fixed = finding("aws_s3_bucket.fixed", severity="low")
    quiet = finding("aws_db_instance.old")
    return build(
        report(1, old, lost),
        report(3, old, lost, back, kept, fixed),
        report(6, quiet, lost, kept),
        report(9, quiet, back, kept, failed=("infra/legacy",)),
    )


@pytest.mark.parametrize("fmt", HISTORY_FORMATS)
def test_every_format_shows_the_stack_nobody_could_check(fmt: str) -> None:
    assert "infra/legacy" in HISTORY_RENDERERS[fmt](sample())


@pytest.mark.parametrize("fmt", HISTORY_FORMATS)
@pytest.mark.parametrize(
    "address",
    ["db_instance.old", "iam_role.back", "instance.lost", "lb.kept", "s3_bucket.fixed"],
)
def test_every_format_shows_every_finding(fmt: str, address: str) -> None:
    assert address in HISTORY_RENDERERS[fmt](sample())


@pytest.mark.parametrize("fmt", HISTORY_FORMATS)
def test_no_format_shows_an_attribute_value(fmt: str) -> None:
    assert "VALUE-" not in HISTORY_RENDERERS[fmt](sample())


@pytest.mark.parametrize("fmt", [fmt for fmt in HISTORY_FORMATS if fmt != "json"])
@pytest.mark.parametrize(
    "words",
    [
        "at least 8 days",
        "no earlier report rules it out",
        "came back once",
        "its stack could not be checked",
        "accepted by dana until 2027-01-15",
        "from the 2026-11-03 report",
        "confirmed gone",
    ],
)
def test_every_readable_format_says_what_it_knows(fmt: str, words: str) -> None:
    assert words in HISTORY_RENDERERS[fmt](sample())


def test_terminal_puts_the_hole_and_open_drift_first() -> None:
    text = render_history_terminal(sample())
    order = ["COULD NOT CHECK 1 STACK", "TREND", "OPEN (2)", "NOT VERIFIED (1)", "RESOLVED (1)"]
    assert [text.index(item) for item in order] == sorted(text.index(item) for item in order)
    assert text.isascii()


def test_terminal_caps_long_lists(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(history_report, "TERMINAL_LIMIT", 1)
    monkeypatch.setattr(history_report, "TREND_LIMIT", 2)
    text = render_history_terminal(sample())
    assert "... and 1 more" in text
    assert "... 2 earlier" in text


def test_markdown_collapses_what_was_dealt_with() -> None:
    text = render_history_markdown(sample())
    assert "> [!WARNING]" in text
    assert "<details><summary>Resolved (1)</summary>" in text
    assert "### Open (2)" in text


def test_markdown_escapes_what_would_break_a_table() -> None:
    text = render_history_markdown(build(report(1, finding('aws_lb.x["a|<b>"]'))))
    assert "a\\|&lt;b&gt;" in text


def test_markdown_caps_long_lists(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(history_report, "MARKDOWN_LIMIT", 1)
    text = render_history_markdown(sample())
    assert "1 more in the JSON history" in text
    assert "3 earlier in the JSON history" in text


def test_markdown_stays_under_the_job_summary_limit(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(history_report, "MAX_CHARS", 600)
    text = render_history_markdown(sample())
    assert "Truncated" in text
    assert len(text) < 700


@pytest.mark.parametrize("render", [render_history_terminal, render_history_markdown])
def test_the_median_says_what_it_was_measured_on(render: Any) -> None:
    assert "Median time to resolve: 3 days (from 2 findings" in render(sample())


def test_html_shows_the_median_as_a_figure_with_its_basis() -> None:
    text = render_history_html(sample())
    assert '<span class="count">3 days</span>' in text
    assert "from 2 findings seen both appearing and gone" in text


def test_html_is_self_contained_and_has_no_script() -> None:
    text = render_history_html(sample())
    for banned in ("<script", "<link", "<img", "@import", "url(", "src="):
        assert banned not in text


def test_html_escapes_addresses() -> None:
    text = render_history_html(build(report(1, finding('aws_lb.x["<script>"]'))))
    assert "<script>" not in text
    assert "&lt;script&gt;" in text


def test_html_puts_the_hole_above_the_chart_and_the_chart_above_findings() -> None:
    text = render_history_html(sample())
    order = ["Could not check 1 stack", "<svg", "<h2>Open (2)", "<h2>Resolved (1)"]
    assert [text.index(item) for item in order] == sorted(text.index(item) for item in order)


def test_the_chart_has_a_column_and_a_table_row_per_report() -> None:
    text = render_history_html(sample())
    assert text.count("<g><title>") == 4
    assert text.count('class="mark"') == 1, "one report had a stack it could not check"
    assert text.count("<td>2026-11-") == 4


def test_the_chart_keeps_the_latest_reports(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(history_html, "CHART_LIMIT", 2)
    text = render_history_html(sample())
    assert text.count("<g><title>") == 2
    assert "2 earlier are in the JSON history" in text


@pytest.mark.parametrize("highest", [0, 1, 4, 5, 6, 11, 23, 60, 487, 12_345])
def test_the_scale_covers_the_tallest_column_in_a_few_steps(highest: int) -> None:
    step, ceiling = _scale(highest)
    assert ceiling >= max(highest, 1)
    assert ceiling % step == 0
    assert ceiling // step <= 5


def test_a_series_with_no_drift_still_draws() -> None:
    assert "<svg" in render_history_html(build(report(1), report(2)))


def test_a_series_with_no_drift_says_so() -> None:
    assert "no drift in any report" in render_history_terminal(build(report(1), report(2)))


@pytest.mark.parametrize("fmt", [fmt for fmt in HISTORY_FORMATS if fmt != "json"])
def test_every_readable_format_marks_what_is_over_the_limit(fmt: str) -> None:
    old = finding("aws_lb.old")
    text = HISTORY_RENDERERS[fmt](build(report(1, old), report(9, old), max_age_days=7))
    assert "over the limit of 7 days" in text
    assert "Exit 1: 1 finding at or above low open for more than 7 days." in text


def test_json_marks_what_is_over_the_limit() -> None:
    old = finding("aws_lb.old")
    history = build(report(1, old), report(9, old), max_age_days=7)
    data = json.loads(render_history_json(history))
    assert (data["max_age_days"], data["age_threshold"]) == (7, "low")
    assert data["findings"][0]["overdue"] is True
    assert (data["summary"]["overdue"], data["summary"]["exit_code"]) == (1, 1)


def test_json_is_versioned_and_complete() -> None:
    data = json.loads(render_history_json(sample()))
    assert (data["kind"], data["schema_version"]) == ("history", "1.0")
    assert data["summary"] == {
        "reports": 4,
        "days": 8,
        "open": 2,
        "accepted": 1,
        "unverified": 1,
        "resolved": 1,
        "recurring": 1,
        "overdue": 0,
        "oldest_open_days": 8,
        "median_days_to_resolve": 3.0,
        "episodes_timed": 2,
        "stacks_failed": 1,
        "exit_code": 2,
    }
    assert [point["findings"] for point in data["trend"]] == [2, 4, 2, 2]
    back = next(item for item in data["findings"] if item["address"] == "aws_iam_role.back")
    assert [episode["resolved_at"] is None for episode in back["episodes"]] == [False, True]
