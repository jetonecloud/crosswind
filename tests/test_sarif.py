"""The SARIF format: drift as code-scanning alerts on the declaring line."""

from __future__ import annotations

import json
from dataclasses import replace
from datetime import date
from typing import Any

from test_report import attributed, finding, report

from crosswind import __version__
from crosswind.core.findings import (
    Acceptance,
    AcceptanceStatus,
    AttributeChange,
    DriftKind,
    Severity,
    SourceLocation,
    StackResult,
    StackStatus,
)
from crosswind.core.report import render
from crosswind.core.scan import Report


def sarif(report_obj: Report) -> dict[str, Any]:
    payload: dict[str, Any] = json.loads(render(report_obj, "sarif"))
    return payload


def run_of(report_obj: Report) -> dict[str, Any]:
    payload = sarif(report_obj)
    assert len(payload["runs"]) == 1
    run: dict[str, Any] = payload["runs"][0]
    return run


def drifted(*findings: Any, path: str = "infra/prod", source_file: str | None = None) -> Any:
    return (
        StackResult(
            path=path, status=StackStatus.DRIFTED, findings=findings, source_file=source_file
        ),
    )


LOCATED = SourceLocation(file="infra/prod/network.tf", line=12)


def test_the_document_is_sarif_2_1_0() -> None:
    payload = sarif(report())

    assert payload["version"] == "2.1.0"
    assert "sarif-2.1.0" in payload["$schema"]
    driver = payload["runs"][0]["tool"]["driver"]
    assert driver["name"] == "Crosswind"
    assert driver["version"] == __version__


def test_a_finding_is_a_result_on_its_declaring_line() -> None:
    run = run_of(report(stacks=drifted(replace(finding(), location=LOCATED))))

    (result,) = run["results"]
    physical = result["locations"][0]["physicalLocation"]
    assert physical["artifactLocation"] == {
        "uri": "infra/prod/network.tf",
        "uriBaseId": "%SRCROOT%",
    }
    assert physical["region"] == {"startLine": 12}
    logical = result["locations"][0]["logicalLocations"][0]
    assert logical["fullyQualifiedName"] == "aws_security_group.web"


def test_locations_are_made_relative_to_the_repository() -> None:
    run = run_of(
        report(stacks=drifted(replace(finding(), location=LOCATED)), source_root="terraform")
    )

    uri = run["results"][0]["locations"][0]["physicalLocation"]["artifactLocation"]["uri"]
    assert uri == "terraform/infra/prod/network.tf"


def test_without_a_location_the_stack_main_file_is_used() -> None:
    run = run_of(report(stacks=drifted(finding(), source_file="infra/prod/main.tf")))

    physical = run["results"][0]["locations"][0]["physicalLocation"]
    assert physical["artifactLocation"]["uri"] == "infra/prod/main.tf"
    assert physical["region"]["startLine"] == 1


def test_the_rule_is_the_severity_rule() -> None:
    run = run_of(report())

    (rule,) = run["tool"]["driver"]["rules"]
    (result,) = run["results"]
    assert rule["id"] == "drift/sg-ingress-public"
    assert rule["name"] == "SgIngressPublic"
    assert result["ruleId"] == "drift/sg-ingress-public"
    assert result["ruleIndex"] == 0
    assert rule["shortDescription"]["text"].startswith("An inbound rule")
    assert rule["helpUri"].endswith("docs/severity-rules.md")


def test_levels_and_security_severity_follow_the_severity() -> None:
    findings = [
        replace(finding(address=f"aws_x.{level.value}"), severity=level, severity_rule=level.value)
        for level in Severity
    ]
    run = run_of(report(stacks=drifted(*findings)))

    levels = {r["properties"]["severity"]: r["level"] for r in run["results"]}
    assert levels == {"critical": "error", "high": "error", "medium": "warning", "low": "note"}
    rules = {rule["id"]: rule["properties"] for rule in run["tool"]["driver"]["rules"]}
    assert rules["drift/critical"]["security-severity"] == "9.5"
    assert rules["drift/high"]["security-severity"] == "7.5"
    assert "security-severity" not in rules["drift/medium"]
    assert "security" in rules["drift/critical"]["tags"]
    assert "security" not in rules["drift/low"]["tags"]


def test_findings_below_the_threshold_are_left_out() -> None:
    low = replace(finding(address="aws_x.low"), severity=Severity.LOW)
    run = run_of(report(stacks=drifted(finding(), low), min_severity=Severity.HIGH))

    assert [r["properties"]["address"] for r in run["results"]] == ["aws_security_group.web"]


def test_the_message_says_what_changed_who_and_what_to_do() -> None:
    run = run_of(report(stacks=drifted(replace(finding(), attribution=attributed("dmitri")))))

    text = run["results"][0]["message"]["text"]
    assert "aws_security_group.web has drifted from its code." in text
    assert "ingress.0.cidr_blocks.0: 10.0.0.0/8 -> 0.0.0.0/0" in text
    assert "whole internet" in text
    assert "dmitri" in text
    assert "Recommendation: revert." in text


def test_an_unknown_actor_is_said_to_be_unknown() -> None:
    text = run_of(report())["results"][0]["message"]["text"]

    assert "Who: unknown (CloudTrail has no matching event)." in text


def test_a_deleted_resource_says_so_without_listing_its_state() -> None:
    deleted = replace(
        finding(),
        kind=DriftKind.DELETED,
        changes=(AttributeChange(path="(resource)", before="(exists)", after=None),),
    )

    text = run_of(report(stacks=drifted(deleted)))["results"][0]["message"]["text"]

    assert "was deleted outside Terraform" in text
    assert "Changed:" not in text


def test_long_change_lists_and_values_are_cut() -> None:
    changes = tuple(
        AttributeChange(path=f"tags.k{index}", before="x" * 200, after="y") for index in range(8)
    )
    text = run_of(report(stacks=drifted(replace(finding(), changes=changes))))["results"][0][
        "message"
    ]["text"]

    assert "and 3 more" in text
    assert "x" * 100 not in text


def test_the_same_resource_keeps_the_same_alert_fingerprint() -> None:
    first = run_of(report())["results"][0]["partialFingerprints"]
    changed = replace(
        finding(),
        changes=(AttributeChange(path="description", before="a", after="b"),),
    )
    second = run_of(report(stacks=drifted(changed)))["results"][0]["partialFingerprints"]
    other = run_of(report(stacks=drifted(finding(address="aws_security_group.other"))))

    assert first == second
    assert other["results"][0]["partialFingerprints"] != first


def test_accepted_drift_is_suppressed_with_its_reason() -> None:
    acceptance = Acceptance(
        status=AcceptanceStatus.ACTIVE,
        reason="Partner cutover, OPS-412",
        expires=date(2027, 1, 15),
        days_left=30,
        owner="dmitri",
        source=".crosswind-accept.yml",
    )
    run = run_of(report(stacks=drifted(replace(finding(), acceptance=acceptance))))

    (result,) = run["results"]
    (suppression,) = result["suppressions"]
    assert suppression["kind"] == "external"
    assert suppression["status"] == "accepted"
    assert "Partner cutover, OPS-412" in suppression["justification"]
    assert "until 2027-01-15" in suppression["justification"]
    location = suppression["location"]["physicalLocation"]["artifactLocation"]
    assert location["uri"] == ".crosswind-accept.yml"


def test_an_expired_acceptance_is_not_a_suppression() -> None:
    acceptance = Acceptance(
        status=AcceptanceStatus.EXPIRED,
        reason="Partner cutover",
        expires=date(2026, 10, 1),
        days_left=-33,
    )
    run = run_of(report(stacks=drifted(replace(finding(), acceptance=acceptance))))

    (result,) = run["results"]
    assert "suppressions" not in result
    assert "expired on 2026-10-01" in result["message"]["text"]


def test_a_stack_that_could_not_be_checked_is_an_error_result() -> None:
    failed = StackResult(
        path="infra/broken",
        status=StackStatus.FAILED,
        error="\nError: no valid credential sources found\nmore detail",
        source_file="infra/broken/main.tf",
    )
    run = run_of(report(stacks=(failed,)))

    (result,) = run["results"]
    assert result["ruleId"] == "stack-not-checked"
    assert result["level"] == "error"
    assert "not known to be clean" in result["message"]["text"]
    assert "no valid credential sources" in result["message"]["text"]
    uri = result["locations"][0]["physicalLocation"]["artifactLocation"]["uri"]
    assert uri == "infra/broken/main.tf"
    invocation = run["invocations"][0]
    assert invocation["executionSuccessful"] is False
    assert invocation["exitCode"] == 2
    assert invocation["toolExecutionNotifications"][0]["level"] == "error"


def test_a_clean_run_is_successful_with_no_results() -> None:
    clean = report(stacks=(StackResult(path="infra/prod", status=StackStatus.CLEAN),))

    run = run_of(clean)

    assert run["results"] == []
    assert run["tool"]["driver"]["rules"] == []
    assert run["invocations"][0]["executionSuccessful"] is True


def test_report_notes_become_notifications() -> None:
    run = run_of(report(notes=("An acceptance entry was skipped.",), attribution_note="No AWS."))

    texts = [n["message"]["text"] for n in run["invocations"][0]["toolExecutionNotifications"]]
    assert texts == ["No AWS.", "An acceptance entry was skipped."]


def test_rules_are_listed_once_and_in_a_stable_order() -> None:
    findings = [
        replace(finding(address="aws_x.b"), severity_rule="zeta"),
        replace(finding(address="aws_x.a"), severity_rule="alpha"),
        replace(finding(address="aws_x.c"), severity_rule="alpha"),
    ]
    run = run_of(report(stacks=drifted(*findings)))

    assert [rule["id"] for rule in run["tool"]["driver"]["rules"]] == ["drift/alpha", "drift/zeta"]
    for result in run["results"]:
        assert run["tool"]["driver"]["rules"][result["ruleIndex"]]["id"] == result["ruleId"]


def test_the_output_is_stable() -> None:
    assert render(report(), "sarif") == render(report(), "sarif")
