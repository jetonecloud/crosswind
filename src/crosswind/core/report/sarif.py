"""SARIF 2.1.0: drift where code review already looks.

SARIF is what GitHub code scanning, and most other code-review tools, read.
In this format a finding is an alert on the line that declares the resource,
so the person who opens the Security tab, or reviews the next change to that
file, sees that the code no longer describes what is running.

Four decisions shape it:

- **One rule per severity rule.** `ruleId` is the `severity.yml` rule that
  scored the finding, prefixed `drift/`, so an alert names its rule exactly as
  every other format does, and a team can filter on it.
- **Level from severity.** Critical and high are `error`, medium `warning`,
  low `note`. Critical and high are also tagged `security` and carry
  `security-severity`, which is what GitHub sorts security alerts by.
- **A stack that could not be checked is a result, not a footnote.** It is an
  `error` under the rule `stack-not-checked`, pointed at the stack's main
  file, and the run's invocation says it did not succeed. Leaving it out would
  make an empty Security tab read as "no drift", the one thing a Crosswind
  report must never say about a stack it did not see.
- **Accepted drift is suppressed, not dropped.** It goes in with a SARIF
  `suppression` carrying the reason, the owner and the end date, as every
  other format keeps it in a section of its own.

Locations are made relative to the repository when the report knows where
the scan root sits in one (`Report.source_root`), so a scan of `infra/prod`
points at `infra/prod/network/main.tf`, which is the path GitHub resolves.
`partialFingerprints` are built from the finding's id, the stack and the
address, so the same resource is the same alert on every run.
"""

from __future__ import annotations

import hashlib
import json
import posixpath
from typing import Any

from crosswind import __version__
from crosswind.core.accept import describe as describe_acceptance
from crosswind.core.findings import DriftKind, Finding, Severity, StackResult
from crosswind.core.report.words import owner_names, reason
from crosswind.core.scan import Report

SARIF_VERSION = "2.1.0"
SARIF_SCHEMA = "https://json.schemastore.org/sarif-2.1.0.json"

INFORMATION_URI = "https://github.com/jetonecloud/crosswind"
RULES_HELP_URI = f"{INFORMATION_URI}/blob/main/docs/severity-rules.md"
FAILED_HELP_URI = (
    f"{INFORMATION_URI}/blob/main/docs/code-scanning.md#stacks-that-could-not-be-checked"
)

#: The rule every stack that could not be checked is reported under.
FAILED_RULE = "stack-not-checked"

#: Prefix for rules named after `severity.yml`, so they cannot collide with
#: `stack-not-checked` or with another tool's rules in the same upload.
RULE_PREFIX = "drift/"

LEVELS: dict[Severity, str] = {
    Severity.CRITICAL: "error",
    Severity.HIGH: "error",
    Severity.MEDIUM: "warning",
    Severity.LOW: "note",
}

#: GitHub's scale: over 9.0 is critical, 7.0 to 8.9 high. Only set on the two
#: levels Crosswind treats as security problems.
SECURITY_SEVERITY: dict[Severity, str] = {
    Severity.CRITICAL: "9.5",
    Severity.HIGH: "7.5",
}

#: Changes listed in an alert's message. The full list is in the other
#: formats; an alert is a pointer with enough to judge it by.
MESSAGE_CHANGES = 5
#: Longest value quoted in a message before it is cut.
VALUE_LIMIT = 80

FINGERPRINT_KEY = "crosswind/v1"


def render_sarif(report: Report) -> str:
    """The report as one SARIF 2.1.0 run."""
    stacks = {stack.path: stack for stack in report.stacks}
    shown = [*report.reportable, *report.accepted]

    rules: dict[str, dict[str, Any]] = {}
    results: list[dict[str, Any]] = []

    for stack in report.failed_stacks:
        rules.setdefault(FAILED_RULE, _failed_rule())
        results.append(_failed_result(stack, report.source_root))

    for finding in shown:
        rule_id = RULE_PREFIX + finding.severity_rule
        rules.setdefault(rule_id, _rule(rule_id, finding))
        results.append(_result(rule_id, finding, stacks.get(finding.stack), report.source_root))

    ordered_rules = sorted(rules.values(), key=lambda rule: str(rule["id"]))
    index = {rule["id"]: position for position, rule in enumerate(ordered_rules)}
    for result in results:
        result["ruleIndex"] = index[result["ruleId"]]

    run: dict[str, Any] = {
        "tool": {
            "driver": {
                "name": "Crosswind",
                "informationUri": INFORMATION_URI,
                "version": __version__,
                "semanticVersion": __version__,
                "rules": ordered_rules,
            }
        },
        "originalUriBaseIds": {
            "%SRCROOT%": {
                "description": {"text": "The root of the repository the scanned code lives in."}
            }
        },
        "invocations": [_invocation(report)],
        "results": results,
        "properties": {
            "minSeverity": report.min_severity.value,
            "stacksScanned": len(report.stacks),
            "stacksFailed": len(report.failed_stacks),
            "findingsReported": len(report.reportable),
            "findingsAccepted": len(report.accepted),
            "findingsIgnored": report.ignored_total,
        },
    }
    document = {"$schema": SARIF_SCHEMA, "version": SARIF_VERSION, "runs": [run]}
    return json.dumps(document, indent=2, sort_keys=True, ensure_ascii=False, default=str) + "\n"


def _invocation(report: Report) -> dict[str, Any]:
    """How the run went: unsuccessful whenever a stack could not be checked.

    The report's notes go along as notifications, so a consumer that only
    reads SARIF still learns that attribution was off or an acceptance file
    had a broken entry.
    """
    notifications: list[dict[str, Any]] = [
        {
            "level": "error",
            "message": {
                "text": f"Could not check {stack.path}: {stack.error or 'no detail recorded'}"
            },
        }
        for stack in report.failed_stacks
    ]
    notes = [*report.notes]
    if report.attribution_note:
        notes.insert(0, report.attribution_note)
    notifications.extend({"level": "note", "message": {"text": note}} for note in notes)
    return {
        "executionSuccessful": not report.failed_stacks,
        "exitCode": report.exit_code,
        "startTimeUtc": report.started_at.isoformat(),
        "endTimeUtc": report.finished_at.isoformat(),
        "toolExecutionNotifications": notifications,
    }


def _rule(rule_id: str, finding: Finding) -> dict[str, Any]:
    severity = finding.severity
    tags = ["drift", "terraform"]
    properties: dict[str, Any] = {"severity": severity.value}
    if severity in SECURITY_SEVERITY:
        tags.insert(0, "security")
        properties["security-severity"] = SECURITY_SEVERITY[severity]
    properties["tags"] = tags
    return {
        "id": rule_id,
        "name": _rule_name(finding.severity_rule),
        "shortDescription": {"text": finding.severity_reason},
        "fullDescription": {
            "text": (
                f"{finding.severity_reason} Scored {severity.value} by the "
                f"`{finding.severity_rule}` rule in Crosswind's severity rules."
            )
        },
        "help": {
            "text": (
                "The resource no longer matches its Terraform code. Either put it "
                "back the way the code says, or write the change into the code so "
                "it stops drifting. Crosswind is read-only and has done neither."
            )
        },
        "helpUri": RULES_HELP_URI,
        "defaultConfiguration": {"level": LEVELS[severity]},
        "properties": properties,
    }


def _failed_rule() -> dict[str, Any]:
    return {
        "id": FAILED_RULE,
        "name": "StackNotChecked",
        "shortDescription": {"text": "Crosswind could not check this stack."},
        "fullDescription": {
            "text": (
                "The stack could not be scanned, so it is not known to be clean. "
                "Fix the error and scan again."
            )
        },
        "help": {
            "text": (
                "A stack that could not be checked is never reported as clean. "
                "The error says why: most often a provider lock file is missing "
                "or the credentials cannot read the state."
            )
        },
        "helpUri": FAILED_HELP_URI,
        "defaultConfiguration": {"level": "error"},
        "properties": {"tags": ["drift", "terraform", "reliability"]},
    }


def _rule_name(rule_id: str) -> str:
    """`sg-ingress-public` as `SgIngressPublic`: SARIF wants an identifier."""
    words = [part for part in rule_id.replace("_", "-").split("-") if part]
    return "".join(word[:1].upper() + word[1:] for word in words) or "Drift"


def _result(
    rule_id: str, finding: Finding, stack: StackResult | None, source_root: str | None
) -> dict[str, Any]:
    if finding.location is not None:
        file, line = finding.location.file, finding.location.line
    elif stack is not None and stack.source_file:
        file, line = stack.source_file, 1
    else:
        file, line = finding.stack, 1

    result: dict[str, Any] = {
        "ruleId": rule_id,
        "level": LEVELS[finding.severity],
        "message": {"text": _message(finding)},
        "locations": [_location(file, line, source_root, finding.address)],
        "partialFingerprints": {FINGERPRINT_KEY: _hash(finding.id)},
        "properties": {
            "stack": finding.stack,
            "address": finding.address,
            "resourceType": finding.resource_type,
            "driftKind": finding.kind.value,
            "severity": finding.severity.value,
            "recommendation": finding.recommendation.value,
            "fingerprint": finding.fingerprint,
            "attribution": finding.attribution.confidence.value,
            "locationPrecision": finding.location.precision if finding.location else None,
            "codeOwners": list(owner_names(finding)),
        },
    }
    if finding.attribution.known and finding.attribution.event is not None:
        result["properties"]["actor"] = finding.attribution.actor
        result["properties"]["cloudtrailEventId"] = finding.attribution.event.event_id
    if finding.accepted and finding.acceptance is not None:
        acceptance = finding.acceptance
        justification = f"{acceptance.reason} ({describe_acceptance(acceptance)})"
        suppression: dict[str, Any] = {
            "kind": "external",
            "status": "accepted",
            "justification": justification,
        }
        if acceptance.source:
            suppression["location"] = _location(acceptance.source, 1, source_root, None)
        result["suppressions"] = [suppression]
    return result


def _failed_result(stack: StackResult, source_root: str | None) -> dict[str, Any]:
    first_line = next(
        (line.strip() for line in (stack.error or "").splitlines() if line.strip()),
        "no detail recorded",
    )
    return {
        "ruleId": FAILED_RULE,
        "level": "error",
        "message": {
            "text": (
                f"Crosswind could not check the stack {stack.path}, so it is not known "
                f"to be clean. {first_line}"
            )
        },
        "locations": [_location(stack.source_file or stack.path, 1, source_root, None)],
        "partialFingerprints": {FINGERPRINT_KEY: _hash(f"{stack.path}::{FAILED_RULE}")},
        "properties": {"stack": stack.path},
    }


def _location(file: str, line: int, source_root: str | None, name: str | None) -> dict[str, Any]:
    uri = posixpath.join(source_root, file) if source_root else file
    location: dict[str, Any] = {
        "physicalLocation": {
            "artifactLocation": {"uri": uri, "uriBaseId": "%SRCROOT%"},
            "region": {"startLine": max(1, line)},
        }
    }
    if name:
        location["logicalLocations"] = [{"fullyQualifiedName": name, "kind": "resource"}]
    return location


def _message(finding: Finding) -> str:
    if finding.kind is DriftKind.DELETED:
        what = f"{finding.address} was deleted outside Terraform."
    elif finding.kind is DriftKind.REPLACED:
        what = f"{finding.address} has drifted far enough that Terraform would replace it."
    else:
        what = f"{finding.address} has drifted from its code."

    parts = [what]
    if finding.kind is not DriftKind.DELETED and finding.changes:
        listed = [
            f"{change.path}: {_value(change.before)} -> {_value(change.after)}"
            for change in finding.changes[:MESSAGE_CHANGES]
        ]
        extra = len(finding.changes) - MESSAGE_CHANGES
        if extra > 0:
            listed.append(f"and {extra} more")
        parts.append("Changed: " + "; ".join(listed) + ".")
    parts.append(finding.severity_reason)
    parts.append(f"Stack: {finding.stack}.")

    attribution = finding.attribution
    if attribution.known and attribution.event is not None:
        event = attribution.event
        parts.append(
            f"Who: {attribution.actor} via {event.event_name} at "
            f"{event.event_time.strftime('%Y-%m-%d %H:%M UTC')} "
            f"({attribution.confidence.value} confidence, event {event.event_id})."
        )
    else:
        parts.append(f"Who: unknown ({reason(attribution.reason)}).")

    if owner_names(finding):
        parts.append(f"Code owner: {', '.join(owner_names(finding))}.")
    if finding.cost is not None:
        # The basis travels with the figure here as in every format.
        parts.append(
            f"Cost: about ${finding.cost.monthly_usd:,.2f}/month different. {finding.cost.basis}"
        )
    if finding.acceptance is not None and not finding.acceptance.active:
        parts.append(f"Counted again: {describe_acceptance(finding.acceptance)}.")
    parts.append(f"Recommendation: {finding.recommendation.label}. {finding.recommendation_reason}")
    return " ".join(part.strip() for part in parts if part.strip())


def _value(value: Any) -> str:
    text = json.dumps(value, ensure_ascii=False, default=str)
    if isinstance(value, str):
        text = value if value else '""'
    if len(text) > VALUE_LIMIT:
        text = text[: VALUE_LIMIT - 3] + "..."
    return text


def _hash(value: str) -> str:
    return hashlib.sha256(value.encode("utf-8")).hexdigest()[:32]
