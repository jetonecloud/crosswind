"""Running the scan: stacks in, a report out.

The invariant this module exists to hold: **a stack that could not be
checked is never reported as clean.** Every failure path produces a
`StackResult` with `status=FAILED` and the error attached, the summary counts
those separately, and the exit code is 2 whether or not drift was also found.

Getting that wrong would make Crosswind worse than nothing: a team that runs
a drift checker every morning and sees "no drift" will stop looking, and a
stack that has been silently failing for a month is exactly where the drift
will be.

Concurrency is threads rather than processes, because the work is almost
entirely waiting — for Terraform to talk to a provider, for CloudTrail to
answer. Each stack gets its own `Workspace`, so two stacks can never share a
`TF_DATA_DIR` and race over provider installation.

Attribution runs **after** all the stacks, on the main thread, in one pass.
CloudTrail's rate limit is per account, so doing it per stack in parallel
would mean several threads discovering the same limit at once; one pass over
all findings also lets the cache do its job across stacks that share a
security group.
"""

from __future__ import annotations

import posixpath
import time
from collections.abc import Sequence
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field, replace
from datetime import UTC, date, datetime
from pathlib import Path
from typing import Any

from crosswind.core import accept as accept_module
from crosswind.core import cost as cost_module
from crosswind.core import ignore as ignore_module
from crosswind.core import owners as owners_module
from crosswind.core import tfworkspace
from crosswind.core.attribution.lookup import Lookup, NullLookup
from crosswind.core.attribution.mapping import Mapping, load_mapping
from crosswind.core.attribution.rank import attribute
from crosswind.core.config import Config
from crosswind.core.discover import Stack
from crosswind.core.findings import (
    Attribution,
    Finding,
    Severity,
    SourceLocation,
    StackResult,
    StackStatus,
    count_by_severity,
    rank,
    stack_label,
)
from crosswind.core.plan import DriftedResource, MalformedPlan, parse_plan
from crosswind.core.redact import scrub_text
from crosswind.core.severity import RuleSet
from crosswind.core.source import Locator, repository_prefix, repository_root
from crosswind.core.terraform import Binary, Runner, TerraformError
from crosswind.core.workspace import Workspace, install_handlers, workspace

#: Exit codes. 2 beats 1: if a stack failed and drift was found, the user
#: needs to know the report is incomplete more than they need to know there
#: is drift in the part we could read.
EXIT_CLEAN = 0
EXIT_DRIFT = 1
EXIT_ERROR = 2

SCHEMA_VERSION = "1.4"


@dataclass
class Report:
    """Everything a renderer needs. A pure value, built once.

    All four output formats are pure functions of this object, which is what
    makes it possible to assert that a secret absent from here is absent from
    every format.
    """

    stacks: tuple[StackResult, ...]
    started_at: datetime
    finished_at: datetime
    min_severity: Severity
    #: The binary that ran, for the header. `None` when nothing ran (demo).
    binary: str | None = None
    #: Account and identity, when we had credentials. Never the credentials.
    account: str | None = None
    identity: str | None = None
    #: Non-fatal things the user should know: config warnings, attribution
    #: being unavailable, ignore files in effect.
    notes: tuple[str, ...] = ()
    #: Set when attribution was skipped or stopped working, so the report can
    #: say so once instead of on every finding.
    attribution_note: str | None = None
    config_source: str | None = None
    #: Acceptance entries whose drift is gone, so somebody can delete them.
    unused_acceptances: tuple[accept_module.Entry, ...] = ()
    #: The scan root's path inside its git repository: `""` at the top,
    #: `None` outside one. Locations are relative to the scan root; this is
    #: what turns them into paths a code host can resolve.
    source_root: str | None = None

    @property
    def findings(self) -> tuple[Finding, ...]:
        """Every finding from every stack, most severe first."""
        return rank([finding for stack in self.stacks for finding in stack.findings])

    @property
    def reportable(self) -> tuple[Finding, ...]:
        """Findings at or above the threshold that nobody has accepted.

        These are what the exit code and the severity counts are about. An
        acceptance that has expired, or was written for different drift, does
        not keep a finding out of here.
        """
        return tuple(
            finding
            for finding in self.findings
            if finding.severity.at_least(self.min_severity) and not finding.accepted
        )

    @property
    def accepted(self) -> tuple[Finding, ...]:
        """Findings at or above the threshold with an acceptance in force.

        Still drift, still in every report, in a section of their own. Not
        counted towards the exit code until the acceptance lapses.
        """
        return tuple(
            finding
            for finding in self.findings
            if finding.severity.at_least(self.min_severity) and finding.accepted
        )

    @property
    def failed_stacks(self) -> tuple[StackResult, ...]:
        """The stacks we could not check. Never counted as clean."""
        return tuple(stack for stack in self.stacks if stack.status is StackStatus.FAILED)

    @property
    def drifted_stacks(self) -> tuple[StackResult, ...]:
        return tuple(stack for stack in self.stacks if stack.status is StackStatus.DRIFTED)

    @property
    def clean_stacks(self) -> tuple[StackResult, ...]:
        return tuple(stack for stack in self.stacks if stack.status is StackStatus.CLEAN)

    @property
    def ignored_total(self) -> int:
        return sum(stack.ignored for stack in self.stacks)

    @property
    def duration_seconds(self) -> float:
        return (self.finished_at - self.started_at).total_seconds()

    @property
    def exit_code(self) -> int:
        """0 clean, 1 drift at or above the threshold, 2 something failed.

        2 wins over 1 deliberately. A report with a hole in it is a different
        situation from a report with findings in it, and the more urgent one.
        """
        if self.failed_stacks:
            return EXIT_ERROR
        if self.reportable:
            return EXIT_DRIFT
        return EXIT_CLEAN

    @property
    def counts(self) -> dict[str, int]:
        return count_by_severity(self.reportable)

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema_version": SCHEMA_VERSION,
            "tool": "crosswind",
            "generated_at": self.finished_at.isoformat(),
            "started_at": self.started_at.isoformat(),
            "duration_seconds": round(self.duration_seconds, 2),
            "binary": self.binary,
            "account": self.account,
            "identity": self.identity,
            "config_source": self.config_source,
            "source_root": self.source_root,
            "min_severity": self.min_severity.value,
            "summary": {
                "stacks_scanned": len(self.stacks),
                "stacks_clean": len(self.clean_stacks),
                "stacks_drifted": len(self.drifted_stacks),
                "stacks_failed": len(self.failed_stacks),
                "findings_total": len(self.findings),
                "findings_reported": len(self.reportable),
                "findings_accepted": len(self.accepted),
                "findings_ignored": self.ignored_total,
                "by_severity": self.counts,
                "exit_code": self.exit_code,
            },
            "attribution_note": self.attribution_note,
            "notes": list(self.notes),
            "stacks": [stack.to_dict() for stack in self.stacks],
            "findings": [finding.to_dict() for finding in self.reportable],
            "accepted": [finding.to_dict() for finding in self.accepted],
            "unused_acceptances": [entry.to_dict() for entry in self.unused_acceptances],
        }


@dataclass
class ScanRequest:
    """What to scan, and with what.

    A value object rather than fifteen arguments, mostly so the CLI and the
    tests construct a scan the same way.
    """

    stacks: Sequence[Stack]
    binary: Binary
    rules: RuleSet
    config: Config
    root: Path
    lookup: Lookup = field(default_factory=NullLookup)
    mapping: Mapping | None = None
    session_region: str | None = None
    notes: tuple[str, ...] = ()
    account: str | None = None
    identity: str | None = None


@dataclass(frozen=True)
class _StackScan:
    """A stack's result plus the parsed resources behind it.

    The resources carry the unredacted prior state, which is what the
    CloudTrail mapping needs to find a lookup value — and exactly what must
    never reach a `Finding`, since a `Finding` is what gets serialised. So
    they travel beside the result for the length of the scan and are dropped
    before a `Report` is built.
    """

    result: StackResult
    resources: tuple[DriftedResource, ...] = ()
    #: Workspaces left out without anybody having chosen to, as a line for
    #: the report's notes. Set on a stack's first result only.
    left_out: str | None = None


def scan(request: ScanRequest) -> Report:
    """Scan every stack, then attribute the findings.

    Never raises for a per-stack failure: those become `FAILED` results. It
    can still raise for something that makes the whole run impossible, which
    the CLI turns into exit code 2.
    """
    # Install the cleanup signal handlers here, on the main thread, before
    # the pool starts. A worker thread cannot install them — `signal.signal`
    # raises off the main thread — so leaving it to the first `workspace()`
    # call would mean a scan with concurrency > 1 has no SIGTERM cleanup at
    # all, which is the case plan-file cleanup exists for.
    install_handlers()

    started = datetime.now(UTC)
    workers = max(1, min(request.config.concurrency, len(request.stacks) or 1))

    scans: list[_StackScan] = []
    if request.stacks:
        with ThreadPoolExecutor(max_workers=workers, thread_name_prefix="crosswind") as pool:
            for found in pool.map(lambda stack: _scan_stack(stack, request), request.stacks):
                scans.extend(found)

    scans = sorted(scans, key=lambda scanned: scanned.result.path)
    results, attribution_note = _attribute_all(scans, request)
    source_root = repository_prefix(request.root)
    results, owner_notes = _own_all(results, request.root, source_root)
    results, unused, acceptance_notes = _accept_all(results, request, started.date())

    return Report(
        stacks=tuple(results),
        started_at=started,
        finished_at=datetime.now(UTC),
        min_severity=request.config.min_severity,
        binary=request.binary.label,
        account=request.account,
        identity=request.identity,
        notes=request.notes + _workspace_notes(scans) + owner_notes + acceptance_notes,
        attribution_note=attribution_note,
        config_source=request.config.source,
        unused_acceptances=unused,
        source_root=source_root,
    )


def _workspace_notes(scans: Sequence[_StackScan]) -> tuple[str, ...]:
    """Say which workspaces nobody looked at.

    "All clean" is a claim about the workspaces that were scanned. In CI a
    fresh checkout has none selected, so that is `default`, which is often
    empty when the real environments have workspaces of their own.
    """
    left_out = [scanned.left_out for scanned in scans if scanned.left_out]
    if not left_out:
        return ()
    more = f"; and {len(left_out) - 5} more stacks" if len(left_out) > 5 else ""
    return (
        f"Some stacks have Terraform workspaces that were not checked: "
        f"{'; '.join(left_out[:5])}{more}. Use --all-workspaces, or name the ones that matter.",
    )


def _own_all(
    results: Sequence[StackResult], root: Path, source_root: str | None
) -> tuple[list[StackResult], tuple[str, ...]]:
    """Say whose code each finding is in, where CODEOWNERS does.

    It goes by the file in the finding's location, so a resource in a shared
    module belongs to whoever owns the module, not the stack that calls it.
    """
    top = repository_root(root)
    found = owners_module.load(top) if top is not None else None
    if found is None or not any(result.findings for result in results):
        return list(results), ()

    def owned(finding: Finding) -> Finding:
        if finding.location is None:
            return finding
        path = posixpath.join(source_root or "", finding.location.file)
        return replace(finding, code_owners=found.owners_of(path))

    updated = [
        replace(result, findings=tuple(owned(finding) for finding in result.findings))
        for result in results
    ]
    if not found.skipped:
        return updated, ()
    count = len(found.skipped)
    listed = ", ".join(str(line) for line in found.skipped[:5])
    more = f" and {count - 5} more" if count > 5 else ""
    return updated, (
        f"{found.source} has lines GitHub would not accept, so they were skipped "
        f"and the owners shown may be wrong: line{'s' if count != 1 else ''} {listed}{more}.",
    )


def _accept_all(
    results: Sequence[StackResult], request: ScanRequest, today: date
) -> tuple[list[StackResult], tuple[accept_module.Entry, ...], tuple[str, ...]]:
    """Attach acceptances to the findings they name.

    Runs last, on finished findings, because an acceptance is a decision
    about a result and has no business changing how the result was reached:
    an accepted finding is scored and attributed exactly like any other.

    `today` is the UTC date the scan started, so a run that crosses midnight
    does not judge half its stacks against a different day.
    """
    if not request.config.acceptances:
        return list(results), (), ()

    labelled = [(stack_label(stack.path, request.root), stack.path) for stack in request.stacks]
    loaded = accept_module.load(labelled, request.root, today=today)
    notes = list(loaded.problems)
    if not loaded.entries:
        return list(results), (), tuple(notes)

    checked = [result.path for result in results if result.ok]
    everything = [finding for result in results for finding in result.findings]
    outcome = accept_module.attach(everything, loaded.entries, today, checked_stacks=checked)

    by_stack: dict[str, list[Finding]] = {}
    for finding in outcome.findings:
        by_stack.setdefault(finding.stack, []).append(finding)
    updated = [
        replace(result, findings=tuple(by_stack.get(result.path, ())))
        if result.findings
        else result
        for result in results
    ]

    if outcome.unused:
        count = len(outcome.unused)
        listed = "; ".join(f"{entry.address} ({entry.where})" for entry in outcome.unused[:5])
        more = f"; and {count - 5} more" if count > 5 else ""
        notes.append(
            f"{count} acceptance{'s' if count != 1 else ''} no longer match"
            f"{'es' if count == 1 else ''} any drift and can be removed: {listed}{more}."
        )
    return updated, outcome.unused, tuple(notes)


def _scan_stack(stack: Stack, request: ScanRequest) -> list[_StackScan]:
    """One stack, start to finish, with every failure captured.

    One result per Terraform workspace scanned, which for most stacks is one.
    They share an `init`, since the providers are the same, and run one after
    another, since they share the data directory it filled.

    `init` runs without a workspace name, and a name is only used once the
    list has it. See `tfworkspace` for why that order matters.
    """
    label = stack_label(stack.path, request.root)
    started = time.monotonic()
    choice = request.config.workspaces
    chosen = tfworkspace.selected(stack.path)

    def not_started(error: str) -> list[_StackScan]:
        """Failed before the workspaces were known: name the ones intended."""
        names = choice.names or ((chosen[0],) if chosen and not choice.every else ())
        return [
            _failed(tfworkspace.label(label, name), error, request, started, stack.path, name)
            for name in names or (tfworkspace.DEFAULT,)
        ]

    try:
        with workspace(prefix="crosswind-scan-") as space:
            runner = Runner(request.binary, space)

            init = runner.init(stack.path)
            if not init.ok and chosen and tfworkspace.needs_selection(init.stderr or init.stdout):
                init = runner.init(stack.path, tf_workspace=chosen[0])
            if not init.ok:
                return not_started(_init_error(init.stderr or init.stdout))

            listing = runner.workspaces(stack.path)
            targets = tfworkspace.choose(listing, choice, chosen)
            found = [
                _scan_target(stack, target, listing, runner, space, request)
                for target in targets.items
            ]
            for index, scanned in enumerate(found):
                result = replace(scanned.result, unchecked_workspaces=targets.unchecked)
                found[index] = replace(scanned, result=result)
            if targets.implicit and targets.unchecked:
                left_out = f"{label} ({', '.join(targets.unchecked)})"
                found[0] = replace(found[0], left_out=left_out)
            return found
    except Exception as exc:  # noqa: BLE001 - see `_describe_failure`
        return not_started(_describe_failure(exc))


def _scan_target(
    stack: Stack,
    target: tfworkspace.Target,
    listing: tfworkspace.Listing,
    runner: Runner,
    space: Workspace,
    request: ScanRequest,
) -> _StackScan:
    """One workspace of one stack that has been through `init`."""
    label = tfworkspace.label(stack_label(stack.path, request.root), target.name, listing.base)
    started = time.monotonic()

    def failed(error: str) -> _StackScan:
        return _failed(label, error, request, started, stack.path, target.name)

    if target.error is not None:
        return failed(target.error)

    try:
        plan_path = space.plan_path(label)
        planned = runner.plan_refresh_only(
            stack.path,
            out=plan_path,
            var_files=tuple(
                Path(str(item).replace("{workspace}", target.name))
                for item in request.config.var_files
            ),
            tf_workspace=None if target.name == listing.base else target.name,
        )
        if not planned.ok:
            return failed(scrub_text(planned.stderr or planned.stdout))
        summary = parse_plan(runner.show_plan_json(stack.path, plan_path))
    except Exception as exc:  # noqa: BLE001 - see `_describe_failure`
        return failed(_describe_failure(exc))

    ignores = ignore_module.load(stack.path, extra_roots=[request.root])
    kept, suppressed = ignore_module.filter_all(summary.drift, ignores)

    locator = Locator(request.root)
    findings = tuple(
        _to_finding(resource, label, request, locator.locate(stack.path, resource.address))
        for resource in kept
    )
    status = StackStatus.DRIFTED if findings else StackStatus.CLEAN

    return _StackScan(
        result=StackResult(
            path=label,
            status=status,
            findings=findings,
            binary=f"{request.binary.flavour} v{summary.terraform_version}",
            ignored=suppressed,
            duration_seconds=time.monotonic() - started,
            source_file=_main_file(stack.path, locator),
            workspace=target.name,
        ),
        resources=tuple(kept),
    )


def _describe_failure(exc: Exception) -> str:
    """What went wrong, for a result that says so.

    The broad `except` around each caller is deliberate. Anything that goes
    wrong in a scan (Terraform missing, a provider erroring, a malformed plan,
    a permission problem, a bug of ours) has to come out as `FAILED` with a
    message, because the alternative is a stack that silently reads as clean.
    """
    if isinstance(exc, (TerraformError, MalformedPlan)):
        return scrub_text(str(exc))
    if isinstance(exc, OSError):
        return scrub_text(f"Could not read the stack: {exc}")
    return scrub_text(f"Unexpected error while scanning: {exc!r}")


def _main_file(path: Path, locator: Locator) -> str | None:
    location = locator.stack_file(path)
    return location.file if location else None


def _failed(
    label: str,
    error: str,
    request: ScanRequest,
    started: float,
    path: Path,
    workspace_name: str,
) -> _StackScan:
    """A stack we could not check. Never clean, never silent."""
    return _StackScan(
        result=StackResult(
            path=label,
            status=StackStatus.FAILED,
            error=error,
            binary=request.binary.label,
            duration_seconds=time.monotonic() - started,
            source_file=_main_file(path, Locator(request.root)),
            workspace=workspace_name,
        )
    )


def _init_error(output: str) -> str:
    """Make the most common `init` failure actionable.

    `-lockfile=readonly` means a stack with no `.terraform.lock.hcl` fails,
    and the error Terraform gives is about dependency changes rather than
    about the missing file. Since the fix is one command, say so.
    """
    scrubbed = scrub_text(output)
    if "lock file is read-only" in output or "lockfile" in output.lower():
        return (
            "Terraform needs to write a provider lock file, and Crosswind will "
            "not modify your working tree. Run `terraform init` (or `tofu init`) "
            "in this stack once, commit the .terraform.lock.hcl it creates, and "
            "scan again.\n\n" + scrubbed
        )
    return scrubbed


def _to_finding(
    resource: DriftedResource,
    label: str,
    request: ScanRequest,
    location: SourceLocation | None = None,
) -> Finding:
    """Score, price and place one drifted resource. Attribution comes later."""
    verdict = request.rules.score(resource)
    return Finding(
        stack=label,
        address=resource.address,
        resource_type=resource.resource_type,
        kind=resource.kind,
        changes=resource.changes,
        severity=verdict.severity,
        severity_rule=verdict.rule_id,
        severity_reason=verdict.reason,
        recommendation=verdict.recommendation,
        recommendation_reason=verdict.recommendation_reason,
        attribution=Attribution.unknown("not_attempted"),
        provider=resource.provider,
        region=_region_of(resource),
        cost=cost_module.estimate(resource),
        location=location,
    )


def _region_of(resource: DriftedResource) -> str | None:
    """The resource's region, if its state says.

    Most AWS resources do not carry one as an attribute; it is derivable from
    an ARN when there is one. `None` means "use the session's region", which
    is what the lookup does.
    """
    state = resource.raw_before or resource.raw_after or {}
    arn = state.get("arn")
    if isinstance(arn, str) and arn.startswith("arn:"):
        parts = arn.split(":")
        if len(parts) > 3 and parts[3]:
            return parts[3]
    region = state.get("region") or state.get("availability_zone")
    if isinstance(region, str) and region:
        # `eu-west-1a` is an AZ; the region is the AZ without its letter.
        return region[:-1] if region[-1].isalpha() and region[-2].isdigit() else region
    return None


def _attribute_all(
    scans: Sequence[_StackScan], request: ScanRequest
) -> tuple[list[StackResult], str | None]:
    """Attribute every finding in one pass, on one thread.

    One pass rather than per-stack-in-parallel because CloudTrail's rate
    limit is per account: several threads would just discover the same limit
    at the same time. One pass also lets the cache help across stacks that
    share a resource.

    Each finding is matched back to the `DriftedResource` it came from by
    address, because that is where the unredacted prior state lives — and
    the prior state is what the mapping reads a lookup value out of.
    """
    results = [scanned.result for scanned in scans]
    if not request.config.attribution or isinstance(request.lookup, NullLookup):
        return results, "Attribution was not run, so every finding says `unknown`."

    mapping = request.mapping or load_mapping()
    updated: list[StackResult] = []
    reasons: set[str] = set()

    for scanned in scans:
        result = scanned.result
        if not result.findings:
            updated.append(result)
            continue
        by_address = {resource.address: resource for resource in scanned.resources}
        findings = []
        for finding in result.findings:
            resource = by_address.get(finding.address)
            if resource is None:  # pragma: no cover - addresses are unique
                findings.append(finding)
                continue
            attribution = attribute(
                resource,
                lookup=request.lookup,
                mapping=mapping,
                window_hours=request.config.cloudtrail_window_hours,
                region=finding.region,
                session_region=request.session_region,
            )
            if attribution.reason:
                reasons.add(attribution.reason)
            findings.append(replace(finding, attribution=attribution))
        updated.append(replace(result, findings=tuple(findings)))

    return updated, _attribution_note(reasons)


def _attribution_note(reasons: set[str]) -> str | None:
    """One sentence about why attribution did not work, when it did not."""
    if "lookup_denied" in reasons:
        return (
            "CloudTrail lookups were denied, so findings say `unknown`. The "
            "credentials need `cloudtrail:LookupEvents`."
        )
    if "credentials_expired" in reasons:
        return "AWS credentials expired during the scan, so attribution is incomplete."
    if "credentials_invalid" in reasons:
        return "AWS credentials were rejected, so findings say `unknown`."
    if "throttled" in reasons:
        return (
            "CloudTrail throttled the scan, so some findings say `unknown`. "
            "Re-running will usually attribute more of them."
        )
    if "unmapped_resource_type" in reasons:
        return (
            "Some resource types have no CloudTrail mapping yet, so those "
            "findings say `unknown`. See docs/attribution.md."
        )
    return None
