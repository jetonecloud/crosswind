# JSON schema

`crosswind scan --format json` writes a versioned document. This is the
contract for anything programmatic — a dashboard, a diff between runs, a
Slack bot somebody writes.

Current version: **`1.4`**.

## Compatibility

- **Adding a key bumps the minor version.** Consumers must ignore keys they
  don't recognise.
- **Removing a key, renaming one, or changing its type bumps the major
  version.**
- **`null` means "we don't know" and is never omitted.** A missing key and a
  null key should not be different questions for a consumer to ask.
- Keys are sorted and the file ends with a newline, so two reports of an
  unchanged account diff to nothing.

Check `schema_version` and refuse a major you don't know:

```python
import json

with open("crosswind-report.json") as handle:
    report = json.load(handle)

major = int(report["schema_version"].split(".")[0])
if major != 1:
    raise SystemExit(f"unsupported schema version {report['schema_version']}")
```

## Top level

```json
{
  "schema_version": "1.4",
  "tool": "crosswind",
  "generated_at": "2026-11-03T14:30:00+00:00",
  "started_at": "2026-11-03T14:29:48+00:00",
  "duration_seconds": 12.4,
  "binary": "terraform v1.15.8",
  "account": "123456789012",
  "identity": "arn:aws:iam::123456789012:role/CrosswindReadOnlyRole",
  "config_source": "/repo/.crosswind.yml",
  "source_root": "",
  "min_severity": "low",
  "summary": { },
  "attribution_note": null,
  "notes": [],
  "stacks": [ ],
  "findings": [ ],
  "accepted": [ ],
  "unused_acceptances": [ ]
}
```

| Key | Type | Notes |
|---|---|---|
| `schema_version` | string | `major.minor`. Check this. |
| `tool` | string | Always `"crosswind"`. |
| `generated_at` | string | ISO 8601 with offset, when the scan finished. |
| `started_at` | string | ISO 8601 with offset. |
| `duration_seconds` | number | Wall clock for the whole scan. |
| `binary` | string \| null | What ran. `null` for `demo`. |
| `account` | string \| null | AWS account ID. `null` without credentials. |
| `identity` | string \| null | The ARN the scan ran as. Never a credential. |
| `config_source` | string \| null | Path to the config file used, if any. |
| `source_root` | string \| null | The scan root's path inside its git repository: `""` at the repository root, `"infra/prod"` below it, `null` outside a repository. Join it to a `location.file` to get a path from the repository root. Added in 1.2. |
| `min_severity` | string | The threshold in effect. |
| `attribution_note` | string \| null | One sentence when attribution was skipped or degraded. |
| `notes` | string[] | Config warnings and other non-fatal things. |
| `accepted` | object[] | Findings with an acceptance in force. Same shape as `findings`. Added in 1.1. |
| `unused_acceptances` | object[] | Acceptance entries whose drift is gone. Added in 1.1. |

## `summary`

The numbers, so a consumer doesn't have to count arrays.

```json
{
  "stacks_scanned": 5,
  "stacks_clean": 1,
  "stacks_drifted": 3,
  "stacks_failed": 1,
  "findings_total": 7,
  "findings_reported": 6,
  "findings_accepted": 1,
  "findings_ignored": 2,
  "by_severity": { "critical": 3, "high": 0, "medium": 3, "low": 1 },
  "exit_code": 2
}
```

`findings_total` counts everything found; `findings_reported` counts what
cleared `min_severity` and has no acceptance in force. `findings_accepted`
(added in 1.1) counts what cleared `min_severity` and does.
`findings_ignored` is what `.crosswindignore` suppressed — reported rather
than hidden, so a consumer can tell "clean" from "quiet".

`by_severity` and `exit_code` are about `findings_reported` only. Accepted
drift is in neither.

`by_severity` always has all four keys, including zeros, so a chart never
gaps.

**`stacks_failed` is the one to branch on.** A non-zero value means the
report is incomplete and the clean-looking parts of it may not be.
`by_severity` says nothing about a stack that was never read.

## `stacks`

One entry per stack, including the ones that failed.

```json
{
  "path": "infra/prod/network",
  "status": "drifted",
  "error": null,
  "binary": "terraform v1.15.8",
  "ignored": 0,
  "source_file": "infra/prod/network/main.tf",
  "workspace": "default",
  "unchecked_workspaces": [],
  "duration_seconds": 3.4,
  "findings": [ ]
}
```

| `status` | Meaning |
|---|---|
| `clean` | Scanned, no drift. |
| `drifted` | Scanned, drift found. |
| `failed` | **Could not be scanned. Not known to be clean.** |

`error` is set only when `status` is `failed`, and is already scrubbed of
account IDs. `path` is relative to the scan root. `source_file` is the stack's
main configuration file (`main.tf` if there is one), relative to the scan
root, or `null` if it has none we could read. It is set for failed stacks too.
Added in 1.2.

`workspace` is the Terraform workspace that was scanned, or `null` in a report
that no Terraform ran for. When it is not the one the stack starts in, `path`
and every finding's `stack` end in `@` and its name: `infra/app@prod`.
`unchecked_workspaces` names the others that directory has and this run did
not scan. A `clean` stack says nothing about those. Both added in 1.3. See
[`workspaces.md`](workspaces.md).

A `failed` stack has an empty `findings` array. **Do not read that as "no
problems here."** It means nothing was read.

## `findings`

The top-level `findings` array holds everything at or above
`min_severity` that has no acceptance in force, across all stacks, most
severe first. Accepted findings are in [`accepted`](#accepted). Each stack's
own `findings` array holds its own, unfiltered by the threshold and including
the accepted ones — so the top level is what to act on and the per-stack
lists are the full picture.

```json
{
  "id": "infra/prod/network::aws_security_group.api",
  "fingerprint": "3f9a1c2e7b10",
  "stack": "infra/prod/network",
  "address": "aws_security_group.api",
  "resource_type": "aws_security_group",
  "provider": "hashicorp/aws",
  "region": "eu-west-1",
  "drift_kind": "changed",
  "severity": "critical",
  "severity_rule": "sg-ingress-public",
  "severity_reason": "An inbound security group rule now accepts traffic from the whole internet.",
  "recommendation": "revert",
  "recommendation_reason": "Revert unless this was a deliberate, reviewed change.",
  "changes": [ ],
  "attribution": { },
  "cost": null,
  "acceptance": null,
  "location": {
    "file": "infra/prod/network/security_groups.tf",
    "line": 14,
    "precision": "resource"
  },
  "code_owners": {
    "names": ["@example/network"],
    "source": ".github/CODEOWNERS",
    "line": 4
  }
}
```

| Key | Type | Notes |
|---|---|---|
| `id` | string | `<stack>::<address>`. Stable across runs, so two reports can be diffed to see what was actually dealt with. |
| `fingerprint` | string | Twelve hex characters naming this exact drift: the drift kind and every changed path with both its values. The same for as long as the drift is the same, different once an attribute joins, leaves or changes value. Severity, attribution and cost are not part of it. Added in 1.1. |
| `address` | string | The Terraform address, verbatim — including `[0]`, `["key"]` and any `module.foo.` prefix. What you grep for. |
| `resource_type` | string | `aws_security_group`. Identical under Terraform and OpenTofu. |
| `provider` | string \| null | `hashicorp/aws`. The registry host is stripped, since it differs between the two tools for identical providers. |
| `region` | string \| null | Derived from an ARN in the state where possible. |
| `drift_kind` | string | `changed`, `deleted` or `replaced`. |
| `severity` | string | `critical`, `high`, `medium` or `low`. |
| `severity_rule` | string | The rule id from `severity.yml` that scored it. Always present. |
| `recommendation` | string | `revert`, `update_code` or `investigate`. Crosswind never performs any of them. |
| `acceptance` | object \| null | Set when an entry in `.crosswind-accept.yml` names this resource, whether or not it still holds. See [below](#acceptance). Added in 1.1. |
| `location` | object \| null | Where the resource is declared: `file` (relative to the scan root), `line` (from 1) and `precision` (`resource`, `module` or `stack`). `null` when it could not be worked out. Not part of the `fingerprint`. See [`code-scanning.md`](code-scanning.md#how-a-location-is-found). Added in 1.2. |
| `code_owners` | object \| null | Who `CODEOWNERS` says looks after the file in `location`: `names` as written, and the `source` file (relative to the repository) and `line` that say so. `names` is empty when that line names nobody. `null` when there is no file or no line matches. Not who made the change: that is `attribution`. See [`code-owners.md`](code-owners.md). Added in 1.4. |

`drift_kind: deleted` means the refresh could not find the resource, so it
has dropped out of state — **not** that Terraform wants to delete anything.

### `changes`

One entry per attribute that differs. A `deleted` resource has a single
synthetic entry with `path: "(resource)"`, because "the thing is gone" is one
fact rather than forty.

```json
{
  "path": "ingress.0.cidr_blocks.0",
  "before": "10.0.0.0/8",
  "after": "0.0.0.0/0",
  "redacted": false,
  "provider_sensitive": false
}
```

| Key | Type | Notes |
|---|---|---|
| `path` | string | Dotted path. List elements are indexed by position in `before`; an element that only moved is not a change. A removed element keeps its old index, an added one is numbered after the existing ones. |
| `before` | any \| null | What state said. Scalars pass through; containers are summarised as `"(3 items)"`. |
| `after` | any \| null | What the provider found. |
| `redacted` | boolean | We changed the value — a secret, a truncation, or a summarised container. |
| `provider_sensitive` | boolean | The *provider* marked this sensitive, as opposed to our name matching catching it. |

A redacted value is the string `"(sensitive value)"`. Both flags are exposed
because they mean different things: `provider_sensitive` is a promise from
the provider author, `redacted` alone is our guess from the attribute name.

**Values are truncated at 200 characters** and `user_data` is never included
at all, only its length. Do not build anything that needs the full value —
the JSON export is a report, not a state dump.

### `attribution`

```json
{
  "confidence": "high",
  "actor": "dmitri",
  "reason": null,
  "score": 0.94,
  "event": {
    "event_id": "7f3c1e8a-4b2d-4c6f-9a1e-2d5b8c0a3f71",
    "event_name": "AuthorizeSecurityGroupIngress",
    "event_time": "2026-11-02T19:29:00+00:00",
    "username": "dmitri",
    "event_source": "ec2.amazonaws.com",
    "region": "eu-west-1",
    "principal_type": "AssumedRole",
    "resources": [
      { "type": "AWS::EC2::SecurityGroup", "name": "sg-0demo0api0000001" }
    ],
    "read_only": false
  }
}
```

| `confidence` | Meaning |
|---|---|
| `high` | Exact resource match **and** an event name expected for the attribute that changed. |
| `medium` | Exact resource match, but not an expected event name. |
| `low` | Cleared the floor on something else. |
| `unknown` | No answer. `actor` and `event` are `null`, and `reason` says why. |

**When `confidence` is `unknown`, `actor` is always `null`.** There is no code
path that produces a name without an event. Branch on `confidence`, not on
whether `actor` is truthy.

`reason` values, for when you want to branch on *why*:

| `reason` | Meaning |
|---|---|
| `no_matching_events` | CloudTrail answered, with nothing that fits. |
| `unmapped_resource_type` | No mapping for this resource type yet. A to-do, not a limit. |
| `no_lookup_value` | State had no identifier CloudTrail would know. |
| `outside_cloudtrail_retention` | Older than 90 days. |
| `below_confidence_floor` | Candidates existed, none convincing. |
| `attribution_disabled` / `not_attempted` | `--no-attribution`, or no credentials. |
| `lookup_denied` | No `cloudtrail:LookupEvents` permission. |
| `credentials_expired` / `credentials_invalid` | What it says. |
| `throttled` | CloudTrail rate-limited past the retry budget. Re-running usually attributes more. |
| `lookup_failed` | Something else. |

`username` is copied from CloudTrail exactly, not normalised — it can be an
IAM user, a role session name, or `AWSService`. `score` is the internal
ranking value, exposed for debugging; don't build thresholds on it, because
`confidence` is the stable contract and the weights may change.

### `cost`

`null` far more often than not, and that is the normal case.

```json
{
  "monthly_usd": 75.19,
  "annual_usd": 902.28,
  "basis": "db.m5.large at $0.1710/hour versus db.t3.medium at $0.0680/hour, over 730 hours: ... This is an upper bound - Savings Plans, Reserved Instances and Spot all make it lower."
}
```

A figure appears only where the attribute has an unambiguous price and both
values are in the static table. `basis` is a sentence someone can check with
a calculator, and always says the number is an upper bound. If you render
`monthly_usd`, render `basis` with it — a number without its arithmetic is a
number nobody can check.

### `acceptance`

`null` unless an entry in `.crosswind-accept.yml` names the resource. Added
in 1.1. See [`acceptances.md`](acceptances.md).

```json
{
  "status": "active",
  "reason": "Partner cutover, see OPS-412",
  "owner": "dmitri",
  "expires": "2027-01-15",
  "days_left": 39,
  "fingerprint": "3f9a1c2e7b10",
  "source": ".crosswind-accept.yml"
}
```

| Key | Type | Notes |
|---|---|---|
| `status` | string | `active`, `expired` or `changed`. Only `active` keeps a finding out of the count. |
| `reason` | string | As written in the file. |
| `owner` | string \| null | |
| `expires` | string | `YYYY-MM-DD`. The last day it holds. |
| `days_left` | number | Counted from the UTC date the scan started. `0` on the last day, negative once it has passed. |
| `fingerprint` | string \| null | The fingerprint the entry is pinned to. `null` when it is not pinned. |
| `source` | string | The file the entry came from, relative to the scan root. |

`changed` means the entry is pinned and the finding's `fingerprint` is no
longer the one it names: the drift is not what was accepted.

A finding in the top-level `findings` array can have a non-null `acceptance`.
Its status is then `expired` or `changed`, and it is counted.

## `accepted`

Findings at or above `min_severity` whose `acceptance.status` is `active`.
Each has the same shape as an entry in `findings`. They are in their stack's
`findings` array too, and they are not in the top-level `findings` array, so
the two top-level arrays never overlap. Added in 1.1.

**A consumer that diffs the top-level `findings` array between runs will see
a finding disappear when it is accepted.** That is not a fix. Read both
arrays, or use `crosswind compare`, which does.

## `unused_acceptances`

Entries in `.crosswind-accept.yml` that matched no finding, in stacks that
were checked. The drift they were written for is gone, so they can be
deleted. Added in 1.1.

```json
{
  "id": "infra/prod/network::aws_security_group.api",
  "stack": "infra/prod/network",
  "address": "aws_security_group.api",
  "reason": "Partner cutover, see OPS-412",
  "owner": "dmitri",
  "expires": "2027-01-15",
  "fingerprint": "3f9a1c2e7b10",
  "source": ".crosswind-accept.yml",
  "position": 1
}
```

`position` counts entries in `source` from one. An entry for a stack that
failed or was not scanned is never listed here: nobody looked.

## Comparing two runs

`id` is stable across runs, so two reports can be lined up. Use
`crosswind compare` rather than diffing the `id` sets yourself: a naive diff
calls a finding "fixed" when its stack simply failed in the later run, and
that is the one mistake a drift report must not make.

```sh
crosswind compare monday.json friday.json --format json
```

`compare` reads any `1.x` report and refuses anything else, including a file
that is not a Crosswind report at all. Its own output is versioned separately
(`schema_version: 1.1`) and marked `"kind": "comparison"`:

```json
{
  "schema_version": "1.1",
  "tool": "crosswind",
  "kind": "comparison",
  "before": { "source": "monday.json", "generated_at": "...", "account": "...",
              "min_severity": "low", "schema_version": "1.1",
              "stacks_scanned": 5, "stacks_failed": 1 },
  "after":  { },
  "fail_threshold": "low",
  "summary": {
    "new": 1, "changed": 2, "worsened": 1, "lapsed": 0, "persisting": 4,
    "resolved": 1, "unverified": 1,
    "stacks_failed": 0, "stacks_recovered": 1,
    "stacks_missing": 0, "stacks_added": 0,
    "exit_code": 1
  },
  "notes": [],
  "stacks": { "failed": [], "recovered": ["infra/legacy/billing"],
              "missing": [], "added": [] },
  "entries": [ ]
}
```

Each entry:

| Key | Type | Notes |
|---|---|---|
| `id` | string | The finding `id`, as in both reports. |
| `delta` | string | `new`, `changed`, `persisting`, `resolved` or `unverified`. |
| `stack`, `address` | string | From the most recent copy of the finding. |
| `severity` | string | Most recent severity. |
| `severity_before` | string \| null | `null` for `new`. |
| `worsened` | bool | `changed` and the severity went up. |
| `accepted` | bool | The later report has it with an acceptance in force. Added in 1.1. |
| `lapsed` | bool | Accepted in the earlier report and counted in the later one. Added in 1.1. |
| `reason` | string \| null | Set for `unverified` only. See below. |
| `differences` | string[] | For `changed`: short sentences saying what moved. |
| `before`, `after` | object \| null | The finding exactly as each report recorded it. |

Attribution is deliberately not compared. A later run finding a CloudTrail
event the earlier one missed, or losing one to the 90-day window, does not
mean the drift moved.

Both the `findings` and the `accepted` arrays of each report are read, so a
finding that was accepted between the runs is `changed` ("now accepted
until ...") and never `resolved`. What makes a comparison exit 1 is a `new`,
`worsened` or `lapsed` entry at or above `--min-severity` whose `accepted` is
false.

### Why a finding is `unverified`

| `reason` | Meaning |
|---|---|
| `stack_failed` | Its stack could not be checked in the later run. |
| `stack_not_scanned` | Its stack is not in the later report at all. |
| `below_threshold` | The later run's `min_severity` would have hidden it. |
| `may_be_ignored` | The later run suppressed more findings in that stack, so an ignore rule may be hiding it. |

None of those is a fix, so none of them is reported as `resolved`.

### Exit codes

| Code | Meaning |
|---|---|
| 0 | Nothing new or worse at or above `--min-severity` |
| 1 | A new or worsened finding at or above `--min-severity` |
| 2 | The later report has a stack it could not check, or a file could not be read |

## A history of many runs

`crosswind history --format json` puts any number of reports on one timeline.
Its output is versioned separately (`schema_version: 1.0`) and marked
`"kind": "history"`. See [`history.md`](history.md) for what the terms mean.

```json
{
  "schema_version": "1.0",
  "tool": "crosswind",
  "kind": "history",
  "from": "2026-11-01T07:00:00+00:00",
  "to": "2026-11-20T07:00:00+00:00",
  "account": "111111111111",
  "max_age_days": 14,
  "age_threshold": "high",
  "summary": {
    "reports": 20, "days": 19,
    "open": 5, "accepted": 1, "unverified": 0, "resolved": 1,
    "recurring": 1, "overdue": 2, "oldest_open_days": 19,
    "median_days_to_resolve": 7.5, "episodes_timed": 2,
    "stacks_failed": 1, "exit_code": 2
  },
  "notes": [],
  "failed_stacks": ["infra/legacy/billing"],
  "trend": [ ],
  "findings": [ ]
}
```

| Key | Type | Notes |
|---|---|---|
| `max_age_days` | number \| null | `--max-age`, or `null` when no limit was given. |
| `age_threshold` | string | `--min-severity`. Only findings at or above it can be overdue. |
| `summary.recurring` | number | Findings that came back at least once after being confirmed gone. |
| `summary.oldest_open_days` | number \| null | `null` when nothing is open. |
| `summary.median_days_to_resolve` | number \| null | Over `episodes_timed` episodes, those with both ends observed. `null` when there are none. |
| `summary.stacks_failed`, `failed_stacks` | number, string[] | From the latest report only. |

Each entry in `trend` is one report, oldest first: `source`, `generated_at`,
`min_severity`, `findings` (those that counted), `by_severity` (always all four
keys), `accepted`, `stacks_checked` and `stacks_failed`.

Each entry in `findings`:

| Key | Type | Notes |
|---|---|---|
| `id`, `stack`, `address`, `resource_type`, `severity`, `fingerprint` | string | From the most recent report that has the finding. `resource_type` can be `null`. |
| `standing` | string | `open`, `accepted`, `unverified` or `resolved`. |
| `reason` | string \| null | Set for `unverified` only, with the same codes as a comparison. |
| `days` | number | Length of the latest episode, in whole days. A minimum. |
| `overdue` | bool | Over `max_age_days`, at or above `age_threshold`, and not accepted or resolved. |
| `recurrences` | number | Episodes after the first. |
| `attribution` | object \| null | `actor`, `confidence`, `event_name`, `event_time`, and `reported_at`: the time of the report that named them, which can be older than `last_seen`. |
| `episodes` | object[] | Oldest first, never empty. |

Each episode has `first_seen`, `last_seen`, `clear_before` (the last earlier
report that rules the drift out, or `null`), `resolved_at` (the first later
report that confirms it gone, or `null`), `days`, `days_to_resolve` (`null`
unless both ends were observed) and `revisions` (how many times the drift
itself changed while it was open).

No attribute values are included. They are in the scan reports.

## Exit codes

`summary.exit_code` repeats the process exit code, so a consumer reading only
the file knows what the process returned.

| Code | Meaning |
|---|---|
| 0 | No drift at or above `min_severity` |
| 1 | Drift found at or above `min_severity` |
| 2 | A stack could not be checked, or the tool failed |
