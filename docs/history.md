# History

A scan says what is drifted now. `crosswind compare` says what moved between
two runs. `crosswind history` reads every report you have kept and answers the
questions that need all of them:

- How long has this been open?
- Was it fixed, and did it come back?
- Are we keeping up?

```sh
crosswind scan --path infra/prod --format json > "runs/$(date +%F).json"   # every day
crosswind history runs/
```

```
5 open, 1 accepted for now, 1 resolved
  Open longest: aws_s3_bucket_public_access_block.exports, at least 19 days
  Came back after being fixed: 1
  Median time to resolve: 7.5 days (from 2 findings seen both appearing and gone)

OPEN (5)
  [CRITICAL] aws_iam_role.worker
      stack: infra/prod/services
      open: 15 days (first seen 2026-11-05 07:00, clear on 2026-11-04 07:00)
      who: dmitri via PutRolePolicy (high confidence, from the 2026-11-07 report)
  [CRITICAL] aws_security_group.api
      stack: infra/prod/network
      open: 7 days (first seen 2026-11-13 07:00, clear on 2026-11-12 07:00)
      came back once, last confirmed gone 2026-11-09 07:00
```

It reads files and nothing else. No AWS account, credentials or Terraform
binary are involved, and it changes nothing.

## What to give it

Any number of `crosswind scan --format json` reports, in any order, or
directories. A directory is searched at any depth for `*.json`, which is how
downloaded CI artifacts are laid out. Any `1.x` report works, so files from an
older Crosswind can be used.

A file you name must be a report. In a directory, files that are not reports
are skipped and listed as a note, because one that was cut short is a gap in
the timeline. Copies of the same report count once.

**One history covers one estate.** A finding is identified by its stack path
and address, and two accounts can both have a
`network::aws_security_group.api`. Reports from different AWS accounts, or
from different `--path` directories in a repository, are refused rather than
joined. Reports written without credentials carry no account and cannot be
checked for this.

Formats: `terminal` (default), `markdown`, `html` and `json`. The HTML file
has a chart of findings per report, and like the scan report it is one file
with no scripts and nothing to fetch.

## Where a finding can stand

| | Meaning |
|---|---|
| Open | In the latest report, and counted. |
| Accepted for now | In the latest report, with an [acceptance](acceptances.md) in force. |
| Not verified | Not in the latest report, and no report has confirmed it gone. |
| Resolved | A later report checked its stack and it was gone. |

A finding that is missing from a report has only gone if that report would
have shown it. A stack that failed, a stack that was not scanned, a higher
`--min-severity` and a new ignore rule are the same four reasons
[`compare`](json-schema.md#why-a-finding-is-unverified) uses, and none of them
is a fix.

The same rule decides what counts as coming back. Drift that was seen, lost
from view while its stack was failing, and seen again has been open the whole
time. It came back only if a report in between confirmed it gone.

## How to read an age

An age runs from the first report that shows the drift to the last one that
does. **It is a minimum.** The change was made some time before the first of
those.

- `15 days (first seen ..., clear on 2026-11-04)`: a report from 4 November
  would have shown it and did not, so it began between the two.
- `at least 19 days`: no earlier report rules it out, usually because it was
  already there in the first one.

Time is measured from report to report, never against today's date, so the
same files always give the same answer.

The median time to resolve uses only findings that were seen both appearing
and gone. Drift that was there from the start has no known beginning, and
drift that is still open has no end. The number of findings behind the median
is always shown with it. When most of your drift is still open, the median
describes only the easy part.

## Who, after CloudTrail has forgotten

CloudTrail keeps 90 days. A report keeps the name it found. If a later scan
cannot say who made a change and an earlier one could, history shows the
earlier answer and the date of the report it came from.

The name is only carried forward while the drift is exactly the same change
(the same `fingerprint`). If the resource was changed again since, whoever
made the first change is not named for the second.

## An age limit

```sh
crosswind history runs/ --max-age 14 --min-severity high
```

Exits 1 if anything at `high` or above has been open for **more than** 14
days.

- Accepted drift does not count. Somebody has already put a date on it. When
  the acceptance runs out, its whole age counts at once.
- Drift that is not verified does count, by the time it is known to have been
  open. Otherwise leaving a stack out of the scan would meet the limit.
- A confirmed fix restarts the clock.

| Code | Meaning |
|---|---|
| 0 | Nothing over the limit, or no limit was given |
| 1 | Something over the limit |
| 2 | The latest report has a stack it could not check, or a file could not be read |

2 beats 1, as in `scan` and `compare`.

## In CI

[`examples/workflows/drift-history.yml`](../examples/workflows/drift-history.yml)
runs weekly, downloads the reports the scheduled check has uploaded, and puts
the history in the job summary.

A history is only as long as the reports you keep. The action keeps artifacts
for 14 days by default, because a report names your resources. Raise
`artifact-retention-days` on the scheduled check to look further back, up to
the limit GitHub sets for your repository, and weigh that against who can
download them. See the [threat model](threat-model.md#an-attacker-reads-a-report).

## Limits

- It knows what the reports show. Drift that came and went between two scans
  was never seen.
- A resource that was renamed or moved to another stack is a new finding. The
  old one is resolved, if its stack was checked.
- A changed secret looks the same as an unchanged one, because values are
  redacted before a report is written.
- The trend counts what each run reported. If the runs used different
  `--min-severity` values or covered different stacks, a note says so.
