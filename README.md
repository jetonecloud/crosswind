# Crosswind

Crosswind finds the changes somebody made to your infrastructure outside
Terraform, works out who made them and when, and tells you whether each one
matters.

It is read-only. It cannot run `apply` and never writes to your state.

## Getting started

```sh
pipx install git+https://github.com/jetonecloud/crosswind@v0.1.0
crosswind demo     # see a sample report, no account needed
```

You need Terraform or OpenTofu on your `PATH`. Other install options are in
[`docs/installation.md`](docs/installation.md).

## Checking a stack

```sh
crosswind doctor --path infra/prod    # is everything in place?
crosswind scan   --path infra/prod
```

Point `--path` at one stack or at a whole tree. If your
environments are Terraform workspaces, add `--all-workspaces` or
`--workspace prod` ([`docs/workspaces.md`](docs/workspaces.md)). The "who" comes from
CloudTrail and needs AWS credentials. Without them the drift report still
works and shows `unknown`.

```sh
crosswind scan --path . --min-severity high      # only what's urgent
crosswind scan --path . --no-attribution         # skip CloudTrail
crosswind scan --path . --format html --output-dir reports
```

Formats: `terminal` (default), `html`, `markdown`, `json` and `sarif`.

## Sample output

```
  [CRITICAL] aws_security_group.api
      stack: infra/prod/network   (changed)
      code: infra/prod/network/security_groups.tf:14
      owner: @example/network
      ingress.0.cidr_blocks.0: 10.0.0.0/8 -> 0.0.0.0/0
      why: An inbound security group rule now accepts traffic from the whole
           internet.
      who: dmitri via AuthorizeSecurityGroupIngress at 2026-11-02 19:29 UTC
      do: revert
```

`owner` comes from your `CODEOWNERS` file, if you have one
([`docs/code-owners.md`](docs/code-owners.md)).

## Comparing two runs

```sh
crosswind scan --path . --format json > friday.json
crosswind compare monday.json friday.json
```

Shows what is new, changed, still there, resolved, or not verified.

## Drift over time

```sh
crosswind history runs/                                      # a folder of JSON reports
crosswind history runs/ --max-age 14 --min-severity high     # exit 1 if anything is older
```

Keep the JSON report from each run, and this shows how long each finding has
been open, what was fixed, and what came back. It also remembers who made a
change after CloudTrail has forgotten. `--format html` adds a trend chart. See
[`docs/history.md`](docs/history.md).

## Drift that should stay

```sh
crosswind adopt friday.json --path . > adopt.patch
git apply adopt.patch
```

Writes the new values into your `.tf` files, for findings where the advice is
to update the code. It only replaces a literal that matches what the state
had, and lists the rest with the reason. See
[`docs/adopting.md`](docs/adopting.md).

## Known drift

Some drift is known and staying for now. Accept it with a reason and an end
date, and it stops failing the build without leaving the report:

```sh
crosswind accept friday.json aws_security_group.api \
  --reason "Partner cutover, OPS-412" --expires 2027-01-15
```

That prints an entry for `.crosswind-accept.yml`. The finding counts again
when the date passes or the drift changes. See
[`docs/acceptances.md`](docs/acceptances.md).

## Exit codes

| Code | Meaning |
|---|---|
| 0 | No drift at or above `--min-severity`, apart from drift you accepted |
| 1 | Drift found |
| 2 | A stack could not be checked, or the tool failed |

## Tuning

Severity rules are in [`docs/severity-rules.md`](docs/severity-rules.md) and
can be overridden in `.crosswind.yml`. To hide drift that is expected by
design, such as an autoscaling group's `desired_capacity`:

```sh
crosswind scan --print-default-ignores > .crosswindignore
```

## In CI

```yaml
- uses: jetonecloud/crosswind@v0
  with:
    path: infra/prod
    role-arn: arn:aws:iam::111111111111:role/CrosswindReadOnlyRole
    aws-region: eu-west-1
```

See [`docs/github-actions.md`](docs/github-actions.md).

Add `code-scanning: true` and every finding becomes a code-scanning alert on
the line of Terraform that declares the resource. A stack that could not be
checked shows up as an alert too. The job needs `security-events: write`.
See [`docs/code-scanning.md`](docs/code-scanning.md).

## Limitations

- It only checks resources Terraform already manages.
- The "who" works for AWS only, and CloudTrail keeps 90 days of history.
- `terraform init` must have been run in the stack already.
- `terraform plan` runs your providers, so scan only code you trust, with
  read-only credentials.

## Permissions and data

Crosswind needs read access to your state and your providers, plus
`cloudtrail:LookupEvents`. See [`iam/README.md`](iam/README.md). It sends no
telemetry and uploads nothing.

## More

[CONTRIBUTING.md](CONTRIBUTING.md) · [SECURITY.md](SECURITY.md) ·
[Releases](https://github.com/jetonecloud/crosswind/releases) ·
Apache-2.0, see [LICENSE](LICENSE).

Maintained by [Jet1](https://jetonecloud.com), a managed DevOps team.
[Book a 20-minute call](https://jetonecloud.com/book).
