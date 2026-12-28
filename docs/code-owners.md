# Code owners

If the repository has a `CODEOWNERS` file, every finding says who looks after
the code:

```
  [CRITICAL] aws_security_group.api
      stack: infra/prod/network   (changed)
      code: infra/prod/network/security_groups.tf:14
      owner: @example/network
      ...
      who: unknown (older than CloudTrail's 90-day history)
```

There is nothing to switch on. `owner` and `who` are different things. `who`
made the change, according to CloudTrail. `owner` is who to ask about the
code, and says nothing about who changed it.

The summary counts findings per owner:

```
  By owner: @example/data 2, @example/network 1, no owner 3.
```

A finding with two owners counts for both, so the numbers can add up to more
than the total.

## Which file decides

The one in the finding's
[location](code-scanning.md#how-a-location-is-found). A resource in a local
module belongs to whoever owns the module's file, because that is where the
code is. For a registry or git module it is the file with the `module` call,
and if the block was not found it is the stack's main file. The `code:` line
says when that is the case.

## How CODEOWNERS is read

By GitHub's rules:

- The first of `.github/CODEOWNERS`, `CODEOWNERS` and `docs/CODEOWNERS`, from
  the top of the git repository. The scan can start in a subdirectory.
- The last line that matches wins.
- A line with a pattern and no owners means nobody owns those paths.
- `docs/*` covers the files directly in `docs`. `docs/` covers everything
  below it.
- `!`, `[ ]` and a pattern starting with `\#` do not work in this file. GitHub
  skips such lines, and lines with something that is not an owner. Crosswind
  does too, and the report says which lines they were.

Crosswind does not ask GitHub whether a team exists or has write access. It
does not read GitLab's sections or `.gitlab/CODEOWNERS`.

## In each format

| Format | Where |
|---|---|
| `terminal`, `markdown`, `html` | On each finding, and in the summary |
| `json` | `code_owners` on each finding. See [the schema](json-schema.md#findings) |
| `sarif` | In the alert's message, and `codeOwners` in its properties |

In Markdown the names are written as code, so posting a report as a comment
does not notify everybody in it.

Owners change nothing else: not the severity, the counts, the `fingerprint` or
the exit code.
