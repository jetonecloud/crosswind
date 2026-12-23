# Accepting drift for a while

Some drift is real, known, and staying for now. A partner needs a wider
security group until their migration finishes. A database was resized during
an incident and the code change is in review.

Without a way to say so, a scheduled scan fails every morning for a reason
everyone already knows, and a check that fails every morning is one people
mute. The other tool to hand, `.crosswindignore`, hides the drift from every
report for ever and records neither who decided nor why.

An acceptance is the third option. The finding stays in every report, in its
own section, with the reason beside it. It does not count towards the exit
code until a date you set, or until the drift changes.

## Writing one

Scan to JSON, then ask for an entry:

```sh
crosswind scan --path . --format json > report.json

crosswind accept report.json aws_security_group.api \
  --reason "Partner cutover, see OPS-412" \
  --owner dmitri \
  --expires 2027-01-15
```

That prints an entry and writes nothing:

```yaml
  - stack: "infra/prod/network"
    address: "aws_security_group.api"
    fingerprint: "3f9a1c2e7b10"
    reason: "Partner cutover, see OPS-412"
    owner: "dmitri"
    expires: 2027-01-15
```

Paste it under `accepted:` in `.crosswind-accept.yml`, in the directory you
pass to `--path`, and commit it. For a first entry, `--new-file` prints the
`accepted:` line as well, so the output can be redirected straight to the
file.

| Flag | Meaning |
|---|---|
| `--reason`, `-r` | Why. Required. |
| `--expires` | The last day it holds, `YYYY-MM-DD`. |
| `--days` | Days from today, instead of a date. 30 if neither is given. |
| `--owner` | Who is accepting it. |
| `--unpinned` | Leave the fingerprint out. See [pinning](#pinning). |
| `--new-file` | Print a whole file. |

The finding is named by its id (`stack::address`, as in the report), or by
its address alone when only one stack has it. Several can be named at once
and get the same reason and date.

## The file

```yaml
accepted:
  - stack: infra/prod/network
    address: aws_security_group.api
    fingerprint: "3f9a1c2e7b10"
    reason: Partner cutover, see OPS-412
    owner: dmitri
    expires: 2027-01-15
```

| Key | Required | Notes |
|---|---|---|
| `address` | yes | The exact resource address. No globs. |
| `stack` | at the scan root | The stack as the report names it, relative to `--path`. |
| `reason` | yes | Free text. Shown in every report. |
| `expires` | yes | `YYYY-MM-DD`, at most 365 days away. The last day it holds. |
| `owner` | no | Shown beside the reason. |
| `fingerprint` | no | Twelve hex characters, **quoted**. See [pinning](#pinning). |

Crosswind looks for `.crosswind-accept.yml` (or `.yaml`) in two places: the
directory you scan, and each stack's own directory. A file in a stack's
directory may leave `stack` out, since it can only mean that stack. A file at
the scan root may not, because one entry would then accept the same address
in dev and in prod.

`stack` is relative to `--path`, like every stack name in a report. If you
scan the same repository from different directories, keep the file next to
the stack, where the name does not depend on where the scan started.

## Pinning

The `fingerprint` names the exact drift that was reviewed: the kind of drift
and every changed attribute with both its values. It is in every finding in
the JSON report, and `crosswind accept` copies it in.

With a fingerprint, the acceptance holds for that drift only. If the security
group that was opened to one partner range is opened to the internet next
week, that is different drift. The finding counts again and says the drift
has changed since it was accepted.

Without one (`--unpinned`), the acceptance covers whatever drift the resource
has until the date. That suits a resource you expect to keep moving, such as
a service mid-migration. It also means a change nobody reviewed is covered.
Prefer pinned.

A sensitive value is recorded as a placeholder, so a secret changing from one
value to another does not change the fingerprint.

## What a report shows

Accepted drift is listed after the findings in the terminal, Markdown and
HTML reports, with who accepted it, until when, and why:

```
ACCEPTED FOR NOW (1)
  Still drift. Somebody has accepted each of these until a set date,
  so they are not counted. They count again when the date passes or
  the drift changes.

  [MEDIUM] aws_lb_listener.public
      stack: infra/prod/network   (changed)
      accepted by priya until 2026-12-19
      reason: Older TLS policy kept for one partner integration until
              their client upgrade ships. Tracked in OPS-388.
```

From seven days out, the line says how many days are left.

When an acceptance stops holding, the finding goes back among the others and
says why:

```
  [MEDIUM] aws_ecs_service.api["worker"]
      stack: infra/prod/services   (changed)
      note: acceptance by dmitri expired on 2026-12-04
```

A report whose only drift is accepted exits 0 and says "No drift to act on",
not "No drift found". The stack is still reported as drifted.

In JSON, accepted findings are in a top-level `accepted` array and counted in
`summary.findings_accepted`. See [`json-schema.md`](json-schema.md#accepted).

`crosswind demo` includes one acceptance in force and one that has run out.

## When it stops holding

| What happened | What the finding does |
|---|---|
| The date passed | Counts again from the day after `expires`. |
| The drift changed, and the entry is pinned | Counts again straight away. |
| The entry was deleted | Counts again, as an ordinary finding. |
| The drift was fixed | Nothing to report. The entry is listed as removable. |
| `--no-acceptances` | Every acceptance is disregarded for that run. |

An entry that matches no drift is pointed out in the report's notes, once its
stack has been checked, so the file does not fill up with entries for things
that were fixed months ago:

```
1 acceptance no longer matches any drift and can be removed:
aws_security_group.api (.crosswind-accept.yml entry 1).
```

To renew an acceptance, change the date. It is a commit, so somebody reviews
it.

## A broken entry is never applied

Anything wrong with an entry means it is skipped and the report's notes say
which one and why. That covers a missing `reason` or `expires`, a date that
is not a date or is more than a year away, an address with `*` or `?` in it,
an unquoted fingerprint, and a root-file entry with no `stack`.

```
.crosswind-accept.yml entry 2 was not applied: `aws_db_instance.primary`
has no `expires` date. An acceptance has to end.
```

The other entries in the file still apply. The consequence of skipping an
entry is that a finding appears; guessing what was meant could hide one.

## Turning it off

```sh
crosswind scan --path . --no-acceptances
```

or `acceptances: false` in `.crosswind.yml`. Accepted drift is then reported
and counted like any other, and no finding carries an acceptance.

This is worth doing on a schedule, for example weekly, to see everything
that is currently being lived with. It is also how to stop a repository's
own file deciding what fails: see the
[threat model](threat-model.md#someone-commits-an-acceptance-to-hide-drift).

## With `compare`

`crosswind compare` reads accepted findings too, so a finding that was
accepted between two runs is not called resolved. It is shown as changed:
"now accepted by dmitri until 2027-01-15".

New drift that is already accepted does not fail a comparison. A finding
that was accepted in the earlier report and is counted in the later one does,
exactly as new drift would, because that is the morning somebody has to deal
with it.

## With `history`

`crosswind history` lists accepted drift in a section of its own, with its
age. It is never over a `--max-age` limit while the acceptance holds. When the
acceptance runs out the whole age counts, not only the days since. See
[`history.md`](history.md).

## Acceptance, ignore rule, or severity override

- **`.crosswindignore`** is for drift that is *expected*. An autoscaling
  group's capacity differing from the code is what autoscaling does. No end
  date, because there is nothing to come back to.
- **A severity override** is for drift that matters *less* than it was
  scored. You still want it in the count, lower down.
- **An acceptance** is for drift that is *wrong and known*. It should be
  fixed, it is not going to be fixed today, and somebody has put their name
  and a date on that.

If an acceptance has been renewed three times, it is probably one of the
other two, or the code should be changed to match.
