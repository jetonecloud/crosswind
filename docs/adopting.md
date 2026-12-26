# Writing drift into the code

Some drift should stay. The database was resized during an incident, the new
size is right, and the next `terraform apply` will undo it. For those the
report says `update code`. `crosswind adopt` writes the change:

```sh
crosswind scan --path infra --format json > report.json
crosswind adopt report.json --path infra > adopt.patch

git apply adopt.patch
terraform plan          # nothing left to do for these
```

It prints a patch and changes no file. `--path` is the directory you scanned.
Paths in the patch start at the top of the repository, so `git apply` works
from there. In a subdirectory git skips files outside it.

## Which findings

Without names, every finding whose advice is to update the code, apart from
[accepted](acceptances.md) ones. The rest are counted and left out: a security
group that somebody opened to the internet is drift too, and should not end up
in the code because nobody looked. Name a finding to adopt it anyway:

```sh
crosswind adopt report.json aws_security_group.api --path infra
```

## What it changes

A value is only replaced if the code has, in that place, the literal that the
state had. That covers:

- Strings, numbers and booleans, and an attribute that was unset
- Elements of a list, and entries of a map such as `tags`
- Values in nested blocks. A block is found by the values it had, because its
  number in the state is usually not its position in the code
- An input of a local module, when the module passes it straight to the one
  attribute that drifted. The `module` block in the stack is what changes

Everything around the value stays as it is. A new map entry with a long name
can leave the `=` signs out of line, which `terraform fmt` fixes.

## What it leaves to you

These are listed on stderr with the file, the line and the reason:

| Case | Why |
|---|---|
| The value is `var.size`, `jsonencode(...)` or any other expression | Which part to change is your decision |
| The code has some other literal | Somebody changed the code since, or it was never applied |
| The attribute is not in the block | It may be one the provider computes |
| `count`, `for_each`, or several [workspaces](workspaces.md) | One edit would change all of them |
| A literal inside a module | Every use of the module would change |
| Two nested blocks could be the one | Nothing in the report tells them apart |
| A whole nested block was added or removed | The report does not say which of its values belong in code |
| The value is sensitive or longer than 200 characters | The report does not have it |
| The resource is gone | Removing the block and creating it again are both reasonable |
| `.tf.json` files | Usually generated |

A finding can be partly done. The patch then has the changes that are
certain, and the rest are listed.

## Exit codes

| Code | Meaning |
|---|---|
| 0 | Nothing left to do by hand |
| 1 | Some changes have to be made by hand |
| 2 | The report could not be read, or has no such finding |

## For a pull request

```sh
crosswind adopt report.json --path infra \
  --format patch --format markdown --output-dir out
```

`crosswind-adopt.md` has a table of what changed and who changed it, and a
checklist of what is left. The GitHub Action does the same with
[`adopt: true`](github-actions.md#a-patch-for-intended-drift).

A patch is made of your code, with three lines around every change. If a
secret is written in a `.tf` file next to one of them, it is in the patch.
