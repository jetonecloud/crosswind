# Terraform workspaces

One stack directory can hold several states, one per
[Terraform workspace](https://developer.hashicorp.com/terraform/language/state/workspaces).
This is about those, not about HCP Terraform workspaces in general, though the
CLI treats both alike.

```sh
crosswind scan --path infra/app                                   # the selected one
crosswind scan --path infra/app --workspace prod --workspace dev  # these
crosswind scan --path infra --all-workspaces                      # every one each stack has
```

## Which one is scanned

The first of these that is set:

1. `--workspace` or `--all-workspaces`
2. `workspaces` in `.crosswind.yml`
3. `TF_WORKSPACE`
4. The one chosen with `terraform workspace select`
5. `default`

The last three are what Terraform itself would do in that directory.

**A fresh checkout has nothing selected.** `workspace select` is recorded in
`.terraform/`, which is not committed, so a CI job scans `default` unless told
otherwise. If your environments are workspaces, `default` is probably empty,
and an empty state has no drift. When a stack has workspaces that a run did
not look at, and nobody chose to leave them out, the report has a note that
names them. `crosswind doctor` says the same before you scan.

## In a report

Each workspace is a stack of its own. The one a plain `init` starts in, nearly
always `default`, goes by its path. The others have the name added:

```
  [HIGH] aws_security_group.api
      stack: infra/app@prod   (changed)
```

So `compare` and `history` keep `infra/app@dev` and `infra/app@prod` apart,
and an [acceptance](acceptances.md) names the one it is for:

```yaml
accepted:
  - stack: infra/app@prod
    address: aws_security_group.api
```

An entry in a stack's own `.crosswind-accept.yml` that leaves `stack` out
covers the plain path only, never every workspace. `.crosswindignore` rules
apply to all of them.

## Variables per workspace

`{workspace}` in a `--var-file` path is replaced by the name:

```yaml
# .crosswind.yml
workspaces: [dev, prod]        # or: all
var_files:
  - "env/{workspace}.tfvars"
```

If the file is not there, that workspace could not be checked, and the others
still are.

## Names that do not exist

Terraform creates a workspace that does not exist. `TF_WORKSPACE=typo
terraform plan -refresh-only` writes an empty state called `typo` to your
backend, and so does `init`. That would be a write, and the empty state would
then look clean.

So Crosswind runs `init` without a name, reads `terraform workspace list`, and
only plans in a workspace that is on it. Any other name is a stack that could
not be checked, with the list of the ones there are. It exits 2.

There is one exception. A remote backend that maps workspaces by `prefix` or
`tags` has no `default`, and `init` cannot finish without a name. If `init`
fails for that reason, Crosswind tries once more with the name from
`TF_WORKSPACE` or `workspace select`, before it has been able to check it. It
never does that with a name from `--workspace` or the config file. This path
has not been tested against HCP Terraform.

## Limits

- `--workspace` applies to every stack under `--path`. A stack without that
  workspace could not be checked. Scan such stacks separately, or use
  `--all-workspaces`.
- One stack's workspaces are scanned one after another, and `--concurrency` is
  about stacks. Many workspaces in one directory take correspondingly longer.
- The credentials need to read every workspace's state. With the S3 backend
  the other workspaces are under `env:/` unless `workspace_key_prefix` says
  otherwise, which a policy written for one key may not cover.
