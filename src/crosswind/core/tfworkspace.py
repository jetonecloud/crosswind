"""Which Terraform workspaces of a stack to scan.

(`workspace.py` is something else: the private temporary directory a scan
works in.)

One directory can hold several states, one per Terraform workspace. The
selected one is recorded in `.terraform/environment`, and a scan runs with a
data directory of its own, so it does not see that file. Left alone, every
scan would look at `default`, find nothing in it, and call a stack clean whose
`prod` workspace has drifted.

The other half is worse. **Terraform creates a workspace that does not
exist.** `TF_WORKSPACE=typo terraform plan -refresh-only` writes an empty
state called `typo` to the backend, and so does `init`. So a name is never
handed to Terraform until `workspace list` has said it is there. `init` runs
without one first, and everything here works from the list that follows.
"""

from __future__ import annotations

import os
import re
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path

#: The workspace every backend starts with.
DEFAULT = "default"

#: What `.crosswind.yml` says to mean every workspace a stack has.
ALL = "all"

ENV_NAME = "TF_WORKSPACE"

#: One line of `workspace list`: the current one is starred. Anything else it
#: prints, such as a warning in a box, does not have this shape.
_LINE = re.compile(r"^([* ]) (\S+)\s*$")


@dataclass(frozen=True)
class Listing:
    """What `workspace list` said."""

    names: tuple[str, ...] = ()
    #: The one `init` landed on. `default`, except on a remote backend whose
    #: configuration names a single workspace.
    current: str | None = None
    #: Set when the list could not be read. Already scrubbed.
    error: str | None = None
    #: The backend has one state and no notion of workspaces.
    unsupported: bool = False

    @property
    def base(self) -> str:
        """The workspace whose stack goes by its path alone in a report."""
        return self.current or DEFAULT


@dataclass(frozen=True)
class Choice:
    """The workspaces a run was asked for, before looking at the stack."""

    names: tuple[str, ...] = ()
    every: bool = False


@dataclass(frozen=True)
class Target:
    """One workspace to scan, or the reason it cannot be."""

    name: str
    error: str | None = None


@dataclass(frozen=True)
class Targets:
    #: Never empty.
    items: tuple[Target, ...]
    #: Workspaces the stack has that this run does not look at.
    unchecked: tuple[str, ...] = ()
    #: Nobody picked these on purpose for this run, so a reader should be told
    #: about the ones left out.
    implicit: bool = False


def parse_list(output: str) -> Listing:
    names: list[str] = []
    current: str | None = None
    for line in output.splitlines():
        match = _LINE.match(line)
        if match is None:
            continue
        names.append(match.group(2))
        if match.group(1) == "*":
            current = match.group(2)
    if not names:
        return Listing(error="`workspace list` printed no workspaces.")
    return Listing(names=tuple(names), current=current)


def selected(stack: Path, env: Mapping[str, str] | None = None) -> tuple[str, str] | None:
    """The workspace Terraform itself would use here, and where that is set.

    `TF_WORKSPACE` wins, then the one chosen with `workspace select`, which
    is a one-line file in the stack's data directory.
    """
    environ = os.environ if env is None else env
    from_env = environ.get(ENV_NAME, "").strip()
    if from_env:
        return from_env, ENV_NAME
    # A relative TF_DATA_DIR is relative to the stack; joining an absolute one
    # gives the absolute path.
    file = stack / (environ.get("TF_DATA_DIR") or ".terraform") / "environment"
    try:
        name = file.read_text(encoding="utf-8").strip()
    except (OSError, UnicodeDecodeError):
        return None
    return (name, "`workspace select`") if name else None


def needs_selection(init_output: str) -> bool:
    """Did `init` fail only because no workspace was chosen?

    Remote backends that map workspaces by prefix or tag have no `default`,
    so `init` cannot finish without a name. This is the one case where a name
    is used before it has been checked.
    """
    text = " ".join(init_output.lower().split())
    return "workspace" in text and ("does not exist" in text or "no existing workspaces" in text)


def choose(listing: Listing, choice: Choice, chosen: tuple[str, str] | None) -> Targets:
    """The workspaces to scan, from most to least explicit."""
    if choice.every:
        return Targets(tuple(Target(name) for name in listing.names or (listing.base,)))

    if choice.names:
        wanted: Sequence[str] = choice.names
        origin = "asked for"
    elif chosen is not None:
        wanted, origin = (chosen[0],), f"selected by {chosen[1]}"
    else:
        wanted, origin = (listing.base,), "what `init` selected"

    items = tuple(_target(name, listing, origin) for name in dict.fromkeys(wanted))
    found = {item.name for item in items if item.error is None}
    return Targets(
        items=items,
        unchecked=tuple(name for name in listing.names if name not in found),
        implicit=not choice.names and (chosen is None or chosen[1] != ENV_NAME),
    )


def _target(name: str, listing: Listing, origin: str) -> Target:
    if name in listing.names or (not listing.names and name == listing.base):
        return Target(name)
    if listing.unsupported:
        detail = "this backend does not have workspaces."
    elif listing.error:
        detail = f"the workspaces could not be listed.\n\n{listing.error}"
    else:
        detail = f"this stack has: {', '.join(listing.names)}."
    return Target(
        name,
        error=(
            f"Workspace `{name}` was {origin}, but {detail}\n\n"
            f"Crosswind did not go on, because Terraform creates a workspace that does not exist."
        ),
    )


def label(stack: str, name: str, base: str = DEFAULT) -> str:
    """A stack's name in a report: `infra/app@prod` outside the base workspace.

    The base one keeps the bare path, so a stack without workspaces, which is
    most of them, is called what it always was.
    """
    return stack if name == base else f"{stack}@{name}"


__all__ = [
    "ALL",
    "Choice",
    "DEFAULT",
    "Listing",
    "Target",
    "Targets",
    "choose",
    "label",
    "needs_selection",
    "parse_list",
    "selected",
]
