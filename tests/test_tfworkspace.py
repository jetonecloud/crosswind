"""Choosing which Terraform workspaces to scan.

Two mistakes matter. Scanning `default` when the drift is in `prod` calls a
drifted stack clean. Handing Terraform a name that does not exist creates it.
"""

from __future__ import annotations

from pathlib import Path
from typing import Any

import pytest

from crosswind.core import scan as scan_module
from crosswind.core.config import Config
from crosswind.core.discover import Stack
from crosswind.core.findings import StackStatus
from crosswind.core.scan import EXIT_DRIFT, EXIT_ERROR, Report, ScanRequest, scan
from crosswind.core.severity import load_rules
from crosswind.core.terraform import Binary, Completed
from crosswind.core.tfworkspace import (
    Choice,
    Listing,
    choose,
    label,
    needs_selection,
    parse_list,
    selected,
)

LISTING = Listing(names=("default", "prod", "staging"), current="default")

#: Real output of `workspace list` under Terraform 1.17.2 with TF_WORKSPACE
#: set, which adds a warning above the list.
WITH_WARNING = """\
╷
│ Warning:
│
│ The active workspace is being overridden using the TF_WORKSPACE environment
│ variable.
╵
  default
* prod

"""


# --- reading the list -----------------------------------------------------


def test_the_list_is_read_with_its_current_workspace() -> None:
    assert parse_list("* default\n  prod\n\n") == Listing(("default", "prod"), "default")


def test_a_warning_around_the_list_is_not_a_workspace() -> None:
    assert parse_list(WITH_WARNING) == Listing(("default", "prod"), "prod")


def test_an_empty_list_is_an_error_not_a_stack_without_workspaces() -> None:
    assert parse_list("").error


# --- what the user has selected -------------------------------------------


def write_selection(stack: Path, name: str, data_dir: str = ".terraform") -> None:
    (stack / data_dir).mkdir(parents=True)
    (stack / data_dir / "environment").write_text(name, encoding="utf-8")


def test_the_selected_workspace_is_read_from_the_stack(tmp_path: Path) -> None:
    write_selection(tmp_path, "prod")
    assert selected(tmp_path, {}) == ("prod", "`workspace select`")


def test_the_environment_wins_over_the_stack(tmp_path: Path) -> None:
    write_selection(tmp_path, "prod")
    assert selected(tmp_path, {"TF_WORKSPACE": "staging"}) == ("staging", "TF_WORKSPACE")


def test_a_moved_data_directory_is_followed(tmp_path: Path) -> None:
    write_selection(tmp_path, "prod", data_dir="elsewhere")
    assert selected(tmp_path, {"TF_DATA_DIR": "elsewhere"}) == ("prod", "`workspace select`")
    assert selected(tmp_path, {"TF_DATA_DIR": str(tmp_path / "elsewhere")}) is not None


@pytest.mark.parametrize("content", ["", "\n"])
def test_an_empty_selection_is_none(tmp_path: Path, content: str) -> None:
    write_selection(tmp_path, content)
    assert selected(tmp_path, {}) is None
    assert selected(tmp_path / "missing", {}) is None


# --- choosing -------------------------------------------------------------


def names(listing: Listing, choice: Choice, chosen: tuple[str, str] | None) -> list[str]:
    return [item.name for item in choose(listing, choice, chosen).items]


def test_what_was_asked_for_beats_what_is_selected() -> None:
    chosen = ("prod", "TF_WORKSPACE")
    assert names(LISTING, Choice(), None) == ["default"]
    assert names(LISTING, Choice(), chosen) == ["prod"]
    assert names(LISTING, Choice(("staging",)), chosen) == ["staging"]
    assert names(LISTING, Choice(every=True), chosen) == ["default", "prod", "staging"]


def test_what_is_left_out_is_recorded() -> None:
    assert choose(LISTING, Choice(("prod",)), None).unchecked == ("default", "staging")
    assert choose(LISTING, Choice(every=True), None).unchecked == ()


def test_a_name_that_is_not_there_is_an_error_that_lists_what_is() -> None:
    (item,) = choose(LISTING, Choice(), ("prdo", "TF_WORKSPACE")).items
    assert item.error is not None
    assert "`prdo` was selected by TF_WORKSPACE" in item.error
    assert "default, prod, staging" in item.error


def test_without_a_list_only_the_base_workspace_can_be_scanned() -> None:
    unreadable = Listing(error="denied")
    assert choose(unreadable, Choice(), None).items[0].error is None
    (item,) = choose(unreadable, Choice(("prod",)), None).items
    assert item.error is not None and "denied" in item.error


def test_default_is_not_assumed_on_a_backend_that_does_not_list_it() -> None:
    (item,) = choose(Listing(names=("a", "b")), Choice(), None).items
    assert item.error is not None


def test_only_a_workspace_other_than_the_base_changes_the_name() -> None:
    assert label("infra/app", "default") == "infra/app"
    assert label("infra/app", "prod") == "infra/app@prod"
    assert label("infra/app", "main", base="main") == "infra/app"


def test_only_a_missing_selection_is_worth_a_second_init() -> None:
    assert needs_selection('Error: Currently selected workspace "default" does not exist')
    assert not needs_selection("Error: Provider dependency changes detected")


# --- in a scan ------------------------------------------------------------


class FakeTerraform:
    """Enough Terraform to have workspaces, including creating missing ones."""

    def __init__(self, drifted: set[str], listing: Listing = LISTING) -> None:
        self.drifted = drifted
        self.listing = listing
        self.planned: list[str | None] = []
        self.inits: list[str | None] = []

    def init(self, stack: Path, *, tf_workspace: str | None = None) -> Completed:
        self.inits.append(tf_workspace)
        return Completed(args=("init",), returncode=0, stdout="", stderr="")

    def workspaces(self, stack: Path) -> Listing:
        return self.listing

    def plan_refresh_only(
        self, stack: Path, *, out: Path, var_files: Any = (), tf_workspace: str | None = None
    ) -> Completed:
        self.planned.append(tf_workspace)
        out.write_text(tf_workspace or "default")
        return Completed(args=("plan",), returncode=0, stdout="", stderr="")

    def show_plan_json(self, stack: Path, plan: Path) -> dict[str, Any]:
        payload: dict[str, Any] = {"format_version": "1.2", "terraform_version": "1.15.8"}
        if plan.read_text() in self.drifted:
            payload["resource_drift"] = [
                {
                    "address": "aws_security_group.web",
                    "mode": "managed",
                    "type": "aws_security_group",
                    "name": "web",
                    "change": {
                        "actions": ["update"],
                        "before": {"description": "a"},
                        "after": {"description": "b"},
                    },
                }
            ]
        return payload


def run(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, fake: FakeTerraform) -> Report:
    monkeypatch.setattr(scan_module, "Runner", lambda *args, **kwargs: fake)
    stack = tmp_path / "app"
    stack.mkdir(exist_ok=True)
    (stack / "main.tf").write_text("# tf\n")
    return scan(
        ScanRequest(
            stacks=[Stack(path=stack, reason="test")],
            binary=Binary(path=Path("/x"), flavour="terraform", version="1.15.8"),
            rules=load_rules(),
            config=Config(attribution=False),
            root=tmp_path,
        )
    )


@pytest.fixture(autouse=True)
def no_workspace_in_the_environment(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("TF_WORKSPACE", raising=False)
    monkeypatch.delenv("TF_DATA_DIR", raising=False)


def test_drift_in_the_selected_workspace_is_found(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The bug this module exists for: this used to scan `default` and exit 0."""
    write_selection(tmp_path / "app", "prod")
    fake = FakeTerraform({"prod"})
    report = run(tmp_path, monkeypatch, fake)
    assert report.exit_code == EXIT_DRIFT
    (stack,) = report.stacks
    assert (stack.path, stack.workspace) == ("app@prod", "prod")
    assert report.findings[0].id == "app@prod::aws_security_group.web"
    assert fake.inits == [None], "init must not be handed an unchecked name"


def test_the_default_workspace_keeps_the_plain_name(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    fake = FakeTerraform({"default"})
    report = run(tmp_path, monkeypatch, fake)
    assert report.stacks[0].path == "app"
    assert fake.planned == [None]


def test_a_workspace_that_does_not_exist_never_reaches_terraform(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("TF_WORKSPACE", "prdo")
    fake = FakeTerraform(set())
    report = run(tmp_path, monkeypatch, fake)
    assert report.exit_code == EXIT_ERROR
    assert report.stacks[0].status is StackStatus.FAILED
    assert (fake.inits, fake.planned) == ([None], [])
