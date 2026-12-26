"""`crosswind adopt` from the outside: a patch git takes, and honest words."""

from __future__ import annotations

import json
import shutil
import subprocess
from pathlib import Path
from typing import Any

import pytest
from test_adopt import finding, report, write
from typer.testing import CliRunner

from crosswind.cli import app

runner = CliRunner()
needs_git = pytest.mark.skipif(shutil.which("git") is None, reason="git is not installed")


def saved(tmp_path: Path, *findings: dict[str, Any]) -> Path:
    data = {"tool": "crosswind", "schema_version": "1.3", "findings": [], **report(*findings)}
    path = tmp_path / "report.json"
    path.write_text(json.dumps(data), encoding="utf-8")
    return path


def git(cwd: Path, *args: str, given: bytes = b"") -> None:
    result = subprocess.run(  # noqa: S603 - fixed argv, a temporary repository
        ["git", *args],  # noqa: S607
        cwd=cwd,
        input=given,
        capture_output=True,
        check=False,
        timeout=60,
    )
    assert result.returncode == 0, result.stderr


@needs_git
@pytest.mark.parametrize(
    ("name", "text"),
    [
        ("main.tf", 'resource "t" "a" {\n  n = 1\n}\n'),
        ("main.tf", 'resource "t" "a" {\n  n = 1\n}'),
        ("main.tf", 'resource "t" "a" {\r\n  n = 1\r\n}\r\n'),
        ("with space é.tf", '# \u2028 odd\nresource "t" "a" {\n  n = 1\n}\n'),
        ("main.tf", "# pad\n" * 40 + 'resource "t" "a" {\n  n = 1\n}\n' + "# pad\n" * 40),
    ],
)
def test_git_applies_the_patch_from_any_directory(tmp_path: Path, name: str, text: str) -> None:
    repo = tmp_path / "repo"
    write(repo, f"infra/app/{name}", text)
    git(repo, "init", "-q")
    path = saved(tmp_path, finding("t.a", ("n", 1, 2)))
    result = runner.invoke(app, ["adopt", str(path), "--path", str(repo / "infra")])
    assert result.exit_code == 0, result.stderr
    git(repo, "apply", given=result.stdout_bytes)
    changed = (repo / "infra/app" / name).read_bytes().decode()
    assert changed == text.replace("n = 1", "n = 2")


def test_the_command_writes_nothing(tmp_path: Path) -> None:
    write(tmp_path, "app/main.tf", 'resource "t" "a" {\n  n = 1\n}\n')
    path = saved(tmp_path, finding("t.a", ("n", 1, 2)))
    before = {file: file.read_bytes() for file in tmp_path.rglob("*") if file.is_file()}
    result = runner.invoke(app, ["adopt", str(path), "--path", str(tmp_path)])
    assert result.stdout.startswith("--- a/app/main.tf\n+++ b/app/main.tf\n@@")
    assert "No file was changed" in result.stderr
    assert {file: file.read_bytes() for file in tmp_path.rglob("*") if file.is_file()} == before


def test_what_is_left_goes_to_stderr_and_exits_1(tmp_path: Path) -> None:
    write(tmp_path, "app/main.tf", 'resource "t" "a" {\n  n = 1\n  m = var.m\n}\n')
    path = saved(
        tmp_path,
        finding("t.a", ("n", 1, 2), ("m", None, "x")),
        finding("t.risky", ("n", 1, 2), recommendation="revert"),
    )
    result = runner.invoke(app, ["adopt", str(path), "--path", str(tmp_path)])
    assert result.exit_code == 1
    assert "+  n = 2" in result.stdout
    assert "var.m`" not in result.stdout
    assert "makes 1 change in 1 file. 1 more has to be made by hand" in result.stderr
    assert "m: (none) -> x" in result.stderr
    assert "it is set by an expression: `var.m` (app/main.tf:3)" in result.stderr
    assert "1 finding was left out" in result.stderr


def test_nothing_to_adopt(tmp_path: Path) -> None:
    result = runner.invoke(app, ["adopt", str(saved(tmp_path)), "--path", str(tmp_path)])
    assert (result.exit_code, result.stdout) == (0, "")
    assert "No findings to adopt." in result.stderr


@pytest.mark.parametrize("args", [["nope.json"], ["{report}", "t.zzz"], ["{report}", "-p", "nope"]])
def test_a_request_that_makes_no_sense_exits_2(tmp_path: Path, args: list[str]) -> None:
    path = saved(tmp_path, finding("t.a", ("n", 1, 2)))
    result = runner.invoke(app, ["adopt", *(arg.format(report=path) for arg in args)])
    assert (result.exit_code, result.stdout) == (2, "")
    assert result.stderr.startswith("crosswind: ")


def test_markdown_for_a_pull_request(tmp_path: Path) -> None:
    write(tmp_path, "app/main.tf", 'resource "t" "a" {\n  n = "a|b"\n  m = var.m\n}\n')
    who = {"actor": "dmitri", "event": {"event_time": "2026-11-02T19:29:00+00:00"}}
    item = finding("t.a", ("n", "a|b", "`c`"), ("m", 1, 2), attribution=who)
    args = ["adopt", str(saved(tmp_path, item)), "-p", str(tmp_path), "-f", "markdown"]
    result = runner.invoke(app, args)
    assert result.exit_code == 1
    assert "| `app::t.a` | `n` | `a\\|b` | `'c'` | dmitri, 2026-11-02 |" in result.stdout
    assert (
        "- [ ] `app::t.a` `m`: `1` to `2`. "
        "It is set by an expression: `var.m` (`app/main.tf:3`)" in result.stdout
    )


def test_both_formats_as_files(tmp_path: Path) -> None:
    write(tmp_path, "app/main.tf", 'resource "t" "a" {\r\n  n = 1\r\n}\r\n')
    out = tmp_path / "out"
    args = ["adopt", str(saved(tmp_path, finding("t.a", ("n", 1, 2)))), "-p", str(tmp_path)]
    result = runner.invoke(app, [*args, "-f", "patch", "-f", "markdown", "-o", str(out)])
    assert (result.exit_code, result.stdout) == (0, "")
    assert b"+  n = 2\r\n" in (out / "crosswind-adopt.patch").read_bytes()
    assert "`app::t.a`" in (out / "crosswind-adopt.md").read_text(encoding="utf-8")
