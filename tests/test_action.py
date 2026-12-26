"""The composite action's scan step, run the way GitHub runs it.

GitHub starts `shell: bash` with `-e`, whatever the script says about it. The
scan exits 1 when it finds drift, so a step that leaves `-e` on dies at
exactly the moment it has something to report: no outputs, no job summary, no
artifact, and `fail-on-drift: false` never gets a say.
"""

from __future__ import annotations

import json
import os
import subprocess
import sys
from pathlib import Path
from typing import Any

import pytest
import yaml

ACTION = Path(__file__).parent.parent / "action.yml"

#: What GitHub runs a composite `shell: bash` step with.
GITHUB_BASH = ["bash", "--noprofile", "--norc", "-e", "-o", "pipefail"]

FAKE = """#!/usr/bin/env bash
mkdir -p reports
printf '%s\n' "$@" > args
cp "$FAKE_REPORT" reports/crosswind-report.json
echo '{}' > reports/crosswind-report.sarif
exit "$FAKE_CODE"
"""


def scan_step() -> str:
    steps: list[dict[str, Any]] = yaml.safe_load(ACTION.read_text(encoding="utf-8"))["runs"][
        "steps"
    ]
    return next(str(step["run"]) for step in steps if step.get("id") == "scan")


@pytest.mark.parametrize("code", [0, 1, 2])
def test_the_scan_step_survives_every_exit_code_and_sets_its_outputs(
    tmp_path: Path, code: int
) -> None:
    result = run_step(tmp_path, code)
    assert result.returncode == 0, result.stderr
    found = dict(line.split("=", 1) for line in (tmp_path / "outputs").read_text().splitlines())
    assert found == {
        "exit-code": str(code),
        "report-json": "reports/crosswind-report.json",
        "findings": "3",
        "critical": "1",
        "failed-stacks": "0",
        "report-sarif": "reports/crosswind-report.sarif",
    }


@pytest.mark.parametrize(
    ("value", "expected"),
    [
        ("", []),
        ("all", ["--all-workspaces"]),
        ("prod", ["--workspace", "prod"]),
        ("prod, staging", ["--workspace", "prod", "--workspace", "staging"]),
    ],
)
def test_the_workspaces_input_becomes_flags(
    tmp_path: Path, value: str, expected: list[str]
) -> None:
    result = run_step(tmp_path, 0, CROSSWIND_WORKSPACES=value)
    assert result.returncode == 0, result.stderr
    args = (tmp_path / "args").read_text().splitlines()
    at = args.index("--no-attribution") + 1
    assert args[at:] == expected


def run_step(tmp_path: Path, code: int, **inputs: str) -> subprocess.CompletedProcess[str]:
    """The scan step's own script, with a stand-in for the binary."""
    binary = tmp_path / "bin" / "crosswind"
    binary.parent.mkdir()
    binary.write_text(FAKE, encoding="utf-8")
    binary.chmod(0o755)
    report = tmp_path / "fake.json"
    summary = {"findings_reported": 3, "by_severity": {"critical": 1}, "stacks_failed": 0}
    report.write_text(json.dumps({"summary": summary}), encoding="utf-8")
    script = tmp_path / "step.sh"
    script.write_text(scan_step(), encoding="utf-8")
    empty = (
        "BINARY",
        "CONFIG",
        "ROLE_ARN",
        "REGION",
        "VAR_FILES",
        "EXCLUDES",
        "WORKSPACES",
        "ADOPT",
    )
    return subprocess.run(  # noqa: S603 - our own action, against a stand-in binary
        [*GITHUB_BASH, str(script)],
        cwd=tmp_path,
        env={
            **os.environ,
            "PATH": f"{binary.parent}{os.pathsep}{os.environ['PATH']}",
            "GITHUB_OUTPUT": str(tmp_path / "outputs"),
            "FAKE_REPORT": str(report),
            "FAKE_CODE": str(code),
            "CROSSWIND_PATH": ".",
            "CROSSWIND_MIN_SEVERITY": "low",
            "CROSSWIND_FORMATS": "json,sarif",
            "CROSSWIND_OUTPUT_DIR": "reports",
            "CROSSWIND_CONCURRENCY": "4",
            "CROSSWIND_CODE_SCANNING": "false",
            **{f"CROSSWIND_{name}": "" for name in empty},
            **inputs,
        },
        capture_output=True,
        text=True,
        check=False,
        timeout=60,
    )


@pytest.mark.parametrize(
    ("formats", "adopt", "expected"),
    [
        ("markdown", "true", ["markdown", "json"]),
        ("json,markdown", "true", ["json", "markdown"]),
        ("markdown", "false", ["markdown"]),
    ],
)
def test_adopting_adds_the_report_it_needs(
    tmp_path: Path, formats: str, adopt: str, expected: list[str]
) -> None:
    result = run_step(tmp_path, 0, CROSSWIND_FORMATS=formats, CROSSWIND_ADOPT=adopt)
    assert result.returncode == 0, result.stderr
    args = (tmp_path / "args").read_text().splitlines()
    assert [args[i + 1] for i, arg in enumerate(args) if arg == "--format"] == expected


@pytest.mark.parametrize(
    ("code", "summary", "has_patch"),
    [("n = 1", "true", True), ("n = 1", "false", True), ("n = var.n", "true", False)],
)
def test_the_adopt_step_with_the_real_command(
    tmp_path: Path, code: str, summary: str, has_patch: bool
) -> None:
    (tmp_path / "main.tf").write_text(f'resource "t" "a" {{\n  {code}\n}}\n', encoding="utf-8")
    report = {
        "tool": "crosswind",
        "schema_version": "1.3",
        "findings": [],
        "stacks": [
            {
                "path": ".",
                "workspace": "default",
                "findings": [
                    {
                        "id": ".::t.a",
                        "stack": ".",
                        "address": "t.a",
                        "drift_kind": "changed",
                        "recommendation": "update_code",
                        "changes": [{"path": "n", "before": 1, "after": 2}],
                    }
                ],
            }
        ],
    }
    (tmp_path / "report.json").write_text(json.dumps(report), encoding="utf-8")
    steps = yaml.safe_load(ACTION.read_text(encoding="utf-8"))["runs"]["steps"]
    (step,) = [item for item in steps if item.get("id") == "adopt"]
    script = tmp_path / "step.sh"
    script.write_text(step["run"], encoding="utf-8")
    result = subprocess.run(  # noqa: S603 - our own action
        [*GITHUB_BASH, str(script)],
        cwd=tmp_path,
        env={
            **os.environ,
            "PATH": f"{Path(sys.executable).parent}{os.pathsep}{os.environ['PATH']}",
            "GITHUB_OUTPUT": str(tmp_path / "outputs"),
            "GITHUB_STEP_SUMMARY": str(tmp_path / "summary"),
            "CROSSWIND_PATH": ".",
            "CROSSWIND_OUTPUT_DIR": "reports",
            "CROSSWIND_JSON": "report.json",
            "CROSSWIND_SUMMARY": summary,
        },
        capture_output=True,
        text=True,
        check=False,
        timeout=60,
    )
    assert result.returncode == 0, result.stderr
    outputs = tmp_path / "outputs"
    found = outputs.read_text() if outputs.exists() else ""
    assert found == ("adopt-patch=reports/crosswind-adopt.patch\n" if has_patch else "")
    assert (tmp_path / "summary").exists() is (summary == "true")
