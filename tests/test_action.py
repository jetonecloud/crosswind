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
from pathlib import Path
from typing import Any

import pytest
import yaml

ACTION = Path(__file__).parent.parent / "action.yml"

#: What GitHub runs a composite `shell: bash` step with.
GITHUB_BASH = ["bash", "--noprofile", "--norc", "-e", "-o", "pipefail"]

FAKE = """#!/usr/bin/env bash
mkdir -p reports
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
    binary = tmp_path / "bin" / "crosswind"
    binary.parent.mkdir()
    binary.write_text(FAKE, encoding="utf-8")
    binary.chmod(0o755)
    report = tmp_path / "fake.json"
    summary = {"findings_reported": 3, "by_severity": {"critical": 1}, "stacks_failed": 0}
    report.write_text(json.dumps({"summary": summary}), encoding="utf-8")
    script = tmp_path / "step.sh"
    script.write_text(scan_step(), encoding="utf-8")
    outputs = tmp_path / "outputs"

    empty = ("BINARY", "CONFIG", "ROLE_ARN", "REGION", "VAR_FILES", "EXCLUDES")
    result = subprocess.run(  # noqa: S603 - our own action, against a stand-in binary
        [*GITHUB_BASH, str(script)],
        cwd=tmp_path,
        env={
            **os.environ,
            "PATH": f"{binary.parent}{os.pathsep}{os.environ['PATH']}",
            "GITHUB_OUTPUT": str(outputs),
            "FAKE_REPORT": str(report),
            "FAKE_CODE": str(code),
            "CROSSWIND_PATH": ".",
            "CROSSWIND_MIN_SEVERITY": "low",
            "CROSSWIND_FORMATS": "json,sarif",
            "CROSSWIND_OUTPUT_DIR": "reports",
            "CROSSWIND_CONCURRENCY": "4",
            "CROSSWIND_CODE_SCANNING": "false",
            **{f"CROSSWIND_{name}": "" for name in empty},
        },
        capture_output=True,
        text=True,
        check=False,
        timeout=60,
    )

    assert result.returncode == 0, result.stderr
    found = dict(line.split("=", 1) for line in outputs.read_text().splitlines())
    assert found == {
        "exit-code": str(code),
        "report-json": "reports/crosswind-report.json",
        "findings": "3",
        "critical": "1",
        "failed-stacks": "0",
        "report-sarif": "reports/crosswind-report.sarif",
    }
