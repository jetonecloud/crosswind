"""Reading CODEOWNERS the way GitHub does."""

from __future__ import annotations

import time
from pathlib import Path

import pytest

from crosswind.core.owners import MAX_FILE_BYTES, load, parse


def names(text: str, path: str) -> tuple[str, ...] | None:
    found = parse(text).owners_of(path)
    return found.names if found else None


@pytest.mark.parametrize(
    ("pattern", "path", "expected"),
    [
        # No slash: any depth.
        ("*", "main.tf", True),
        ("*", "infra/prod/main.tf", True),
        ("*.tf", "infra/prod/main.tf", True),
        ("*.tf", "infra/prod/main.tf.json", False),
        ("prod", "infra/prod/main.tf", True),
        ("prod", "infra/production/main.tf", False),
        # A trailing slash means a directory, and does not anchor.
        ("prod/", "infra/prod/network/main.tf", True),
        ("prod/", "infra/prod", False),
        # A slash anywhere else anchors at the top.
        ("/infra/", "infra/prod/main.tf", True),
        ("/infra/", "old/infra/main.tf", False),
        ("infra/prod", "infra/prod/network/main.tf", True),
        ("infra/prod", "old/infra/prod/main.tf", False),
        ("/main.tf", "main.tf", True),
        ("/main.tf", "infra/main.tf", False),
        ("infra/prod/rds.tf", "infra/prod/rds.tf", True),
        # GitHub's documented exception: direct children only.
        ("infra/*", "infra/main.tf", True),
        ("infra/*", "infra/prod/main.tf", False),
        ("/*", "main.tf", True),
        ("/*", "infra/main.tf", False),
        ("infra/*/network/", "infra/prod/network/main.tf", True),
        ("infra/*/network/", "infra/eu/prod/network/main.tf", False),
        # Two stars: any number of directories, including none.
        ("**/network", "network/main.tf", True),
        ("**/network", "infra/prod/network/main.tf", True),
        ("infra/**", "infra/prod/network/main.tf", True),
        ("infra/**", "infra", False),
        ("infra/**/main.tf", "infra/main.tf", True),
        ("infra/**/main.tf", "infra/a/b/main.tf", True),
        ("infra/**/x/*.tf", "infra/x/a/x/main.tf", True),
        # One character, and never a slash.
        ("/env?/", "env1/main.tf", True),
        ("/env?/", "env/main.tf", False),
        ("/env?main.tf", "env/main.tf", False),
        # Case matters, and a backslash keeps a space.
        ("/Infra/", "infra/main.tf", False),
        ("/my\\ infra/", "my infra/main.tf", True),
    ],
)
def test_patterns(pattern: str, path: str, expected: bool) -> None:
    assert (names(f"{pattern} @team", path) is not None) is expected


def test_the_last_matching_line_wins() -> None:
    text = "* @org/platform\n/infra/ @org/infra\n/infra/data/ @org/data dba@example.com\n"

    assert names(text, "README.md") == ("@org/platform",)
    assert names(text, "infra/main.tf") == ("@org/infra",)
    assert names(text, "infra/data/rds.tf") == ("@org/data", "dba@example.com")


def test_a_later_general_line_beats_an_earlier_specific_one() -> None:
    assert names("/infra/data/ @org/data\n* @org/platform\n", "infra/data/x.tf") == (
        "@org/platform",
    )


def test_a_line_without_owners_means_nobody() -> None:
    found = parse("* @org/platform\n/sandbox/\n").owners_of("sandbox/main.tf")

    assert found is not None
    assert (found.names, found.line) == ((), 2)


def test_no_matching_line_is_no_answer() -> None:
    assert names("/apps/ @org/apps\n", "infra/main.tf") is None


def test_comments_blank_lines_and_windows_line_endings() -> None:
    text = "# Who owns what\r\n\r\n/infra/ @org/infra # ask in #infra\r\n"
    parsed = parse(text)

    assert parsed.skipped == ()
    found = parsed.owners_of("infra/main.tf")
    assert found is not None
    assert (found.names, found.line) == (("@org/infra",), 3)


@pytest.mark.parametrize(
    "line",
    [
        "!/infra/ @org/x",
        "/infra/[ab]/ @org/x",
        "/infra/ org/x",
        "/infra/ @org/x nobody",
        "/ @org/x",
    ],
)
def test_a_line_github_rejects_is_skipped_and_counted(line: str) -> None:
    parsed = parse(f"* @org/platform\n{line}\n")

    assert parsed.skipped == (2,)
    found = parsed.owners_of("infra/a/main.tf")
    assert found is not None and found.names == ("@org/platform",)


def test_a_hostile_pattern_is_quick() -> None:
    owners = parse(f"/{'**/a*a*a*/' * 200}z @team\n")
    started = time.perf_counter()

    assert owners.owners_of("/".join(["a" * 60] * 200)) is None
    assert time.perf_counter() - started < 5


def test_load_uses_githubs_order_and_reads_only_one(tmp_path: Path) -> None:
    for name in ("docs/CODEOWNERS", "CODEOWNERS", ".github/CODEOWNERS"):
        file = tmp_path / name
        file.parent.mkdir(exist_ok=True)
        file.write_text("* @org/team\n")
        loaded = load(tmp_path)
        assert loaded is not None and loaded.source == name


def test_load_without_a_usable_file(tmp_path: Path) -> None:
    repository = tmp_path / "repo"
    repository.mkdir()
    assert load(repository) is None

    outside = tmp_path / "elsewhere"
    outside.write_text("* @org/team\n")
    (repository / "CODEOWNERS").symlink_to(outside)
    assert load(repository) is None

    (repository / "CODEOWNERS").unlink()
    (repository / "CODEOWNERS").write_text("#" * (MAX_FILE_BYTES + 1))
    assert load(repository) is None
