"""Planning the edits that write drift into the code.

Two halves: the edits it makes come out exactly as somebody would have typed
them, and the ones it cannot be sure of are not made. The second half is the
important one, because a wrong edit in a patch looks just like a right one.
"""

from __future__ import annotations

from pathlib import Path
from typing import Any

import pytest

from crosswind.core.accept import AcceptError
from crosswind.core.adopt import Plan, Status, adopt

Row = tuple[str, Any, Any]


def finding(address: str, *changes: Row, **extra: Any) -> dict[str, Any]:
    stack = extra.pop("stack", "app")
    return {
        "id": f"{stack}::{address}",
        "stack": stack,
        "address": address,
        "drift_kind": "changed",
        "severity": "medium",
        "recommendation": "update_code",
        "changes": [
            {"path": path, "before": before, "after": after, "redacted": False}
            for path, before, after in changes
        ],
        **extra,
    }


def report(*findings: dict[str, Any], **stack: Any) -> dict[str, Any]:
    by_stack: dict[str, list[dict[str, Any]]] = {}
    for item in findings:
        by_stack.setdefault(item["stack"], []).append(item)
    return {
        "stacks": [
            {"path": path, "workspace": "default", "findings": items, **stack}
            for path, items in by_stack.items()
        ]
    }


def write(root: Path, name: str, text: str) -> None:
    path = root / name
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(text.encode())


def plan_for(tmp_path: Path, body: str, *changes: Row, **extra: Any) -> Plan:
    write(tmp_path, "app/main.tf", f'resource "aws_thing" "x" {{\n{body}}}\n')
    return adopt(report(finding("aws_thing.x", *changes, **extra)), tmp_path)


def edited(tmp_path: Path, body: str, *changes: Row) -> str:
    """The block's body afterwards, when every change could be made."""
    plan = plan_for(tmp_path, body, *changes)
    assert not plan.items(Status.BY_HAND), plan.items(Status.BY_HAND)
    assert plan.exit_code == 0
    (file,) = plan.files
    assert file.path == "app/main.tf"
    lines = file.after.splitlines(keepends=True)
    return "".join(lines[1:-1])


def refused(tmp_path: Path, body: str, *changes: Row, **extra: Any) -> str:
    """Why nothing was changed."""
    plan = plan_for(tmp_path, body, *changes, **extra)
    assert plan.files == ()
    assert plan.exit_code == 1
    items = plan.items(Status.BY_HAND)
    assert len(items) == len(changes)
    return str(items[0].note)


# --- single values --------------------------------------------------------


@pytest.mark.parametrize(
    ("code", "before", "after", "expected"),
    [
        ('"t3.small"', "t3.small", "t3.large", '"t3.large"'),
        ("20", 20, 50, "50"),
        ("20", "20", "50", "50"),
        ('"20"', 20, 50, "50"),
        ("true", True, False, "false"),
        ("true", "true", "false", "false"),
        ("null", None, "a", '"a"'),
        ('"a"', "a", '${x} "q"', '"$${x} \\"q\\""'),
    ],
)
def test_a_literal_is_replaced_in_the_style_it_had(
    tmp_path: Path, code: str, before: Any, after: Any, expected: str
) -> None:
    assert edited(tmp_path, f"  size   = {code} # why\n", ("size", before, after)) == (
        f"  size   = {expected} # why\n"
    )


def test_an_attribute_that_went_away_loses_its_line(tmp_path: Path) -> None:
    body = '  a = 1\n  note = "x" # about it\n  b = 2\n'
    assert edited(tmp_path, body, ("note", "x", None)) == "  a = 1\n  b = 2\n"


def test_several_changes_to_one_file_are_one_change_to_it(tmp_path: Path) -> None:
    write(
        tmp_path,
        "app/main.tf",
        'resource "t" "a" {\n  n = 1\n}\nresource "t" "b" {\n  n = 1\n}\n',
    )
    plan = adopt(report(finding("t.a", ("n", 1, 2)), finding("t.b", ("n", 1, 3))), tmp_path)
    (file,) = plan.files
    assert file.after == 'resource "t" "a" {\n  n = 2\n}\nresource "t" "b" {\n  n = 3\n}\n'


def test_windows_line_endings_survive(tmp_path: Path) -> None:
    write(tmp_path, "app/main.tf", 'resource "t" "a" {\r\n  l = [\r\n    1,\r\n  ]\r\n}\r\n')
    (file,) = adopt(report(finding("t.a", ("l.1", None, 2))), tmp_path).files
    assert file.after == 'resource "t" "a" {\r\n  l = [\r\n    1,\r\n    2,\r\n  ]\r\n}\r\n'


# --- lists and maps -------------------------------------------------------


@pytest.mark.parametrize(
    ("code", "changes", "expected"),
    [
        ('["a", "b"]', [("l.1", "b", "c")], '["a", "c"]'),
        # State sorts a set its own way, so the number is only a hint.
        ('["b", "a"]', [("l.1", "b", "c")], '["c", "a"]'),
        ('["a", "b", "c"]', [("l.1", "b", None), ("l.2", "c", None)], '["a"]'),
        ('["a"]', [("l.0", "a", None)], "[]"),
        ("[]", [("l.0", None, "a"), ("l.1", None, "b")], '["a", "b"]'),
        ("[var.x, 1]", [("l.2", None, 5), ("l.1", 1, 2)], "[var.x, 2, 5]"),
        ('[\n    "a"\n  ]', [("l.1", None, "b")], '[\n    "a",\n    "b",\n  ]'),
        (
            '[\n    "a", # one\n    "b", # two\n  ]',
            [("l.0", "a", None), ("l.2", None, "c")],
            '[\n    "b", # two\n    "c",\n  ]',
        ),
        ('[\n    "a"\n  ]', [("l.0", "a", "z"), ("l.1", None, "b")], '[\n    "z",\n    "b",\n  ]'),
    ],
)
def test_lists(tmp_path: Path, code: str, changes: list[Row], expected: str) -> None:
    assert edited(tmp_path, f"  l = {code}\n", *changes) == f"  l = {expected}\n"


@pytest.mark.parametrize(
    ("code", "changes", "expected"),
    [
        ('{ A = "1" }', [("tags.A", "1", "2"), ("tags.B", None, "3")], '{ A = "2", B = "3" }'),
        ('{ A = "1" }', [("tags.A", "1", None)], "{}"),
        ("{}", [("tags.a/b.c", None, "x")], '{ "a/b.c" = "x" }'),
        (
            '{\n    Name = "web"\n    Env  = var.env\n  }',
            [("tags.Team", None, "ops"), ("tags.Name", "web", "api"), ("tags.On", None, "y")],
            '{\n    Name = "api"\n    Env  = var.env\n    Team = "ops"\n    On   = "y"\n  }',
        ),
        ('{\n    "k.io/n" = "a"\n  }', [("tags.k.io/n", "a", "b")], '{\n    "k.io/n" = "b"\n  }'),
    ],
)
def test_maps(tmp_path: Path, code: str, changes: list[Row], expected: str) -> None:
    assert edited(tmp_path, f"  tags = {code}\n", *changes) == f"  tags = {expected}\n"


def test_tags_all_only_repeats_tags(tmp_path: Path) -> None:
    body = '  tags = { A = "1" }\n'
    assert edited(tmp_path, body, ("tags.A", "1", "2"), ("tags_all.A", "1", "2"))
    assert "default_tags" in refused(tmp_path, body, ("tags_all.B", None, "2"))


# --- nested blocks --------------------------------------------------------

RULES = """\
  ingress {
    from_port   = 443
    cidr_blocks = ["10.0.0.0/8"]
  }
  ingress {
    from_port   = 22
    cidr_blocks = ["10.1.0.0/16"]
  }
"""


def test_a_nested_block_is_found_by_what_it_had(tmp_path: Path) -> None:
    """State calls it number 0. In the code it is the second one."""
    after = edited(tmp_path, RULES, ("ingress.0.cidr_blocks.0", "10.1.0.0/16", "10.2.0.0/16"))
    assert after == RULES.replace("10.1.0.0/16", "10.2.0.0/16")


def test_blocks_in_blocks(tmp_path: Path) -> None:
    body = "  rule {\n    apply_to { days = 3 }\n  }\n"
    assert "days = 9" in edited(tmp_path, body, ("rule.0.apply_to.0.days", 3, 9))


def test_all_of_an_elements_changes_have_to_fit_one_block(tmp_path: Path) -> None:
    body = "  r {\n    a = 1\n    b = 1\n  }\n  r {\n    a = 1\n    b = 2\n  }\n"
    after = edited(tmp_path, body, ("r.0.a", 1, 5), ("r.0.b", 2, 6))
    assert after == "  r {\n    a = 1\n    b = 1\n  }\n  r {\n    a = 5\n    b = 6\n  }\n"


@pytest.mark.parametrize(
    ("body", "changes", "words"),
    [
        (RULES + RULES, [("ingress.0.from_port", 22, 23)], "2 `ingress` blocks could be"),
        (RULES, [("ingress.0.from_port", 80, 81)], "no `ingress` block has"),
        (RULES, [("ingress.0.self", False, True)], "2 `ingress` blocks could be"),
        (
            RULES.replace("443", "var.port"),
            [("ingress.0.from_port", 22, 23)],
            "2 `ingress` blocks could be",
        ),
        (
            RULES,
            [("ingress.2.from_port", None, 1), ("ingress.2.to_port", None, 1)],
            "whole `ingress` block was added",
        ),
        (
            RULES,
            [("ingress.1.from_port", 22, None), ("ingress.1.cidr_blocks.0", "10.1.0.0/16", None)],
            "whole `ingress` block was removed",
        ),
        ("  r { a = 1 }\n", [("r.0.a", 1, None)], "whole `r` block was removed"),
        (
            '  dynamic "ingress" {\n    for_each = []\n    content {}\n  }\n',
            [("ingress.0.from_port", 22, 23)],
            "`dynamic`",
        ),
        ("  r { a = 1 }\n", [("r.0.a", 1, 2), ("r.1.a", 1, 3)], "not clear which"),
    ],
)
def test_a_block_that_is_not_certain_is_left_alone(
    tmp_path: Path, body: str, changes: list[Row], words: str
) -> None:
    assert words in refused(tmp_path, body, *changes)


# --- what it will not do --------------------------------------------------


@pytest.mark.parametrize(
    ("body", "change", "words"),
    [
        ("  n = var.n\n", ("n", 1, 2), "expression: `var.n`"),
        ('  n = "a-${b}"\n', ("n", "a-1", "a-2"), "expression"),
        ("  n = 7\n", ("n", 1, 2), "the code says `7`"),
        ("  m = 7\n", ("n", 1, 2), "`n` is not set"),
        ("  n = 1\n  count = 2\n", ("n", 1, 2), "uses `count`"),
        ("  n = 1\n  for_each = var.x\n", ("n", 1, 2), "uses `for_each`"),
        ("  l = concat([1], var.l)\n", ("l.0", 1, 2), "expression"),
        ("  l = [{ a = 1 }, { a = 1 }]\n", ("l.0.a", 1, 2), "list of objects"),
        ("  l = [1, 1]\n", ("l.5", 1, 2), "not what the state had"),
        ("  l = [1, /* c */ 2]\n", ("l.0", 1, None), "laid out"),
        ("  l = [\n    1, 2,\n  ]\n", ("l.0", 1, None), "laid out"),
        ("  t = { (var.k) = 1 }\n", ("t.b", None, 2), "not what the state had"),
        ("  n = 1\n  n = 1\n", ("n", 1, 2), "could not be read"),
        ("  n = 1\n", ("n", 1, "$${"), "plain literal"),
    ],
)
def test_changes_left_to_a_person(tmp_path: Path, body: str, change: Row, words: str) -> None:
    assert words in refused(tmp_path, body, change)


def test_a_value_the_report_withheld_is_never_written(tmp_path: Path) -> None:
    item = finding("aws_thing.x", ("password", "(sensitive value)", "(sensitive value)"))
    item["changes"][0]["redacted"] = True
    write(tmp_path, "app/main.tf", 'resource "aws_thing" "x" {\n  password = "hunter2"\n}\n')
    plan = adopt(report(item), tmp_path)
    assert plan.files == ()
    assert "leaves the value out" in str(plan.items(Status.BY_HAND)[0].note)
    assert "hunter2" not in repr(plan)


def test_a_resource_that_is_gone(tmp_path: Path) -> None:
    row = ("(resource)", "present", "absent")
    assert "is gone" in refused(tmp_path, "  n = 1\n", row, drift_kind="deleted")


def test_an_instance_address(tmp_path: Path) -> None:
    write(tmp_path, "app/main.tf", 'resource "t" "a" {\n  n = 1\n}\n')
    plan = adopt(report(finding('t.a["k"]', ("n", 1, 2))), tmp_path)
    assert "several instances" in str(plan.items(Status.BY_HAND)[0].note)


@pytest.mark.parametrize("extra", [{"unchecked_workspaces": ["prod"]}, {}])
def test_code_that_workspaces_share(tmp_path: Path, extra: dict[str, Any]) -> None:
    write(tmp_path, "app/main.tf", 'resource "t" "a" {\n  n = 1\n}\n')
    data = report(finding("t.a", ("n", 1, 2)), **extra)
    if not extra:
        data["stacks"].append({"path": "app@prod", "workspace": "prod", "findings": []})
    plan = adopt(data, tmp_path)
    assert plan.files == ()
    assert "workspaces share" in str(plan.items(Status.BY_HAND)[0].note)


def test_a_directory_with_an_at_sign_is_not_a_workspace(tmp_path: Path) -> None:
    write(tmp_path, "a@b/main.tf", 'resource "t" "a" {\n  n = 1\n}\n')
    assert adopt(report(finding("t.a", ("n", 1, 2), stack="a@b")), tmp_path).files


@pytest.mark.parametrize("stack", ["elsewhere", "../outside"])
def test_a_stack_that_is_not_under_the_path(tmp_path: Path, stack: str) -> None:
    root = tmp_path / "root"
    root.mkdir()
    write(tmp_path, "outside/main.tf", 'resource "t" "a" {\n  n = 1\n}\n')
    plan = adopt(report(finding("t.a", ("n", 1, 2), stack=stack)), root)
    assert plan.files == ()
    assert "under --path" in str(plan.items(Status.BY_HAND)[0].note)


def test_json_configuration(tmp_path: Path) -> None:
    write(tmp_path, "app/main.tf.json", '{"resource": {"t": {"a": {"n": 1}}}}')
    plan = adopt(report(finding("t.a", ("n", 1, 2))), tmp_path)
    assert "is JSON" in str(plan.items(Status.BY_HAND)[0].note)


def test_code_that_is_right_already(tmp_path: Path) -> None:
    plan = plan_for(tmp_path, "  n = 2\n", ("n", 1, 2))
    assert (plan.files, plan.exit_code) == ((), 0)
    assert len(plan.items(Status.ALREADY)) == 1


def test_one_finding_can_be_part_done(tmp_path: Path) -> None:
    plan = plan_for(tmp_path, "  n = 1\n  m = var.m\n", ("n", 1, 2), ("m", 1, 2))
    assert [item.status for item in plan.adoptions[0].items] == [Status.EDITED, Status.BY_HAND]
    assert plan.exit_code == 1
    assert plan.adoptions[0].items[1].line == 3


# --- which findings -------------------------------------------------------


def test_only_findings_to_update_the_code_for_are_taken_unasked(tmp_path: Path) -> None:
    write(
        tmp_path,
        "app/main.tf",
        'resource "t" "a" {\n  n = 1\n}\nresource "t" "b" {\n  n = 1\n}\n',
    )
    risky = finding("t.b", ("n", 1, 2), recommendation="revert")
    decided = finding("t.a", ("n", 1, 2), acceptance={"status": "active"})
    plan = adopt(report(risky, decided), tmp_path)
    assert (plan.adoptions, plan.files) == ((), ())
    assert [item["address"] for item in plan.left_alone] == ["t.b"]

    named = adopt(report(risky, decided), tmp_path, ["t.b", "app::t.b"])
    assert len(named.adoptions) == 1
    assert named.files


def test_a_name_that_is_not_in_the_report(tmp_path: Path) -> None:
    with pytest.raises(AcceptError, match="no finding called"):
        adopt(report(finding("t.a", ("n", 1, 2))), tmp_path, ["t.zzz"])


def test_paths_start_at_the_top_of_the_repository(tmp_path: Path) -> None:
    (tmp_path / ".git").mkdir()
    write(tmp_path, "infra/app/main.tf", 'resource "t" "a" {\n  n = 1\n}\n')
    plan = adopt(report(finding("t.a", ("n", 1, 2))), tmp_path / "infra")
    assert [file.path for file in plan.files] == ["infra/app/main.tf"]


# --- modules --------------------------------------------------------------

CALL = """\
module "net" {
  source = "../modules/net"
  size   = "small"
  tags   = { A = "1" }
}
"""
MODULE = """\
variable "size" {}
variable "tags" {}
variable "other" { default = 1 }
resource "t" "a" {
  size  = var.size
  tags  = var.tags
  other = var.other
  fixed = 1
}
"""


def module_plan(tmp_path: Path, *changes: Row, call: str = CALL, module: str = MODULE) -> Plan:
    write(tmp_path, "app/main.tf", call)
    write(tmp_path, "modules/net/main.tf", module)
    return adopt(report(finding("module.net.t.a", *changes)), tmp_path)


def test_an_input_is_changed_where_the_stack_sets_it(tmp_path: Path) -> None:
    plan = module_plan(tmp_path, ("size", "small", "big"), ("tags.B", None, "2"))
    (file,) = plan.files
    assert (file.path, plan.exit_code) == ("app/main.tf", 0)
    assert file.after == CALL.replace("small", "big").replace('"1" }', '"1", B = "2" }')


def test_an_input_is_followed_through_two_modules(tmp_path: Path) -> None:
    write(tmp_path, "app/main.tf", CALL)
    write(
        tmp_path,
        "modules/net/main.tf",
        'module "in" {\n  source = "./in"\n  n = var.size\n}\n',
    )
    write(tmp_path, "modules/net/in/main.tf", 'resource "t" "a" {\n  n = var.n\n}\n')
    data = report(finding("module.net.module.in.t.a", ("n", "small", "big")))
    (file,) = adopt(data, tmp_path).files
    assert file.after == CALL.replace("small", "big")


@pytest.mark.parametrize(
    ("change", "call", "module", "words"),
    [
        (("fixed", 1, 2), CALL, MODULE, "inside a module"),
        (("fixed", 1, None), CALL, MODULE, "inside a module"),
        (("other", 1, 2), CALL, MODULE, "does not set `other`"),
        (
            ("size", "small", "big"),
            CALL,
            MODULE + 'resource "t" "b" {\n  size = var.size\n}\n',
            "more than one place",
        ),
        (("size", "small", "big"), CALL.replace('"small"', "var.s"), MODULE, "expression: `var.s`"),
        (("size", "small", "big"), CALL.replace("tags", "count = 1\n  tags"), MODULE, "one block"),
        (
            ("size", "small", "big"),
            CALL.replace("../modules/net", "org/net/x"),
            MODULE,
            "not found",
        ),
    ],
)
def test_module_code_is_not_edited(
    tmp_path: Path, change: Row, call: str, module: str, words: str
) -> None:
    plan = module_plan(tmp_path, change, call=call, module=module)
    assert plan.files == ()
    assert words in str(plan.items(Status.BY_HAND)[0].note)
