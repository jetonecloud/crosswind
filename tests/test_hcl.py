"""Reading attributes out of HCL, and knowing what we did not read.

The failure that matters here is taking an expression for a literal: that is
the one that would let a wrong edit through.
"""

from __future__ import annotations

from pathlib import Path

import pytest

from crosswind.core.hcl import (
    HclError,
    ListNode,
    ObjectNode,
    Opaque,
    Scalar,
    line_of,
    literal,
    parse,
)

SAMPLE = """\
# a comment with a { brace
resource "aws_instance" "web" {
  instance_type = "t3.small" // trailing
  count         = 2
  monitoring    = true /* inline */
  key_name      = null
  user_data     = <<-EOT
    #!/bin/sh
    echo "}"
  EOT
  subnet_id     = var.subnets["a"]
  tags = {
    Name                 = "web"
    "kubernetes.io/name" = "x"
    (var.key)            = "y"
  }

  root_block_device { volume_size = 20 }
  dynamic "ebs_block_device" {
    for_each = var.disks
    content {}
  }
}
"""


def value_of(source: str):  # type: ignore[no-untyped-def]
    return parse(f"x = {source}\ny = 1\n").attributes["x"].value


def test_a_block_is_read_with_its_nested_blocks() -> None:
    block = parse(SAMPLE).find("resource", "aws_instance", "web")
    assert block is not None
    assert line_of(SAMPLE, block.start) == 2
    values = {
        name: node.value.value
        for name, node in block.body.attributes.items()
        if isinstance(node.value, Scalar)
    }
    assert values == {
        "instance_type": "t3.small",
        "count": 2,
        "monitoring": True,
        "key_name": None,
    }
    assert isinstance(block.body.attributes["user_data"].value, Opaque)
    assert [inner.kind for inner in block.body.blocks] == ["root_block_device", "dynamic"]
    assert block.body.blocks[1].labels == ("ebs_block_device",)
    tags = block.body.attributes["tags"].value
    assert isinstance(tags, ObjectNode)
    assert [entry.key for entry in tags.entries] == ["Name", "kubernetes.io/name", None]


def test_positions_are_exactly_the_value() -> None:
    node = parse(SAMPLE).blocks[0].body.attributes
    assert SAMPLE[node["instance_type"].value.start : node["instance_type"].value.end] == (
        '"t3.small"'
    )
    subnet = node["subnet_id"].value
    assert SAMPLE[subnet.start : subnet.end] == 'var.subnets["a"]'


@pytest.mark.parametrize(
    "source",
    [
        "var.size",
        '"web-${var.env}"',
        '"%{ if x }a%{ endif }"',
        '"a" == var.b ? 1 : 2',
        "1 + 2",
        "-var.x",
        'jsonencode({ a = "b" })',
        "[for x in y : x]",
        "{ for k, v in y : k => v }",
        "[1, 2][0]",
        "true && false",
        "nullable",
        "1.2.3",
        '"$$${a}"',
        "<<EOT\nplain\nEOT",
        '"${lookup({ a = "}" }, "a")}"',
        "(\n1\n)",
    ],
)
def test_an_expression_is_never_a_literal(source: str) -> None:
    node = value_of(source)
    assert isinstance(node, Opaque)
    assert f"x = {source}"[node.start : node.end] == source


def test_lists_keep_what_they_can_read() -> None:
    node = value_of('[\n  "a", # first\n  var.b,\n  3,\n]')
    assert isinstance(node, ListNode)
    assert [type(item) for item in node.items] == [Scalar, Opaque, Scalar]


def test_objects_take_commas_colons_and_one_line() -> None:
    node = value_of('{ a = 1, "b" : [true], c = var.d }')
    assert isinstance(node, ObjectNode)
    assert [entry.key for entry in node.entries] == ["a", "b", "c"]


@pytest.mark.parametrize(
    "value",
    ["", "plain", 'quo"te', "back\\slash", "${not} %{this} $5 100%", "a\nb\tc", "é\x07", 3, -1.5]
    + [True, False, None],
)
def test_a_literal_reads_back_as_itself(value: object) -> None:
    node = value_of(literal(value))  # type: ignore[arg-type]
    assert isinstance(node, Scalar)
    assert node.value == value


def test_windows_line_endings() -> None:
    body = parse('a = "x"\r\nb = [1,\r\n2]\r\nc {\r\n d = var.e\r\n}\r\n')
    assert list(body.attributes) == ["a", "b"]
    assert isinstance(body.attributes["a"].value, Scalar)


@pytest.mark.parametrize(
    "text",
    [
        "a {",
        'a = "x',
        "a = [1, 2",
        "a = { b = 1",
        "a = (1]",
        "}",
        "a =",
        "a = 1\na = 2",
        "= 3",
        "/* open",
        "a = <<EOT\nnever closed",
        'a = "${b',
        "a = " + "[" * 500,
        "a {" * 500,
    ],
)
def test_text_that_does_not_parse_is_refused(text: str) -> None:
    with pytest.raises(HclError):
        parse(text)


def test_every_example_in_the_repository_parses() -> None:
    root = Path(__file__).parent.parent / "examples"
    files = list(root.rglob("*.tf"))
    assert files
    for file in files:
        parse(file.read_text(encoding="utf-8"))
