"""Finding the block that declares a drifted resource."""

from __future__ import annotations

from pathlib import Path

import pytest

from crosswind.core.source import Locator, parse_address, repository_prefix


def write(path: Path, text: str) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text)
    return path


@pytest.mark.parametrize(
    ("address", "modules", "mode", "rtype", "name"),
    [
        ("aws_s3_bucket.logs", (), "resource", "aws_s3_bucket", "logs"),
        ("aws_s3_bucket.logs[0]", (), "resource", "aws_s3_bucket", "logs"),
        ('aws_s3_bucket.logs["a.b"]', (), "resource", "aws_s3_bucket", "logs"),
        ("data.aws_iam_policy_document.x", (), "data", "aws_iam_policy_document", "x"),
        (
            'module.net["eu.west"].module.sg[1].aws_security_group.api',
            ("net", "sg"),
            "resource",
            "aws_security_group",
            "api",
        ),
    ],
)
def test_parse_address(
    address: str, modules: tuple[str, ...], mode: str, rtype: str, name: str
) -> None:
    parsed = parse_address(address)
    assert parsed is not None
    assert (parsed.modules, parsed.mode, parsed.resource_type, parsed.name) == (
        modules,
        mode,
        rtype,
        name,
    )


@pytest.mark.parametrize("address", ["", "aws_s3_bucket", "a.b.c", "a.b[", "a.b.", "a b.c"])
def test_parse_address_rejects_nonsense(address: str) -> None:
    assert parse_address(address) is None


def test_finds_a_resource_block(tmp_path: Path) -> None:
    write(tmp_path / "main.tf", 'terraform {}\n\nresource "aws_s3_bucket" "logs" {\n}\n')
    write(
        tmp_path / "network.tf",
        'locals {\n  x = 1\n}\n\nresource "aws_security_group" "api" {\n  name = "api"\n}\n',
    )
    locator = Locator(tmp_path)

    location = locator.locate(tmp_path, "aws_security_group.api")

    assert location is not None
    assert (location.file, location.line, location.precision) == ("network.tf", 5, "resource")
    assert location.label == "network.tf:5"


def test_count_and_for_each_instances_point_at_one_block(tmp_path: Path) -> None:
    write(tmp_path / "main.tf", 'resource "null_resource" "x" {\n  count = 2\n}\n')
    locator = Locator(tmp_path)

    first = locator.locate(tmp_path, "null_resource.x[0]")
    keyed = locator.locate(tmp_path, 'null_resource.x["k"]')

    assert first == keyed
    assert first is not None and first.line == 1


def test_data_and_resource_blocks_are_not_confused(tmp_path: Path) -> None:
    write(
        tmp_path / "main.tf",
        'data "aws_vpc" "main" {}\nresource "aws_vpc" "main" {\n}\n',
    )
    locator = Locator(tmp_path)

    resource = locator.locate(tmp_path, "aws_vpc.main")
    data = locator.locate(tmp_path, "data.aws_vpc.main")

    assert resource is not None and resource.line == 2
    assert data is not None and data.line == 1


def test_headers_inside_strings_comments_heredocs_and_nested_blocks_are_ignored(
    tmp_path: Path,
) -> None:
    write(
        tmp_path / "main.tf",
        "\n".join(
            [
                '# resource "aws_s3_bucket" "logs" {',  # 1
                "/*",  # 2
                'resource "aws_s3_bucket" "logs" {',  # 3
                "*/",  # 4
                'resource "aws_instance" "web" {',  # 5
                "  user_data = <<-EOT",  # 6
                'resource "aws_s3_bucket" "logs" {',  # 7
                "  EOT",  # 8
                '  tags = { Name = "${var.x}}" }',  # 9
                '  dynamic "x" {',  # 10
                '    resource "aws_s3_bucket" "logs" {}',  # 11 (depth 2: not a header)
                "  }",  # 12
                "}",  # 13
                "",  # 14
                'resource "aws_s3_bucket" "logs" { # the real one',  # 15
                "}",  # 16
            ]
        ),
    )
    locator = Locator(tmp_path)

    location = locator.locate(tmp_path, "aws_s3_bucket.logs")

    assert location is not None
    assert location.line == 15


def test_follows_a_local_module(tmp_path: Path) -> None:
    write(
        tmp_path / "stack" / "main.tf",
        'module "network" {\n  source = "../modules/network"\n}\n',
    )
    write(
        tmp_path / "modules" / "network" / "sg.tf",
        '\n\nresource "aws_security_group" "api" {\n}\n',
    )
    locator = Locator(tmp_path)

    location = locator.locate(tmp_path / "stack", 'module.network["a"].aws_security_group.api')

    assert location is not None
    assert (location.file, location.line, location.precision) == (
        "modules/network/sg.tf",
        3,
        "resource",
    )


def test_follows_nested_local_modules_and_one_line_module_blocks(tmp_path: Path) -> None:
    write(tmp_path / "main.tf", 'module "outer" { source = "./outer" }\n')
    write(tmp_path / "outer" / "main.tf", 'module "inner" {\n  source = "./inner"\n}\n')
    write(tmp_path / "outer" / "inner" / "main.tf", 'resource "null_resource" "x" {}\n')
    locator = Locator(tmp_path)

    location = locator.locate(tmp_path, "module.outer.module.inner.null_resource.x")

    assert location is not None
    assert location.file == "outer/inner/main.tf"


def test_a_registry_module_points_at_its_call(tmp_path: Path) -> None:
    write(
        tmp_path / "main.tf",
        'provider "aws" {}\n\nmodule "vpc" {\n  source  = "terraform-aws-modules/vpc/aws"\n}\n',
    )
    locator = Locator(tmp_path)

    location = locator.locate(tmp_path, "module.vpc.aws_vpc.this[0]")

    assert location is not None
    assert (location.file, location.line, location.precision) == ("main.tf", 3, "module")


def test_a_module_source_outside_the_root_is_not_followed(tmp_path: Path) -> None:
    root = tmp_path / "root"
    write(root / "main.tf", 'module "x" {\n  source = "../../elsewhere"\n}\n')
    write(tmp_path / "elsewhere" / "main.tf", 'resource "null_resource" "x" {}\n')
    locator = Locator(root)

    location = locator.locate(root, "module.x.null_resource.x")

    assert location is not None
    assert location.precision == "module"


def test_an_unknown_resource_falls_back_to_the_main_file(tmp_path: Path) -> None:
    write(tmp_path / "a.tf", "")
    write(tmp_path / "main.tf", "")
    locator = Locator(tmp_path)

    location = locator.locate(tmp_path, "aws_s3_bucket.gone")

    assert location is not None
    assert (location.file, location.line, location.precision) == ("main.tf", 1, "stack")


def test_without_a_main_tf_the_first_file_is_used(tmp_path: Path) -> None:
    write(tmp_path / "b.tf", "")
    write(tmp_path / "a.tf", "")

    location = Locator(tmp_path).stack_file(tmp_path)

    assert location is not None and location.file == "a.tf"


def test_an_unparseable_address_still_names_the_stack(tmp_path: Path) -> None:
    write(tmp_path / "main.tf", "")

    location = Locator(tmp_path).locate(tmp_path, "not an address")

    assert location is not None and location.precision == "stack"


def test_a_missing_stack_has_no_location(tmp_path: Path) -> None:
    assert Locator(tmp_path).locate(tmp_path / "nope", "a.b") is None


def test_tf_json_files_are_read(tmp_path: Path) -> None:
    write(
        tmp_path / "main.tf.json",
        '{\n  "resource": {\n    "aws_s3_bucket": {\n      "logs": {}\n    }\n  }\n}\n',
    )

    location = Locator(tmp_path).locate(tmp_path, "aws_s3_bucket.logs")

    assert location is not None
    assert (location.file, location.line, location.precision) == ("main.tf.json", 4, "resource")


def test_locations_are_relative_to_the_root_of_a_tree(tmp_path: Path) -> None:
    write(tmp_path / "infra" / "prod" / "main.tf", 'resource "null_resource" "x" {}\n')

    location = Locator(tmp_path).locate(tmp_path / "infra" / "prod", "null_resource.x")

    assert location is not None and location.file == "infra/prod/main.tf"


def test_repository_prefix(tmp_path: Path) -> None:
    (tmp_path / ".git").mkdir()
    (tmp_path / "infra" / ".hidden").mkdir(parents=True)

    assert repository_prefix(tmp_path) == ""
    assert repository_prefix(tmp_path / "infra") == "infra"
    assert repository_prefix(tmp_path / "infra" / ".hidden") == "infra/.hidden"


def test_repository_prefix_outside_a_repository(tmp_path: Path) -> None:
    # tmp_path has no .git above it on any sane machine.
    assert repository_prefix(tmp_path) is None
