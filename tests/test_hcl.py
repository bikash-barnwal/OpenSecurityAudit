"""The Terraform reader: values, lines, and files that are broken on purpose."""

from __future__ import annotations

import time

import pytest

from opensecurityaudit.engines.hcl import HclError, Unknown, parse


def one(text: str):
    return parse(f"resource \"a\" \"b\" {{\n{text}\n}}")[0].body


def test_values():
    body = one('a = 1\nb = true\nc = "x"\nd = [1, "y", null]\ne = { f = 2, "g:h" = "z" }\n# note\nk = "say \\"hi\\""')
    assert dict(body) == {"a": 1, "b": True, "c": "x", "d": [1, "y", None], "e": {"f": 2, "g:h": "z"}, "k": 'say "hi"'}
    assert body.lines["c"] == 4 and body.lines["k"] == 8


@pytest.mark.parametrize("text", ["var.x", "var.x ? 1 : 2", 'true ? "a" : "b"', "[for x in y : x]", "{ for k, v in y : k => v }", "a.b.0.c", '"${var.x}"', "merge({ a = 1 }, var.b)", "f(\n  1,\n  2\n)", "!var.x", "[1, 2][0]"])
def test_what_is_decided_elsewhere_is_unknown(text):
    body = one(f"a = {text}\nb = 1")
    value = body["a"][0] if isinstance(body["a"], list) else body["a"]
    assert isinstance(value, Unknown) and body["b"] == 1


def test_blocks_and_text():
    body = one('rule {\n n = 1\n}\nrule {\n n = 2\n}\ndynamic "port" {\n for_each = x\n content {\n  n = 3\n }\n}\np = <<-EOF\n  {"a": "}"}\n  EOF\nq = jsonencode({ s = [{ t = "u" }] })\nr = "a ${f("b}")} c"')
    assert [r["n"] for r in body["rule"]] == [1, 2] and body["port"][0]["n"] == 3
    assert body["p"].strip() == '{"a": "}"}' and body["q"] == {"s": [{"t": "u"}]} and body.lines["r"] == 18


@pytest.mark.parametrize("text", ['resource "a" "b" {', "a = [1, 2", 'a = "x', "a = <<EOF\nx", "}", "a = {{{", "= 1", "a {\n b = [" + "[" * 5000])
def test_broken_files_end_with_one_clear_error(text):
    with pytest.raises((HclError, RecursionError)):
        parse(text)


def test_a_large_file_is_read_quickly():
    started = time.monotonic()
    parse('resource "a" "b" {\n x = ["${f("y")}", 1]\n}\n' * 20_000)
    assert time.monotonic() - started < 10
