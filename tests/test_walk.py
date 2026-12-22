"""Which files count as the project's own code. A wrong answer here hides flaws, so the rules are strict and visible."""

from __future__ import annotations

import os

import pytest
from conftest import put

from opensecurityaudit.discover.walk import role


@pytest.mark.parametrize("path, expected", [
    ("src/main/java/com/example/demo/A.java", "own"), ("src/main/java/org/x/benchmark/testcode/A.java", "own"), ("app/docs/page.tsx", "own"), ("src/examples/api.py", "own"), ("app/vendors/page.tsx", "own"), ("src/vendor/vendor.controller.ts", "own"), ("src/build/plan.ts", "own"),
    ("src/test/java/com/a/B.java", "test"), ("tests/a.py", "test"), ("src/a.test.ts", "test"), ("examples/a.py", "sample"), ("docs/conf.py", "sample"), ("packages/x/examples/a.ts", "sample"),
    ("vendor/github.com/x/y.go", "copied"), ("apps/api/vendor/github.com/x/y.go", "copied"), ("vendor/laravel/a.php", "copied"), ("app/build/generated/A.java", "copied"), ("src/vendor/jq.js", "copied"), ("dist/a.ts", "copied"), ("src/lib/x.min.js", "copied"),
])
def test_roles(path, expected):
    copied, test, sample = role(path, os.path.splitext(path)[1])
    assert ("copied" if copied else "test" if test else "sample" if sample else "own") == expected


FLAW = "import os\nfrom flask import Flask, request\n\napp = Flask(__name__)\n\n\n@app.route('/x')\ndef x():\n    os.system('ping ' + request.args['h'])\n    return 'ok'\n"


def test_left_out_code_is_reported(repo, scan):
    put(repo, {"app.py": "x = 1\n", "examples/a.py": FLAW})
    result, _ = scan(repo)
    assert result.findings == [] and result.metadata.options["left_out"] == 1
    assert any("look like tests or samples" in fact for fact in result.inventory.facts)
    assert "1 of 2 files" in next(r for r in result.coverage if r.kind == "language" and r.name == "Python").explanation


def test_a_folder_of_samples_only_is_checked(repo, scan):
    put(repo, {"demo/a.py": FLAW})
    assert [f.rule for f in scan(repo)[0].findings if f.rule == "inj.cmd"] == ["inj.cmd"]
