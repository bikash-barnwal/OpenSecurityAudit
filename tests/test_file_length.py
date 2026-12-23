"""No source file is longer than 300 lines, so each part stays small enough to review."""

from pathlib import Path

ROOT = Path(__file__).parent.parent
SOURCES = ("src", "tests", "scripts", "apps/site/src", "packages/npm/src")
KINDS = {".py", ".ts", ".tsx", ".astro", ".css", ".js", ".mjs", ".sh"}


def test_no_file_is_longer_than_300_lines():
    long = []
    for place in SOURCES:
        for file in (ROOT / place).rglob("*"):
            if file.suffix in KINDS and "node_modules" not in file.parts and "fixtures" not in file.parts:
                count = len(file.read_text("utf-8").splitlines())
                if count > 300:
                    long.append(f"{file.relative_to(ROOT)}: {count}")
    assert not long, long
