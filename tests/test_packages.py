"""Version rules, lockfiles and the local advisory copy."""

from __future__ import annotations

import json

import pytest
from conftest import HERE, put

from opensecurityaudit.sca.versions import affected


@pytest.mark.parametrize("eco, version, events, hit", [
    ("npm", "4.17.20", [("introduced", "0"), ("fixed", "4.17.21")], True),
    ("npm", "4.17.21", [("introduced", "0"), ("fixed", "4.17.21")], False),
    ("npm", "2.0.0-rc.1", [("introduced", "0"), ("fixed", "2.0.0")], True),
    ("npm", "10.0.0", [("introduced", "0"), ("fixed", "9.9.9")], False),
    ("PyPI", "3.0.2", [("introduced", "3.0.0"), ("last_affected", "3.0.2")], True),
    ("PyPI", "3.0.3", [("introduced", "3.0.0"), ("last_affected", "3.0.2")], False),
    ("PyPI", "4.2.0rc1", [("introduced", "0"), ("fixed", "4.2.0")], True),
    ("PyPI", "1.0.post1", [("introduced", "0"), ("fixed", "1.0")], False),
    ("Maven", "2.14.1", [("introduced", "2.13.0"), ("fixed", "2.15.0")], True),
    ("Maven", "2.15.0-rc1", [("introduced", "2.13.0"), ("fixed", "2.15.0")], True),
    ("Maven", "1.0-SNAPSHOT", [("introduced", "0"), ("fixed", "1.0")], True),
    ("RubyGems", "6.0.0.rc1", [("introduced", "0"), ("fixed", "6.0.0")], True),
    ("RubyGems", "6.0.3.10", [("introduced", "6.0.0"), ("fixed", "6.0.3.9")], False),
    ("Go", "v1.2.3", [("introduced", "0"), ("fixed", "1.2.4")], True),
    ("Go", "v0.0.0-20200101000000-abcdefabcdef", [("introduced", "0"), ("fixed", "0.1.0")], True),
])
def test_ranges(eco, version, events, hit):
    assert affected(eco, version, [[{k: v} for k, v in events]], [])[0] is hit


LOCK = {"name": "shop", "lockfileVersion": 3, "packages": {"": {"dependencies": {"lodash": "^4"}}, "node_modules/lodash": {"version": "4.17.20", "resolved": "https://registry.npmjs.org/lodash/-/lodash-4.17.20.tgz", "integrity": "sha512-x"}, "node_modules/ansi-styles": {"version": "6.2.2", "resolved": "https://registry.npmjs.org/ansi-styles/-/ansi-styles-6.2.2.tgz", "integrity": "sha512-y"}, "node_modules/safe": {"version": "1.0.0", "resolved": "https://registry.npmjs.org/safe/-/safe-1.0.0.tgz", "integrity": "sha512-z"}}}
POM = "<project><modelVersion>4.0.0</modelVersion><groupId>a</groupId><artifactId>b</artifactId><version>1</version><properties><log.version>2.14.1</log.version></properties><dependencies><dependency><groupId>org.apache.logging.log4j</groupId><artifactId>log4j-core</artifactId><version>${log.version}</version></dependency></dependencies></project>"


def test_known_flaws_and_hostile_packages(repo, scan):
    put(repo, {"package.json": json.dumps({"name": "shop", "dependencies": {"lodash": "^4"}}), "package-lock.json": json.dumps(LOCK), "pom.xml": POM, "requirements.txt": "jinja2==3.0.1\nJinja2_Extra==1.0\n"})
    result, _ = scan(repo)
    known = {f.extra.get("package", f.title): f for f in result.findings if f.rule.startswith(("dep.", "sca."))}
    text = " ".join(f"{f.title} {f.summary} {f.observed}" for f in known.values())
    for word in ("lodash", "log4j-core", "ansi-styles", "jinja2"):
        assert word in text.lower()
    assert "safe@" not in text
    log4j = next(f for f in result.findings if "log4j-core" in f"{f.title} {f.summary} {f.observed}")
    assert log4j.kev and log4j.epss == 0.94 and log4j.severity.value == "critical"


def test_without_the_local_copy_the_report_says_so(repo, scan, monkeypatch):
    from opensecurityaudit import audit, settings

    monkeypatch.setattr(settings, "advisories", lambda: None)
    put(repo, {"package-lock.json": json.dumps(LOCK)})
    result, _ = scan(repo)
    assert result.metadata.advisories == {"available": False, "note": audit.NO_DB}
    row = next(r for r in result.coverage if r.name == "known flaws in packages")
    assert row.status.value == "NotRun" and row.explanation == audit.NO_DB


def test_a_damaged_copy_is_a_failure(repo, scan, monkeypatch, tmp_path):
    from opensecurityaudit import audit, settings

    (tmp_path / "bad.db").write_bytes(b"not a database at all" * 100)
    monkeypatch.setattr(settings, "advisories", lambda: tmp_path / "bad.db")
    put(repo, {"a.py": "x = 1\n"})
    assert audit.incomplete(scan(repo)[0])


def test_update_from_folders_keeps_the_old_copy_when_it_fails(tmp_path):
    from opensecurityaudit.sca.update import update

    target = tmp_path / "advisories.db"
    lists = HERE / "advisories"
    meta = update(target, lambda _: None, lists / "reviewed", lists / "malicious", lists / "kev.json", lists / "epss.csv")
    assert (int(meta["advisories"]), int(meta["malicious_packages"]), int(meta["exploited"])) == (3, 1, 1)
    before = target.read_bytes()
    (tmp_path / "empty").mkdir()
    with pytest.raises(ValueError, match="no usable"):
        update(target, lambda _: None, tmp_path / "empty")
    assert target.read_bytes() == before
