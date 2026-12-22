"""Every test gets its own auditor home with a small advisory copy, so results don't depend on the machine or the date."""

from __future__ import annotations

from pathlib import Path

import pytest

from opensecurityaudit import audit, settings
from opensecurityaudit.sca.advisories import build

HERE = Path(__file__).parent


@pytest.fixture(scope="session")
def advisory_db(tmp_path_factory):
    folder = tmp_path_factory.mktemp("db")
    lists = HERE / "advisories"
    build(folder / "advisories.db", lists / "reviewed", lists / "malicious", kev=lists / "kev.json", epss=lists / "epss.csv", notes={"source": "test"})
    return folder / "advisories.db"


@pytest.fixture(autouse=True)
def home(tmp_path_factory, monkeypatch, advisory_db):
    place = tmp_path_factory.mktemp("home")
    monkeypatch.setenv("OPENSECURITYAUDIT_HOME", str(place))
    (place / "advisories.db").symlink_to(advisory_db)
    monkeypatch.setattr(settings, "advisories", lambda: advisory_db)
    return place


@pytest.fixture
def repo(tmp_path):
    folder = tmp_path / "target"
    folder.mkdir()
    return folder


@pytest.fixture
def scan(tmp_path):
    def go(folder: Path, **options):
        return audit.run(audit.Options(target=folder, output=tmp_path / "reports", **options))

    return go


def put(folder: Path, files: dict[str, str | bytes]) -> None:
    for name, content in files.items():
        path = folder / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(content if isinstance(content, bytes) else content.encode())
