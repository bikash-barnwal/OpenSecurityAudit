"""The live checks: what the permission allows, what the gate refuses, and what is found on a local shop."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest
import yaml
from conftest import put
from live_app import shop

from opensecurityaudit import audit
from opensecurityaudit.report.write import write
from opensecurityaudit.runtime import gate as gates
from opensecurityaudit.runtime.scope import Scope, load, refuse

NOW = datetime.now(UTC)


def permission(url: str = "http://127.0.0.1:9", **more) -> dict:
    return {"version": 1, "authorized_by": "Test owner", "reference": "Ticket 1", "valid_from": (NOW - timedelta(hours=1)).isoformat(), "valid_until": (NOW + timedelta(hours=1)).isoformat(), "environment": "local", "targets": [{"url": url, "addresses": ["127.0.0.1"]}], "limits": {"requests_per_second": 20}} | more


TWO = {"probes": ["exposed-files", "error-page"], "identities": {"anna": {"env": "TEST_ANNA"}, "ben": {"env": "TEST_BEN"}}, "objects": [{"path": "/orders/17", "owner": "anna", "marker": "for-anna-only"}]}


@pytest.fixture
def live(repo, scan, tmp_path, monkeypatch):
    monkeypatch.setenv("TEST_ANNA", "Bearer anna-token")
    monkeypatch.setenv("TEST_BEN", "Bearer ben-token")
    put(repo, {"readme.txt": "a shop\n"})

    def go(url: str, profile: str = "active-staging", allow_local: bool = True, **more):
        file = tmp_path / "scope.yaml"
        file.write_text(yaml.safe_dump(permission(url, **more)))
        return scan(repo, profile=profile, scope=file, allow_local=allow_local)

    return go


def test_flawed_shop(live):
    with shop(True) as (server, url):
        result, folder = live(url, **TWO)
    write(result, folder)
    rules = {f.rule for f in result.findings}
    assert rules >= {"authz.object-owner", "secret.data-file", "api.cors-any", "api.debug-on", "auth.cookie-httponly", "client.frame-any"}
    assert "auth.missing" not in rules  # the record needs a login, only the owner check is missing
    text = "\n".join(p.read_text() for p in folder.rglob("*") if p.is_file())
    for private in ("canary-live-value", "anna-token", "ben-token"):
        assert private not in text
    assert {m for m, _ in server.seen} == {"GET"}
    assert not audit.incomplete(result)


def test_safe_shop(live):
    with shop(False) as (_, url):
        result, _ = live(url, **TWO)
    assert result.findings == []
    assert {c.result for c in result.runtime.checks} == {"pass"}


def test_only_listed_pages_are_asked_for(live):
    with shop(True) as (server, url):
        result, _ = live(url, "active-safe")
    assert {p for _, p in server.seen} == {"/"}
    assert sum(c.result == "skipped" for c in result.runtime.checks) == 2


def test_server_errors_stop_the_test(live):
    with shop(True) as (server, url):
        result, _ = live(url, "active-safe", paths=["/broken", "/"], limits={"requests_per_second": 20, "errors_in_a_row": 1})
    assert server.seen == [("GET", "/broken")]
    assert audit.incomplete(result) and "stopped early" in result.metadata.failures[0]


@pytest.mark.parametrize("more, profile, local, words", [
    ({}, "active-safe", False, "--allow-local-target"),
    ({"environment": "production"}, "active-staging", True, "never run against production"),
    ({}, "active-staging", True, "two identities"),
    ({"valid_until": (NOW - timedelta(minutes=1)).isoformat()}, "active-safe", True, "isn't valid today"),
    ({"valid_until": (NOW + timedelta(days=90)).isoformat()}, "active-safe", True, "31 days"),
    ({"authorized_by": ""}, "active-safe", True, "authorized_by"),
    ({"targets": [{"url": "http://*.example.org", "addresses": ["127.0.0.1"]}]}, "active-safe", True, "wildcard"),
    ({"targets": [{"url": "http://user:pw@example.org", "addresses": ["127.0.0.1"]}]}, "active-safe", True, "without a path, login"),
    ({"methods": ["GET", "DELETE"]}, "active-safe", True, "methods"),
    ({"surprise": 1}, "active-safe", True, "surprise"),
])
def test_bad_permission_sends_nothing(live, more, profile, local, words):
    with pytest.raises(audit.BadSetup, match=words):
        live("http://127.0.0.1:9", profile, local, **more)


@pytest.mark.parametrize("address", ["169.254.169.254", "::ffff:169.254.169.254", "64:ff9b::a9fe:a9fe", "2002:a9fe:a9fe::1", "fd00:ec2::254", "100.100.100.200", "0.0.0.0", "224.0.0.1", "fe80::1", "168.63.129.16"])
def test_metadata_addresses_are_never_allowed(address):
    scope = Scope.model_validate(permission(targets=[{"url": "http://host.example", "addresses": [address]}], environment="staging"))
    assert "never tested" in refuse(scope, "active-safe", True)


@pytest.mark.parametrize("address", ["127.0.0.1", "::1", "10.0.0.5", "::ffff:127.0.0.1", "64:ff9b::7f00:1", "2002:7f00:1::", "100.64.0.1", "fd12::1"])
def test_near_addresses_need_the_extra_flag(address):
    scope = Scope.model_validate(permission(targets=[{"url": "http://host.example", "addresses": [address]}], environment="staging"))
    assert "--allow-local-target" in refuse(scope, "active-safe", False)
    assert refuse(scope, "active-safe", True) == ""


@pytest.mark.parametrize("address", ["2130706433", "0x7f000001", "127.1", "localhost", "0177.0.0.1"])
def test_odd_ways_to_write_an_address_are_refused(address):
    with pytest.raises(ValueError):
        Scope.model_validate(permission(targets=[{"url": "http://host.example", "addresses": [address]}]))


def make_gate(url: str, tmp_path: Path, **more) -> gates.Gate:
    gate = gates.Gate(Scope.model_validate(permission(url, **more)), "test", tmp_path / "STOP")
    gate.pin()
    return gate


@pytest.mark.parametrize("path", ["/admin", "/?x=1", "//evil.example/", "/../admin", "/%2e%2e/admin", "/%252e%252e/admin", "/a\\b", "/ HTTP/1.1\r\nHost: x", "http://evil.example/", "/orders/18", ""])
def test_gate_refuses_other_paths(tmp_path, path):
    with shop(True) as (server, url):
        gate = make_gate(url, tmp_path)
        with pytest.raises(gates.Blocked):
            gate.send(gate.scope.targets[0], "GET", path)
        assert server.seen == [] and gate.log[-1]["decision"] == "blocked"


def test_gate_refuses_other_methods_and_excluded_pages(tmp_path):
    with shop(True) as (server, url):
        gate = make_gate(url, tmp_path, paths=["/", "/shut/x"], excluded_paths=["/shut"], methods=["GET"])
        for method, path in (("POST", "/"), ("HEAD", "/"), ("GET", "/shut/x")):
            with pytest.raises(gates.Blocked):
                gate.send(gate.scope.targets[0], method, path)
        assert server.seen == []


def test_gate_does_not_follow_redirects_and_cuts_long_answers(tmp_path):
    with shop(True) as (server, url):
        gate = make_gate(url, tmp_path, paths=["/away", "/huge"], limits={"requests_per_second": 20, "max_response_kb": 10})
        assert gate.send(gate.scope.targets[0], "GET", "/away").status == 302
        reply = gate.send(gate.scope.targets[0], "GET", "/huge")
        assert len(reply.body) == 10_240 and reply.cut
        assert [p for _, p in server.seen] == ["/away", "/huge"]


def test_gate_stops_at_the_limit_and_at_the_stop_file(tmp_path):
    with shop(True) as (_, url):
        gate = make_gate(url, tmp_path, limits={"requests_per_second": 20, "total_requests": 1})
        gate.send(gate.scope.targets[0], "GET", "/")
        with pytest.raises(gates.Stopped, match="limit of 1"):
            gate.send(gate.scope.targets[0], "GET", "/")
        gate = make_gate(url, tmp_path)
        (tmp_path / "STOP").touch()
        with pytest.raises(gates.Stopped, match="stop file"):
            gate.send(gate.scope.targets[0], "GET", "/")


def test_a_name_that_moves_is_not_followed(tmp_path, monkeypatch):
    """DNS rebinding: the first answer is the approved address, the second one is the metadata address."""
    asked = []

    def answer(host, port, **_):
        asked.append(host)
        return [(2, 1, 6, "", ("127.0.0.1" if len(asked) == 1 else "169.254.169.254", port))]

    with shop(True) as (server, url):
        monkeypatch.setattr(gates.socket, "getaddrinfo", answer)
        gate = make_gate(url.replace("127.0.0.1", "shop.example"), tmp_path)
        monkeypatch.undo()
        assert gate.send(gate.scope.targets[0], "GET", "/").status == 200
        assert asked == ["shop.example"] and gate.log[-1]["address"] == "127.0.0.1"


def test_an_address_that_is_not_approved_ends_the_test(tmp_path, monkeypatch):
    monkeypatch.setattr(gates.socket, "getaddrinfo", lambda *a, **k: [(2, 1, 6, "", ("127.0.0.1", 80)), (2, 1, 6, "", ("10.9.9.9", 80))])
    with pytest.raises(gates.Stopped, match="10.9.9.9"):
        make_gate("http://shop.example", tmp_path)


def test_scope_file_from_the_repository_is_refused(repo, scan):
    put(repo, {"scope.yaml": yaml.safe_dump(permission())})
    with pytest.raises(audit.BadSetup, match="must come from you"):
        scan(repo, profile="active-safe", scope=repo / "scope.yaml", allow_local=True)


def test_scope_file_cannot_build_objects(tmp_path):
    file = tmp_path / "scope.yaml"
    file.write_text("!!python/object/apply:os.system ['touch x']")
    with pytest.raises(ValueError, match="can't be used"):
        load(file)
