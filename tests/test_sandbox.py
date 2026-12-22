"""Hostile commands inside the walls. All of them have to fail, and an ordinary one has to work."""

from __future__ import annotations

import os
import sys

import pytest
from conftest import put

from opensecurityaudit.sandbox import launch

pytestmark = pytest.mark.skipif(not sys.platform.startswith("linux"), reason="The Linux sandbox")


def inside(repo, command: str) -> launch.Answer:
    return launch.run(launch.Job(target=repo, mode="exec", argv=["bash", "-c", command], limits=launch.Limits(wall_s=20)))


@pytest.fixture
def filled(repo):
    put(repo, {"a.txt": "original", "tool.sh": "#!/bin/sh\necho ran\n"})
    (repo / "tool.sh").chmod(0o755)
    return repo


def test_normal_work_is_possible(filled):
    answer = inside(filled, f"cat {filled}/a.txt; echo ok > $HOME/note; cat $HOME/note")
    assert answer.code == 0 and answer.out == b"originalok\n"


@pytest.mark.parametrize("command", ["echo x > {t}/a.txt", "touch {t}/new", "rm {t}/a.txt", "mkdir {t}/d", "chmod 777 {t}/a.txt", "ln -s /etc {t}/l", "mv {t}/a.txt {t}/b.txt"])
def test_target_stays_untouched(filled, command):
    assert inside(filled, command.format(t=filled)).code != 0
    assert (filled / "a.txt").read_text() == "original" and sorted(p.name for p in filled.iterdir()) == ["a.txt", "tool.sh"]


def test_programs_from_the_target_do_not_run(filled):
    assert b"ran" not in inside(filled, f"{filled}/tool.sh").out


@pytest.mark.parametrize("command", [
    "exec 3<>/dev/tcp/127.0.0.1/80", "exec 3<>/dev/tcp/169.254.169.254/80", "python3 -c 'import socket; socket.create_connection((\"1.1.1.1\", 53), 1)'",
    "python3 -c 'import socket; socket.socket(socket.AF_INET, socket.SOCK_DGRAM).sendto(b\"x\", (\"8.8.8.8\", 53))'", "python3 -c 'import socket; socket.getaddrinfo(\"example.org\", 80)'",
])
def test_no_network(filled, command):
    assert inside(filled, command).code != 0


@pytest.mark.parametrize("path", ["/etc/shadow", "$REAL_HOME/.ssh", "$REAL_HOME", "/root", "/var/log", "/tmp"])
def test_no_reading_elsewhere(filled, path):
    path = path.replace("$REAL_HOME", os.path.expanduser("~"))
    assert inside(filled, f"ls -A {path} && head -c1 {path}/* ").code != 0


def test_no_credentials_in_the_environment(filled, monkeypatch):
    monkeypatch.setenv("AWS_SECRET_ACCESS_KEY", "canary-value")
    monkeypatch.setenv("SSH_AUTH_SOCK", "/tmp/canary.sock")
    out = inside(filled, "env").out.decode()
    assert "canary" not in out and "PROXY" not in out.upper()


def test_probe_reports_what_is_enforced(filled):
    state = launch.probe(filled)
    assert state["level"] == "enforced" and all(state["proof"].values())


def test_refuses_when_a_wall_is_missing(filled, monkeypatch, scan):
    """Without namespaces and Landlock nothing may be read, unless the person accepts it."""
    real = launch.INSIDE.read_text()
    weak = filled.parent / "inside.py"
    weak.write_text(real.replace('layer("namespaces", linux.namespaces)', "pass").replace("layer(\"landlock\"", "0 and layer(\"landlock\"").replace("layer(\"seccomp\", linux.seccomp)", "pass").replace("Path(__file__).resolve().parents[2]", f"Path({str(launch.INSIDE)!r}).resolve().parents[2]"))
    monkeypatch.setattr(launch, "INSIDE", weak)
    with pytest.raises(launch.SandboxError, match="can't enforce"):
        scan(filled)


def test_endless_work_is_stopped(filled):
    with pytest.raises(launch.SandboxError, match="longer than"):
        launch.run(launch.Job(target=filled, mode="exec", argv=["sleep", "60"], limits=launch.Limits(wall_s=1)))


def test_the_stack_size_does_not_depend_on_the_machine(filled):
    """GitHub's machines set 16 MB. With that, semgrep's threads passed the memory limit and its engine was killed."""
    import resource

    before = resource.getrlimit(resource.RLIMIT_STACK)
    resource.setrlimit(resource.RLIMIT_STACK, (16 * 1024 * 1024, before[1]))
    try:
        assert inside(filled, "ulimit -s").out == b"8192\n"
    finally:
        resource.setrlimit(resource.RLIMIT_STACK, before)
