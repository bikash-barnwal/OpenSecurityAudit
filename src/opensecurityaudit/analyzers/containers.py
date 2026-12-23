"""Container files: Dockerfile, Compose and Kubernetes."""

from __future__ import annotations

import re
from typing import Any

from ..core.models import Confidence, Raw
from ..discover.walk import File
from .common import at, hit, items, no, yes
from .ports import ADMIN_PORTS

LOW, MEDIUM = Confidence.LOW, Confidence.MEDIUM
SECRET_KEY = re.compile(r"(passw(or)?d|secret|api_?key|access_?key|private_?key|token|credential)s?$", re.I)
REFERENCE = re.compile(r"^\s*$|\$|^!|\{\{|<|^(changeme|example|xxx+|\*+|true|false|none|null|\d{1,4})$|_FILE$|^/run/secrets", re.I)


# ---- Dockerfile -------------------------------------------------------------
def dockerfile(file: File) -> list[Raw]:
    out: list[Raw] = []
    stages: set[str] = set()
    user, last_from = "", 0
    logical = re.sub(r"\\\n", lambda m: "\\\x00", file.text)
    number = 0
    for row in logical.split("\n"):
        number += 1
        text = row.replace("\\\x00", " ")
        start = number
        number += row.count("\x00")
        m = re.match(r"\s*(\w+)\s+(.*)", text)
        if not m:
            continue
        word, rest = m.group(1).upper(), m.group(2).strip()
        if word == "FROM":
            user, last_from = "", start
            parts = re.sub(r"--platform=\S+\s*", "", rest).split()
            image = parts[0] if parts else ""
            if len(parts) > 2 and parts[1].lower() == "as":
                stages.add(parts[2].lower())
            if image.lower() not in stages and image != "scratch" and "$" not in image and "@sha256:" not in image:
                tag = image.rpartition(":")[2] if ":" in image.rpartition("/")[2] else ""
                if tag in ("", "latest"):
                    out.append(hit("docker.floating-tag", file, start, f"Image '{image}' has {'no tag' if not tag else 'the tag latest'}.", key=image))
        elif word == "USER":
            user = rest.split(":")[0]
        elif word in ("ARG", "ENV"):
            for key, value in re.findall(r"(\w+)=(\"[^\"]*\"|'[^']*'|\S+)", rest) or [(rest.split()[0], " ".join(rest.split()[1:]))] if rest else []:
                value = value.strip("'\"")
                if SECRET_KEY.search(key) and (word == "ARG" or not REFERENCE.search(value)):
                    out.append(hit("docker.secret-arg", file, start, f"{word} {key} ends up in the image or its build history.", conf=LOW if word == "ARG" and not value else MEDIUM, key=key, code=f"{word} {key}=***"))
        elif word == "ADD" and re.match(r"(--\S+\s+)*https?://", rest) and "--checksum" not in rest:
            out.append(hit("docker.add-remote", file, start, "ADD fetches a file from the internet and nothing checks its content."))
    if last_from and user.lower() in ("", "root", "0"):
        out.append(hit("docker.root", file, last_from, "The last build stage never switches to another user." if not user else "The last build stage runs as root.", conf=MEDIUM))
    return out


# ---- Compose and Kubernetes -------------------------------------------------
def compose(file: File, services: dict[str, Any]) -> list[Raw]:
    out: list[Raw] = []
    for name, spec in services.items():
        if not isinstance(spec, dict):
            continue
        if yes(spec.get("privileged")):
            out.append(hit("k8s.privileged", file, at(spec, "privileged"), f"Service '{name}' is privileged.", key=name))
        for mode in ("network_mode", "pid", "ipc"):
            if spec.get(mode) == "host":
                out.append(hit("k8s.host-access", file, at(spec, mode), f"Service '{name}' uses the host's {mode.split('_')[0]} space.", key=f"{name}/{mode}"))
        for volume in items(spec.get("volumes")):
            source = volume.split(":")[0] if isinstance(volume, str) else str((volume or {}).get("source", "")) if isinstance(volume, dict) else ""
            if source.endswith("docker.sock"):
                out.append(hit("k8s.docker-socket", file, _find(file, "docker.sock", at(spec)), f"Service '{name}' gets the Docker socket.", key=name))
            elif source in ("/", "/etc", "/root", "/var/run", "/proc", "/sys"):
                out.append(hit("k8s.host-access", file, at(spec, "volumes"), f"Service '{name}' mounts '{source}' from the host.", key=f"{name}{source}"))
        for port in items(spec.get("ports")):
            m = re.match(r"^(?:(\d+\.\d+\.\d+\.\d+):)?(\d+):(\d+)", str(port))
            if m and m.group(1) not in ("127.0.0.1",) and int(m.group(3)) in ADMIN_PORTS:
                out.append(hit("infra.open-port", file, _find(file, str(port), at(spec, "ports")), f"Service '{name}' publishes {ADMIN_PORTS[int(m.group(3))]} on every address of the host. Docker opens this port past most host firewalls.", conf=MEDIUM, key=f"{name}:{m.group(3)}"))
        env = spec.get("environment")
        pairs = env.items() if isinstance(env, dict) else [str(e).partition("=")[::2] for e in items(env)]
        for key, value in pairs:
            if SECRET_KEY.search(str(key)) and value and not REFERENCE.search(str(value)):
                out.append(hit("infra.secret-literal", file, _find(file, str(key), at(spec, "environment")), f"'{key}' of service '{name}' has its value in the file.", conf=MEDIUM, key=f"{name}/{key}", code=f"{key}: ***"))
    return out


def _find(file: File, text: str, start: int) -> int:
    for number in range(max(1, start), len(file.lines) + 1):
        if text in file.lines[number - 1]:
            return number
    return start


def kubernetes(file: File, doc: dict[str, Any]) -> list[Raw]:
    out: list[Raw] = []
    kind = str(doc.get("kind"))
    label = f"{kind}/{(doc.get('metadata') or {}).get('name', '?') if isinstance(doc.get('metadata'), dict) else '?'}"
    if kind in ("Role", "ClusterRole"):
        for rule in items(doc.get("rules")):
            if isinstance(rule, dict) and "*" in items(rule.get("verbs")) and "*" in items(rule.get("resources")):
                out.append(hit("k8s.wide-rbac", file, at(rule), f"{label} allows every action on every resource.", key=label))
    if kind in ("RoleBinding", "ClusterRoleBinding") and isinstance(doc.get("roleRef"), dict) and doc["roleRef"].get("name") == "cluster-admin":
        out.append(hit("k8s.wide-rbac", file, at(doc, "roleRef"), f"{label} hands out cluster-admin.", key=label))
    if kind == "Secret" and (doc.get("data") or doc.get("stringData")) and not re.search(r"\{\{", file.text):
        out.append(hit("infra.secret-literal", file, at(doc, "data") if doc.get("data") else at(doc, "stringData"), f"{label} is stored in the repository. Base64 is not encryption.", conf=MEDIUM, key=label, code="data: ***"))
    pod = _pod(doc)
    if not pod:
        return out
    for key in ("hostNetwork", "hostPID", "hostIPC"):
        if yes(pod.get(key)):
            out.append(hit("k8s.host-access", file, at(pod, key), f"{label} sets {key}.", key=f"{label}/{key}"))
    for volume in items(pod.get("volumes")):
        host = volume.get("hostPath") if isinstance(volume, dict) else None
        if isinstance(host, dict):
            path = str(host.get("path", ""))
            rule = "k8s.docker-socket" if path.endswith(("docker.sock", "containerd.sock")) else "k8s.host-access"
            out.append(hit(rule, file, at(host), f"{label} mounts '{path}' from the host.", key=f"{label}{path}"))
    pod_security = pod.get("securityContext") if isinstance(pod.get("securityContext"), dict) else {}
    for box in (*items(pod.get("containers")), *items(pod.get("initContainers"))):
        if not isinstance(box, dict):
            continue
        name = f"{label}/{box.get('name', '?')}"
        sec = box.get("securityContext") if isinstance(box.get("securityContext"), dict) else {}
        if yes(sec.get("privileged")):
            out.append(hit("k8s.privileged", file, at(sec, "privileged"), f"Container {name} is privileged.", key=name))
        if not no(sec.get("allowPrivilegeEscalation")):
            out.append(hit("k8s.escalation", file, at(box), f"Container {name} doesn't set allowPrivilegeEscalation: false.", conf=MEDIUM, key=name))
        if not yes(sec.get("runAsNonRoot", pod_security.get("runAsNonRoot"))) and not str(sec.get("runAsUser", pod_security.get("runAsUser", "0"))).strip("0"):
            out.append(hit("docker.root", file, at(box), f"Container {name} may run as root.", conf=LOW, key=name))
        if not (isinstance(box.get("resources"), dict) and box["resources"].get("limits")):
            out.append(hit("k8s.no-limits", file, at(box), f"Container {name} has no limits.", conf=MEDIUM, key=name))
        for env in items(box.get("env")):
            if isinstance(env, dict) and SECRET_KEY.search(str(env.get("name", ""))) and env.get("value") and not REFERENCE.search(str(env["value"])):
                out.append(hit("infra.secret-literal", file, at(env, "value"), f"'{env['name']}' of {name} has its value in the file.", conf=MEDIUM, key=f"{name}/{env['name']}", code=f"{env['name']}: ***"))
    return out


def _pod(doc: dict[str, Any]) -> dict[str, Any] | None:
    spec: Any = doc.get("spec")
    for _ in range(4):
        if not isinstance(spec, dict):
            return None
        if isinstance(spec.get("containers"), list):
            return spec
        spec = (spec.get("template") or spec.get("jobTemplate") or {}).get("spec") if isinstance(spec.get("template") or spec.get("jobTemplate"), dict) else None
    return None
