"""Containers, Kubernetes, Terraform, CloudFormation, nginx, Android and iOS: what the files declare."""

from __future__ import annotations

import json
import re
from typing import Any

import yaml

from ..core.models import Confidence, Raw
from ..discover.walk import File
from .common import Context, at, hit, items, line_at, load_yaml, no, search, yes

LOW, MEDIUM = Confidence.LOW, Confidence.MEDIUM
ADMIN_PORTS = {22: "SSH", 3389: "remote desktop", 3306: "MySQL", 5432: "PostgreSQL", 1433: "SQL Server", 27017: "MongoDB", 6379: "Redis", 9200: "Elasticsearch", 2375: "Docker", 5984: "CouchDB", 11211: "Memcached", 10250: "kubelet", 5601: "Kibana", 15672: "RabbitMQ"}
SECRET_KEY = re.compile(r"(passw(or)?d|secret|api_?key|access_?key|private_?key|token|credential)s?$", re.I)
REFERENCE = re.compile(r"^\s*$|\$|^!|\{\{|<|^(changeme|example|xxx+|\*+|true|false|none|null|\d{1,4})$|_FILE$|^/run/secrets", re.I)


def scan(ctx: Context) -> list[Raw]:
    out: list[Raw] = []
    for file in ctx.repo.files.values():
        if file.text is None or file.copied:
            continue
        name = file.name.lower()
        if name == "dockerfile" or name.startswith("dockerfile.") or name.endswith((".dockerfile", "containerfile")):
            out += _dockerfile(file)
        elif file.suffix in (".yml", ".yaml"):
            out += _yaml(ctx, file)
        elif file.suffix == ".tf":
            out += _terraform(ctx, file)
        elif file.suffix in (".json", ".template") and "AWSTemplateFormatVersion" in file.text or file.suffix == ".json" and '"Statement"' in file.text:
            out += _json_policy(ctx, file)
        elif file.suffix in (".conf", ".nginx", ".vhost") or "nginx" in file.path.lower() and file.suffix in ("", ".j2", ".template"):
            out += _nginx(file)
        elif name == "androidmanifest.xml":
            out += _android(file)
        elif name == "info.plist" and re.search(r"NSAllowsArbitraryLoads</key>\s*<true", file.text):
            out.append(hit("mobile.cleartext", file, line_at(file.text, file.text.index("NSAllowsArbitraryLoads")), "App Transport Security is switched off for every address."))
    return out


# ---- Dockerfile -------------------------------------------------------------
def _dockerfile(file: File) -> list[Raw]:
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


# ---- YAML: Compose, Kubernetes, CloudFormation ------------------------------
def _yaml(ctx: Context, file: File) -> list[Raw]:
    if ".github/" in file.path or file.name == ".gitlab-ci.yml":
        return []
    text = file.text
    if not re.search(r"^\s*(services|kind|apiVersion|Resources)\s*:", text, re.M):
        return []
    if "{{" in text and "/templates/" in file.path:
        text = re.sub(r"^\s*\{\{[^}]*\}\}\s*$", "", text, flags=re.M)  # Helm: drop control lines, keep line numbers
        text = re.sub(r"\{\{[^}]*\}\}", "x", text)
    try:
        docs = load_yaml(text)
    except (yaml.YAMLError, ValueError, RecursionError) as exc:
        ctx.gaps.append(f"{file.path}: this YAML file could not be read ({type(exc).__name__}).")
        return []
    out: list[Raw] = []
    for doc in docs:
        if not isinstance(doc, dict):
            continue
        if isinstance(doc.get("services"), dict):
            out += _compose(file, doc["services"])
        elif "kind" in doc and "apiVersion" in doc:
            out += _kubernetes(file, doc)
        elif isinstance(doc.get("Resources"), dict):
            out += _cloudformation(file, doc["Resources"])
    return out


def _compose(file: File, services: dict[str, Any]) -> list[Raw]:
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


def _kubernetes(file: File, doc: dict[str, Any]) -> list[Raw]:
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


# ---- Policies ---------------------------------------------------------------
def _statements(policy: Any) -> list[dict[str, Any]]:
    found = policy.get("Statement") if isinstance(policy, dict) else None
    return [s for s in items(found) if isinstance(s, dict)]


def policy_hits(file: File, policy: Any, line: int, name: str) -> list[Raw]:
    out: list[Raw] = []
    for st in _statements(policy):
        if str(st.get("Effect", "Allow")) != "Allow":
            continue
        actions, resources = [str(a) for a in items(st.get("Action"))], [str(r) for r in items(st.get("Resource"))]
        principal = json.dumps(st.get("Principal", ""), default=str)
        condition = json.dumps(st.get("Condition", {}), default=str)
        if "*" in actions and ("*" in resources or not resources):
            out.append(hit("infra.wide-iam", file, line, f"{name} allows every action on every resource.", key=name))
        elif any(re.fullmatch(r"(iam|sts|s3|ec2|lambda|kms|secretsmanager):\*", a) for a in actions) and "*" in resources:
            out.append(hit("infra.wide-iam", file, line, f"{name} allows {', '.join(actions[:3])} on every resource.", conf=MEDIUM, key=name))
        if '"*"' in principal and condition in ("{}", "null") and any(a.startswith(("s3:Get", "s3:*", "s3:List", "*")) for a in actions):
            out.append(hit("infra.public-bucket", file, line, f"{name} lets everyone read the stored files.", key=name))
        if "token.actions.githubusercontent.com" in principal:
            out += _oidc(file, condition, line, name)
    return out


def _oidc(file: File, condition: str, line: int, name: str) -> list[Raw]:
    sub = re.search(r"githubusercontent\.com:sub\"?\s*:\s*(\[[^\]]*\]|\"[^\"]*\")", condition)
    if not sub:
        return [hit("infra.oidc-trust", file, line, f"{name} trusts GitHub's tokens and never checks the 'sub' value, so every repository on GitHub fits.", key=name)]
    if re.search(r"\"(\*|repo:\*[^\"]*|repo:[\w.-]+/\*[^\"]*)\"", sub.group(1)):
        wide = "every repository" if re.search(r"\"(\*|repo:\*)", sub.group(1)) else "every repository and branch of the organisation"
        return [hit("infra.oidc-trust", file, line, f"{name} accepts {wide}.", conf=MEDIUM if "organisation" in wide else None, key=name)]
    return []


def _json_policy(ctx: Context, file: File) -> list[Raw]:
    try:
        data = json.loads(file.text)
    except (ValueError, RecursionError):
        return []
    if not isinstance(data, dict):
        return []
    if isinstance(data.get("Resources"), dict):
        return _cloudformation(file, data["Resources"])
    return policy_hits(file, data, _find(file, '"Statement"', 1), file.name)


def _cloudformation(file: File, resources: dict[str, Any]) -> list[Raw]:
    out: list[Raw] = []
    for name, res in resources.items():
        if not isinstance(res, dict):
            continue
        kind, props = str(res.get("Type", "")), res.get("Properties")
        if not isinstance(props, dict):
            continue
        line = at(res) if hasattr(res, "line") else _find(file, f'"{name}"', 1)
        for rule in items(props.get("SecurityGroupIngress")) + ([props] if kind == "AWS::EC2::SecurityGroupIngress" else []):
            if isinstance(rule, dict) and str(rule.get("CidrIp", rule.get("CidrIpv6", ""))) in ("0.0.0.0/0", "::/0"):
                out += _ports(file, line, name, rule.get("FromPort"), rule.get("ToPort"), rule.get("IpProtocol"))
        if kind == "AWS::S3::Bucket" and str(props.get("AccessControl", "")).startswith("PublicRead"):
            out.append(hit("infra.public-bucket", file, line, f"Bucket '{name}' is public.", key=name))
        if kind.startswith("AWS::RDS::DB") and yes(props.get("PubliclyAccessible")):
            out.append(hit("infra.public-db", file, line, f"Database '{name}' gets a public address.", key=name))
        for key in ("PolicyDocument", "AssumeRolePolicyDocument"):
            out += policy_hits(file, props.get(key), line, name)
        for policy in items(props.get("Policies")):
            if isinstance(policy, dict):
                out += policy_hits(file, policy.get("PolicyDocument"), line, name)
    return out


def _ports(file: File, line: int, name: str, start: Any, end: Any, protocol: Any = "tcp") -> list[Raw]:
    try:
        low, high = int(start), int(end if end is not None else start)
    except (TypeError, ValueError):
        low, high = (0, 65535) if str(protocol) in ("-1", "all") else (-1, -1)
    if str(protocol) in ("-1", "all"):
        low, high = 0, 65535
    if low == 0 and high >= 65535:
        return [hit("infra.open-port", file, line, f"'{name}' opens every port to the internet.", key=name)]
    reached = [f"{label} ({port})" for port, label in ADMIN_PORTS.items() if low <= port <= high]
    return [hit("infra.open-port", file, line, f"'{name}' opens {', '.join(reached[:4])} to the internet.", key=f"{name}:{low}")] if reached else []


# ---- Terraform --------------------------------------------------------------
def _terraform(ctx: Context, file: File) -> list[Raw]:
    out: list[Raw] = []
    for m in re.finditer(r'^[ \t]*(resource|data)[ \t]+"([\w-]+)"[ \t]+"([\w-]+)"[ \t]*\{', file.text, re.M):
        kind, name = m.group(2), f"{m.group(2)}.{m.group(3)}"
        body, line = _braces(file.text, m.end() - 1), line_at(file.text, m.start())
        own = re.sub(r"#[^\n]*|//[^\n]*", "", body)

        def where(text: str, body: str = body, line: int = line) -> int:
            spot = body.find(text)
            return line + body[:spot].count("\n") if spot >= 0 else line

        if kind in ("aws_security_group", "aws_security_group_rule", "aws_vpc_security_group_ingress_rule", "aws_default_security_group"):
            blocks = [own] if kind != "aws_security_group" else [_braces(own, b.end() - 1) for b in re.finditer(r"\bingress\s*(?:=\s*\[?\s*)?\{", own)]
            for block in blocks:
                if kind == "aws_security_group_rule" and re.search(r'type\s*=\s*"egress"', block):
                    continue
                if re.search(r'"(0\.0\.0\.0/0|::/0)"', block):
                    start, end, proto = (_attr(block, k) for k in ("from_port", "to_port", "protocol" if "ip_protocol" not in block else "ip_protocol"))
                    out += _ports(file, where("0.0.0.0/0"), name, start, end, proto)
        elif kind == "google_compute_firewall" and '"0.0.0.0/0"' in own:
            for port in re.findall(r'"(\d+)(?:-(\d+))?"', "".join(re.findall(r"ports\s*=\s*\[[^\]]*\]", own))):
                out += _ports(file, where("0.0.0.0/0"), name, port[0], port[1] or port[0])
        elif kind == "azurerm_network_security_rule" and re.search(r'direction\s*=\s*"Inbound"', own) and re.search(r'source_address_prefix\s*=\s*"(\*|Internet|0\.0\.0\.0/0)"', own) and re.search(r'access\s*=\s*"Allow"', own):
            port = _attr(own, "destination_port_range") or ""
            out += _ports(file, line, name, *(("0", "65535") if port == "*" else (port.partition("-")[0], port.partition("-")[2] or port)))
        if kind in ("aws_s3_bucket", "aws_s3_bucket_acl") and re.search(r'acl\s*=\s*"public-read', own):
            out.append(hit("infra.public-bucket", file, where("public-read"), f"{name} is public.", key=name))
        if kind == "aws_s3_bucket_public_access_block" and re.search(r"block_public_(acls|policy)\s*=\s*false", own):
            out.append(hit("infra.public-bucket", file, line, f"{name} switches the block on public access off.", conf=MEDIUM, key=name))
        if kind in ("google_storage_bucket_iam_member", "google_storage_bucket_iam_binding", "google_project_iam_member", "google_cloud_run_service_iam_member") and re.search(r'"(allUsers|allAuthenticatedUsers)"', own) and "run_service" not in kind:
            out.append(hit("infra.public-bucket", file, line, f"{name} gives access to everyone.", key=name))
        if kind == "azurerm_storage_container" and re.search(r'container_access_type\s*=\s*"(blob|container)"', own):
            out.append(hit("infra.public-bucket", file, line, f"{name} is public.", key=name))
        if kind.startswith(("aws_db_instance", "aws_rds_cluster_instance", "aws_redshift")) and re.search(r"publicly_accessible\s*=\s*true", own):
            out.append(hit("infra.public-db", file, where("publicly_accessible"), f"{name} gets a public address.", key=name))
        if kind == "google_sql_database_instance" and re.search(r'value\s*=\s*"0\.0\.0\.0/0"', own):
            out.append(hit("infra.public-db", file, where("0.0.0.0/0"), f"{name} accepts every address.", key=name))
        if re.search(r"\b(storage_encrypted|encrypted|encryption_at_rest_enabled|enable_https_traffic_only)\s*=\s*false", own):
            out.append(hit("infra.no-encryption", file, where("= false"), f"{name} switches encryption off.", key=name))
        if kind in ("aws_instance", "aws_launch_template") and re.search(r'http_tokens\s*=\s*"optional"', own):
            out.append(hit("infra.metadata-v1", file, where("http_tokens"), f"{name} still answers the old metadata protocol.", key=name))
        if kind in ("aws_iam_policy", "aws_iam_role_policy", "aws_iam_role", "aws_s3_bucket_policy", "aws_iam_user_policy", "aws_iam_group_policy"):
            out += policy_hits(file, _hcl_policy(own), line, name)
        if kind == "aws_iam_policy_document":
            out += policy_hits(file, _hcl_document(own), line, name)
        if kind in ("aws_iam_role_policy_attachment", "aws_iam_user_policy_attachment") and "AdministratorAccess" in own:
            out.append(hit("infra.wide-iam", file, line, f"{name} attaches AdministratorAccess.", key=name))
        for key, value in re.findall(r'^\s*(\w*(?:password|secret|token|api_key|private_key)\w*)\s*=\s*"([^"$]{4,})"', own, re.M):
            if not REFERENCE.search(value) and not re.search(r"(_arn|_id|_name|_path|_version|_type|_length)$|^http_tokens$", key):
                out.append(hit("infra.secret-literal", file, where(key), f"'{key}' of {name} has its value in the file.", conf=MEDIUM, key=f"{name}/{key}", code=f'{key} = "***"'))
    return out


def _attr(text: str, key: str) -> str | None:
    m = re.search(rf'\b{key}\s*=\s*"?([\w*.-]+)"?', text)
    return m.group(1) if m else None


def _braces(text: str, start: int) -> str:
    depth = 0
    for i in range(start, min(len(text), start + 60_000)):
        if text[i] == "{":
            depth += 1
        elif text[i] == "}":
            depth -= 1
            if depth == 0:
                return text[start : i + 1]
    return text[start : start + 60_000]


def _hcl_policy(body: str) -> Any:
    """jsonencode({...}) or a <<EOF block, read as JSON."""
    doc = re.search(r"<<-?\"?(\w+)\"?\n([\s\S]*?)\n\s*\1", body)
    if doc:
        try:
            return json.loads(doc.group(2))
        except ValueError:
            return {}
    start = body.find("jsonencode(")
    if start < 0:
        return {}
    text = _braces(body, body.find("{", start))
    text = re.sub(r'"([\w:.-]+)"\s*=(?!=)', r'"\1":', text)
    text = re.sub(r"(?m)(^\s*|[{,]\s*)([A-Za-z_]\w*)\s*=(?!=)", r'\1"\2":', text)
    text = re.sub(r'(:\s*|\[\s*|,\s*)((?:aws|var|local|data|module|google|azurerm)[\w.\[\]"*-]*)', r'\1"ref"', text)
    text = re.sub(r'(["\]}\d]|true|false)\s*\n(\s*["{\[])', r"\1,\n\2", text)
    text = re.sub(r",\s*([}\]])", r"\1", text)
    try:
        return json.loads(text)
    except ValueError:
        return {}


def _hcl_document(body: str) -> dict[str, Any]:
    out = []
    for m in re.finditer(r"\bstatement\s*\{", body):
        block = _braces(body, m.end() - 1)
        lists = {k: re.findall(r'"([^"]*)"', v) for k, v in re.findall(r"\b(actions|resources|identifiers)\s*=\s*\[([^\]]*)\]", block)}
        conditions = {}
        for c in re.finditer(r"\bcondition\s*\{", block):
            part = _braces(block, c.end() - 1)
            conditions[_attr_text(part, "variable")] = re.findall(r'"([^"]*)"', "".join(re.findall(r"values\s*=\s*\[([^\]]*)\]", part)))
        out.append({"Effect": _attr(block, "effect") or "Allow", "Action": lists.get("actions", []), "Resource": lists.get("resources", []), "Principal": lists.get("identifiers", ""), "Condition": conditions})
    return {"Statement": out}


def _attr_text(text: str, key: str) -> str:
    m = re.search(rf'\b{key}\s*=\s*"([^"]*)"', text)
    return m.group(1) if m else ""


# ---- nginx and mobile -------------------------------------------------------
def _nginx(file: File) -> list[Raw]:
    if not re.search(r"\b(server|location|proxy_pass|upstream)\b", file.text):
        return []
    out: list[Raw] = []
    for number, m in search(file, r"^\s*location\s+(?:\^~\s+)?(/[^\s{]*[^/\s{])\s*\{[^}]*?\balias\s+([^;]+/)\s*;", re.M):
        out.append(hit("proxy.alias-traversal", file, number, f"Location '{m.group(1)}' has no slash at its end and its alias has one, so '{m.group(1)}../' climbs out of the folder."))
    for number, _ in search(file, r"^\s*proxy_set_header\s+Host\s+\$http_host", re.M):
        out.append(hit("proxy.host-trust", file, number, "The backend gets the Host header just as the visitor sent it.", conf=LOW))
    for number, _ in search(file, r"^\s*(?:return\s+30\d|rewrite|add_header)\s+[^;]*\$(?:uri|document_uri)\b", re.M):
        out.append(hit("proxy.crlf", file, number, "$uri holds the decoded path, line breaks included.", conf=MEDIUM))
    for number, m in search(file, r"^\s*ssl_protocols\s+([^;]*(?:SSLv3|TLSv1(?:\.1)?(?=[\s;]))[^;]*);", re.M):
        out.append(hit("proxy.weak-tls", file, number, f"ssl_protocols allows {' '.join(m.group(1).split())}."))
    for number, _ in search(file, r"^\s*autoindex\s+on\s*;", re.M):
        out.append(hit("proxy.listing", file, number, "autoindex is on.", conf=MEDIUM))
    for number, _ in search(file, r"^\s*proxy_cache\s+(?!off)\w+\s*;", re.M):
        if not re.search(r"proxy_(?:no_cache|cache_bypass|cache_key)[^;]*\$(?:cookie|http_authorization|http_cookie)", file.text):
            out.append(hit("proxy.cache-auth", file, number, "The cache is on, and neither the key nor a bypass looks at the login cookie or the Authorization header.", conf=LOW))
    return out


def _android(file: File) -> list[Raw]:
    out: list[Raw] = []
    for rule, pattern, words in (("mobile.debuggable", r'android:debuggable="true"', "The app is marked as debuggable."), ("mobile.cleartext", r'android:usesCleartextTraffic="true"', "The app may use plain HTTP.")):
        out += [hit(rule, file, n, words) for n, _ in search(file, pattern)]
    for number, m in search(file, r'<(activity|service|receiver|provider)\b[^>]*android:exported="true"[^>]*>', re.S):
        if "android:permission" not in m.group(0) and "android.intent.action.MAIN" not in file.text[m.end() : m.end() + 400]:
            name = re.search(r'android:name="([^"]+)"', m.group(0))
            out.append(hit("mobile.exported", file, number, f"The {m.group(1)} '{name.group(1) if name else '?'}' is open to every app and asks for no permission.", conf=MEDIUM, key=name.group(1) if name else ""))
    return out
