"""Terraform files: AWS resources go to the shared AWS checks, Google and Azure are checked here."""

from __future__ import annotations

import re
from typing import Any

from ..core.models import Confidence, Raw
from ..discover.walk import File
from ..engines import hcl
from .aws import NOT_A_VALUE, SECRET_KEY, Resource, check
from .common import Context, hit, items, no
from .ports import EVERYONE, port_hits

MEDIUM = Confidence.MEDIUM
ENDS_OTHERWISE = re.compile(r"(_arn|_id|_name|_path|_version|_type|_length|http_tokens)$")


def scan(ctx: Context) -> list[Raw]:
    folders: dict[str, list[tuple[File, list[hcl.Block]]]] = {}
    for file in ctx.repo.files.values():
        if file.suffix != ".tf" or file.text is None or file.copied:
            continue
        try:
            blocks = hcl.parse(file.text)
        except (hcl.HclError, RecursionError) as exc:
            ctx.gaps.append(f"{file.path}: this Terraform file could not be read ({str(exc)[:80] or type(exc).__name__}).")
            continue
        folders.setdefault(file.path.rpartition("/")[0], []).append((file, blocks))
    out: list[Raw] = []
    for files in folders.values():  # a folder is one module, and its files share variables
        values = _values([b for _, blocks in files for b in blocks])
        found = [Resource(b.labels[0], f"{b.labels[0]}.{b.labels[1]}", _fill(b.body, values), file, b.line, lambda path, body=b.body: _line(body, path)) for file, blocks in files for b in blocks if b.kind in ("resource", "data") and len(b.labels) == 2]
        out += check(found)
        for res in found:
            out += [*_google(res), *_azure(res), *_bucket(res), *_literals(res)]
        for file, blocks in files:
            out += _defaults(file, blocks)
    return out


# ---- values -----------------------------------------------------------------
def _values(blocks: list[hcl.Block]) -> dict[str, Any]:
    out = {f"var.{b.labels[0]}": b.body["default"] for b in blocks if b.kind == "variable" and b.labels and b.body.get("default") is not None}
    return out | {f"local.{k}": v for b in blocks if b.kind == "locals" for k, v in b.body.items() if not isinstance(v, hcl.Unknown)}


def _fill(value: Any, values: dict[str, Any], depth: int = 0) -> Any:
    if depth > 30:
        return value
    if isinstance(value, hcl.Unknown):
        return values.get(str(value), value)
    if isinstance(value, hcl.Body):
        new = hcl.Body(value.line)
        new.lines = value.lines
        new.update({k: _fill(v, values, depth + 1) for k, v in value.items()})
        return new
    return [_fill(v, values, depth + 1) for v in value] if isinstance(value, list) else value


def _line(body: Any, path: str) -> int:
    line = 0
    for part in path.split("."):
        node = next((x for x in items(body) if isinstance(x, hcl.Body) and part in x), None)
        if node is None:
            break
        line, body = node.lines.get(part, line), node[part]
    return line


# ---- checks -----------------------------------------------------------------
def _literals(res: Resource) -> list[Raw]:
    return [_secret(res.file, res.where(key), key, res.name) for key, value in res.props.items() if _is_secret(key, value)]


def _defaults(file: File, blocks: list[hcl.Block]) -> list[Raw]:
    return [_secret(file, b.body.lines.get("default", b.line), b.labels[0], "the variables") for b in blocks if b.kind == "variable" and b.labels and _is_secret(b.labels[0], b.body.get("default"))]


def _is_secret(key: str, value: Any) -> bool:
    return isinstance(value, str) and not isinstance(value, hcl.Unknown) and len(value) > 3 and bool(SECRET_KEY.search(key)) and not ENDS_OTHERWISE.search(key) and not NOT_A_VALUE.search(value)


def _secret(file: File, line: int, key: str, name: str) -> Raw:
    return hit("infra.secret-literal", file, line, f"'{key}' of {name} has its value in the file.", conf=MEDIUM, key=f"{name}/{key}", code=f'{key} = "***"')


def _bucket(res: Resource) -> list[Raw]:
    if res.kind in ("aws_s3_bucket", "aws_s3_bucket_acl") and str(res.one("acl")).startswith("public-read"):
        return [hit("infra.public-bucket", res.file, res.where("acl"), f"{res.name} is public.", key=res.name)]
    if res.kind in ("aws_s3_bucket_public_access_block", "aws_s3_account_public_access_block") and any(no(res.one(k)) for k in ("block_public_acls", "block_public_policy", "restrict_public_buckets")):
        return [hit("infra.public-bucket", res.file, res.line, f"{res.name} switches the block on public access off.", conf=MEDIUM, severity="medium", key=res.name)]
    return []


def _google(res: Resource) -> list[Raw]:
    out: list[Raw] = []
    if res.kind == "google_compute_firewall" and any(x in EVERYONE for x in res.get("source_ranges")):
        for port in res.get("allow.ports"):
            start, _, end = str(port).partition("-")
            out += port_hits(res.file, res.where("source_ranges"), res.name, start, end or start)
    if res.kind in ("google_storage_bucket_iam_member", "google_storage_bucket_iam_binding", "google_project_iam_member") and {"allUsers", "allAuthenticatedUsers"} & {str(x) for k in ("member", "members") for x in res.get(k)}:
        out.append(hit("infra.public-bucket", res.file, res.line, f"{res.name} gives access to everyone.", key=res.name))
    if res.kind == "google_sql_database_instance" and "0.0.0.0/0" in res.get("settings.ip_configuration.authorized_networks.value"):
        out.append(hit("infra.public-db", res.file, res.where("settings.ip_configuration.authorized_networks"), f"{res.name} accepts every address.", key=res.name))
    return out


def _azure(res: Resource) -> list[Raw]:
    out: list[Raw] = []
    if res.kind == "azurerm_network_security_rule" and res.one("direction") == "Inbound" and res.one("access") == "Allow" and res.one("source_address_prefix") in ("*", "Internet", "0.0.0.0/0"):
        port = str(res.one("destination_port_range") or "")
        start, _, end = port.partition("-")
        out += port_hits(res.file, res.line, res.name, *(("0", "65535") if port == "*" else (start, end or start)))
    if res.kind == "azurerm_storage_container" and res.one("container_access_type") in ("blob", "container"):
        out.append(hit("infra.public-bucket", res.file, res.where("container_access_type"), f"{res.name} is public.", key=res.name))
    if res.kind == "azurerm_storage_account" and any(no(res.one(k)) for k in ("enable_https_traffic_only", "https_traffic_only_enabled")):
        out.append(hit("infra.no-encryption", res.file, res.line, f"{res.name} switches encryption off.", key=res.name))
    return out
