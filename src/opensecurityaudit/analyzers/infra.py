"""Containers, Kubernetes, Terraform, CloudFormation, nginx, Android and iOS: what the files declare."""

from __future__ import annotations

import re

import yaml

from ..core.models import Confidence, Raw
from ..discover.walk import File
from . import cdk, cloudformation, containers, terraform
from .common import Context, hit, line_at, load_yaml, search
from .policy import policy_hits

LOW, MEDIUM = Confidence.LOW, Confidence.MEDIUM


def scan(ctx: Context) -> list[Raw]:
    out = [*terraform.scan(ctx), *cdk.scan(ctx)]
    for file in ctx.repo.files.values():
        if file.text is None or file.copied:
            continue
        name = file.name.lower()
        if name == "dockerfile" or name.startswith("dockerfile.") or name.endswith((".dockerfile", "containerfile")):
            out += containers.dockerfile(file)
        elif file.suffix in (".yml", ".yaml"):
            out += _yaml(ctx, file)
        elif file.suffix in (".json", ".template") and re.search(r'"AWSTemplateFormatVersion"|"Statement"|"AWS::\w+::', file.text):
            out += _json(file)
        elif file.suffix in (".conf", ".nginx", ".vhost") or "nginx" in file.path.lower() and file.suffix in ("", ".j2", ".template"):
            out += _nginx(file)
        elif name == "androidmanifest.xml":
            out += _android(file)
        elif name == "info.plist" and re.search(r"NSAllowsArbitraryLoads</key>\s*<true", file.text):
            out.append(hit("mobile.cleartext", file, line_at(file.text, file.text.index("NSAllowsArbitraryLoads")), "App Transport Security is switched off for every address."))
    return out


# ---- YAML: Compose, Kubernetes, CloudFormation, Serverless ------------------------------
def _yaml(ctx: Context, file: File) -> list[Raw]:
    if ".github/" in file.path or file.name == ".gitlab-ci.yml":
        return []
    text = file.text
    if not cloudformation.is_serverless(file) and not re.search(r"^[ \t]*(services|kind|apiVersion|Resources)\s*:", text, re.M):
        return []
    if "{{" in text and "/templates/" in file.path:
        text = re.sub(r"^[ \t]*\{\{[^}]*\}\}\s*$", "", text, flags=re.M)  # Helm: drop control lines, keep line numbers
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
            out += containers.compose(file, doc["services"])
        elif "kind" in doc and "apiVersion" in doc:
            out += containers.kubernetes(file, doc)
        elif isinstance(doc.get("Resources"), dict):
            out += cloudformation.template(file, doc)
        elif cloudformation.is_serverless(file) and isinstance(doc.get("provider"), (dict, str)):
            out += cloudformation.serverless(file, doc)
    return out


def _json(file: File) -> list[Raw]:
    data = cloudformation.from_json(file)
    if isinstance(data.get("Resources"), dict):
        return cloudformation.template(file, data)
    line = next((n for n, row in enumerate(file.lines, 1) if '"Statement"' in row), 1)
    return policy_hits(file, data, line, file.name)


# ---- nginx and mobile -------------------------------------------------------
def _nginx(file: File) -> list[Raw]:
    if not re.search(r"\b(server|location|proxy_pass|upstream)\b", file.text):
        return []
    out: list[Raw] = []
    for number, m in search(file, r"^[ \t]*location\s+(?:\^~\s+)?(/[^\s{]*[^/\s{])\s*\{[^}]*?\balias\s+([^;]+/)\s*;", re.M):
        out.append(hit("proxy.alias-traversal", file, number, f"Location '{m.group(1)}' has no slash at its end and its alias has one, so '{m.group(1)}../' climbs out of the folder."))
    for number, _ in search(file, r"^[ \t]*proxy_set_header\s+Host\s+\$http_host", re.M):
        out.append(hit("proxy.host-trust", file, number, "The backend gets the Host header just as the visitor sent it.", conf=LOW))
    for number, _ in search(file, r"^[ \t]*(?:return\s+30\d|rewrite|add_header)\s+[^;]*\$(?:uri|document_uri)\b", re.M):
        out.append(hit("proxy.crlf", file, number, "$uri holds the decoded path, line breaks included.", conf=MEDIUM))
    for number, m in search(file, r"^[ \t]*ssl_protocols\s+([^;]*(?:SSLv3|TLSv1(?:\.1)?(?=[\s;]))[^;]*);", re.M):
        out.append(hit("proxy.weak-tls", file, number, f"ssl_protocols allows {' '.join(m.group(1).split())}."))
    for number, _ in search(file, r"^[ \t]*autoindex\s+on\s*;", re.M):
        out.append(hit("proxy.listing", file, number, "autoindex is on.", conf=MEDIUM))
    for number, _ in search(file, r"^[ \t]*proxy_cache\s+(?!off)\w+\s*;", re.M):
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
