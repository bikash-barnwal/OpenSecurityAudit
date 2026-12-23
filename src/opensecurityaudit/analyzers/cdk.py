"""AWS CDK code in TypeScript, JavaScript and Python. Only settings that are written out as plain values are judged."""

from __future__ import annotations

import re

from ..core.models import Confidence, Raw
from ..discover.walk import File
from .common import Context, hit, line_at, search
from .policy import policy_hits
from .ports import port_hits

MEDIUM = Confidence.MEDIUM
ON, OFF = r"\s*[:=]\s*[Tt]rue\b", r"\s*[:=]\s*[Ff]alse\b"
SETTINGS = [
    ("infra.open-function", r"\bFunctionUrlAuthType\.NONE\b", "The function gets an address on the internet that asks for no login."),
    ("infra.public-bucket", rf"\b(?:publicReadAccess|public_read_access){ON}|\.(?:grantPublicAccess|grant_public_access)\(", "The bucket lets everyone read its files."),
    ("infra.public-db", rf"\b(?:publiclyAccessible|publicly_accessible){ON}", "The database gets a public address."),
    ("infra.no-encryption", rf"\b(?:storageEncrypted|storage_encrypted){OFF}", "Encryption of the stored data is switched off."),
    ("infra.guest-identity", rf"\b(?:allowUnauthenticatedIdentities|allow_unauthenticated_identities){ON}", "Visitors who never logged in get AWS credentials."),
    ("infra.wide-iam", r"(?:fromAwsManagedPolicyName|from_aws_managed_policy_name)\(\s*['\"](?:AdministratorAccess|IAMFullAccess|PowerUserAccess)['\"]", "A role gets one of the widest managed policies."),
    ("infra.metadata-v1", rf"\b(?:requireImdsv2|require_imdsv2){OFF}", "The server still answers the old metadata protocol."),
    ("infra.plain-http", r"\bViewerProtocolPolicy\.ALLOW_ALL\b", "The distribution accepts plain HTTP."),
]
OPENED = re.compile(r"\.(?:addIngressRule|add_ingress_rule)\(\s*(?:\w+\.)?Peer\.(?:anyIpv[46]|any_ipv[46])\(\)\s*,\s*(?:\w+\.)?Port\.(\w+)\(([^)]*)\)")
OPEN_TO_ALL = re.compile(r"\.(?:allowFromAnyIpv4|allow_from_any_ipv4)\(\s*(?:\w+\.)?Port\.(\w+)\(([^)]*)\)")


def is_cdk(file: File) -> bool:
    return file.suffix in (".ts", ".js", ".mjs", ".py") and file.text is not None and not file.copied and not file.test and bool(re.search(r"aws-cdk-lib|aws_cdk|@aws-cdk/", file.text))


def scan(ctx: Context) -> list[Raw]:
    out: list[Raw] = []
    for file in ctx.repo.files.values():
        if is_cdk(file):
            for rule, pattern, words in SETTINGS:
                out += [hit(rule, file, number, words, conf=MEDIUM) for number, _ in search(file, pattern)]
            out += [*_ports(file), *_statements(file)]
    return out


def _ports(file: File) -> list[Raw]:
    out: list[Raw] = []
    for pattern in (OPENED, OPEN_TO_ALL):
        for number, m in search(file, pattern.pattern):
            kind, numbers = m.group(1).lower().replace("_", ""), re.findall(r"\d+", m.group(2))
            if kind in ("alltraffic", "alltcp"):
                out += port_hits(file, number, "This rule", 0, 65535)
            elif numbers:
                out += port_hits(file, number, "This rule", numbers[0], numbers[-1])
    return out


def _statements(file: File) -> list[Raw]:
    out: list[Raw] = []
    for m in re.finditer(r"\bPolicyStatement\(", file.text or ""):
        inside = _inside(file.text or "", m.end())
        lists = {k: re.findall(r"['\"]([^'\"]+)['\"]", v) for k, v in re.findall(r"\b(actions|resources)\s*[:=]\s*\[([^\]]*)\]", inside)}
        everyone = bool(re.search(r"\b(?:AnyPrincipal|StarPrincipal)\(", inside))
        if not lists.get("actions") or re.search(r"Effect\.DENY", inside) or not everyone and not lists.get("resources"):
            continue
        limited = {"StringEquals": {"aws:SourceArn": "set in the code"}} if re.search(r"\bconditions\s*[:=]", inside) else {}
        policy = {"Statement": [{"Effect": "Allow", "Action": lists["actions"], "Resource": lists.get("resources", []), "Condition": limited, **({"Principal": "*"} if everyone else {})}]}
        number = line_at(file.text or "", m.start())
        out += policy_hits(file, policy, number, f"The statement in line {number}")
    return out


def _inside(text: str, start: int) -> str:
    depth = 1
    for i in range(start, min(len(text), start + 4000)):
        depth += (text[i] == "(") - (text[i] == ")")
        if depth == 0:
            return text[start:i]
    return text[start : start + 4000]
