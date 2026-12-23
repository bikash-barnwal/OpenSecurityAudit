"""Cloud access policies: who may do what, whether strangers are let in, and whether a small right grows into a big one."""

from __future__ import annotations

import json
import re
from collections.abc import Iterable
from fnmatch import fnmatchcase
from typing import Any

from ..core.models import Confidence, Raw
from ..discover.walk import File
from .common import hit, items

LOW, MEDIUM = Confidence.LOW, Confidence.MEDIUM
# Conditions that tie a caller to one account, organisation, network or resource. TLS or date conditions don't.
NARROWS = re.compile(r"^aws:(source(arn|account|orgid|orgpaths|owner|ip|vpc|vpce|vpcarn)|principal(orgid|orgpaths|arn|account)|userid|username)$|calleraccount|accesspointaccount|externalid|vpce?$|:(sub|repository|repository_id|job_workflow_ref|project_path)$", re.I)
OPEN_SERVICES = {"sqs": "queue", "sns": "topic", "kms": "encryption key", "ecr": "image registry", "secretsmanager": "secret", "lambda": "function", "es": "search domain", "events": "event bus", "glacier": "archive", "backup": "backup vault", "elasticfilesystem": "file system", "dynamodb": "table", "kinesis": "stream", "codeartifact": "package registry", "logs": "log group"}
TOKENS = {"token.actions.githubusercontent.com": ("GitHub", "repository"), "gitlab.com": ("GitLab", "project")}

# Facts about AWS: each of these lets the holder reach rights that nobody gave them. First the ones that work alone.
ALONE = {
    "iam:createpolicyversion": "write a new version of a policy that already applies to them", "iam:setdefaultpolicyversion": "switch a policy back to an older, wider version",
    "iam:attachuserpolicy": "attach the administrator policy to a user", "iam:attachgrouppolicy": "attach the administrator policy to a group", "iam:attachrolepolicy": "attach the administrator policy to a role",
    "iam:putuserpolicy": "write new rights straight into a user", "iam:putgrouppolicy": "write new rights straight into a group", "iam:putrolepolicy": "write new rights straight into a role",
    "iam:addusertogroup": "join the administrators' group", "iam:updateassumerolepolicy": "make a strong role trust them", "iam:createaccesskey": "make access keys for another user",
    "iam:createloginprofile": "set a console password for another user", "iam:updateloginprofile": "change another user's console password",
}
# With iam:PassRole, a new resource can be started that runs as a stronger role. Each row holds what is needed next to it.
WITH_ROLE: list[tuple[str, tuple[tuple[str, ...], ...]]] = [
    ("a Lambda function", (("lambda:createfunction",), ("lambda:invokefunction", "lambda:createeventsourcemapping", "lambda:addpermission", "lambda:createfunctionurlconfig"))),
    ("a server", (("ec2:runinstances", "ec2:requestspotinstances"),)), ("a CloudFormation stack", (("cloudformation:createstack", "cloudformation:createstackset"),)),
    ("a container task", (("ecs:registertaskdefinition",), ("ecs:runtask", "ecs:starttask", "ecs:createservice"))), ("a build", (("codebuild:createproject",), ("codebuild:startbuild", "codebuild:startbuildbatch"))),
    ("a Glue job", (("glue:createjob", "glue:updatejob"), ("glue:startjobrun", "glue:createtrigger"))), ("a Glue endpoint", (("glue:createdevendpoint", "glue:createsession"),)),
    ("a SageMaker job", (("sagemaker:createnotebookinstance", "sagemaker:createtrainingjob", "sagemaker:createprocessingjob"),)), ("a state machine", (("states:createstatemachine",), ("states:startexecution",))),
    ("a schedule", (("scheduler:createschedule",),)), ("an App Runner service", (("apprunner:createservice",),)), ("an AI agent runtime", (("bedrock-agentcore:createcodeinterpreter", "bedrock-agentcore:createagentruntime"),)),
]


def policy_hits(file: File, policy: Any, line: int, name: str) -> list[Raw]:
    """Checks one policy document, given as a dict, as JSON text or as Terraform `statement` blocks."""
    if isinstance(policy, str):
        try:
            policy = json.loads(policy)
        except (ValueError, RecursionError):
            return []
    statements = [s for s in (_statement(x) for x in _rows(policy)) if s]
    allowed = [s for s in statements if s["allow"]]
    out: list[Raw] = []
    for st in allowed:
        out += _strangers(file, st, line, name) if st["principal"] else _wide(file, st, line, name)
    if not any(r.rule == "infra.wide-iam" for r in out):
        out += _grows(file, [s for s in allowed if not s["principal"]], line, name, any(not s["allow"] for s in statements))
    return out


# ---- reading ----------------------------------------------------------------
def _rows(policy: Any) -> list[dict[str, Any]]:
    found = (policy.get("Statement") or policy.get("statement")) if isinstance(policy, dict) else None
    return [s for s in items(found) if isinstance(s, dict)]


def _statement(st: dict[str, Any]) -> dict[str, Any]:
    if "Effect" in st or "Action" in st or "NotAction" in st:
        raw = st.get("Principal") if "Principal" in st else {"AWS": "*"} if "NotPrincipal" in st else None
        principal = {"AWS": raw} if isinstance(raw, str) else raw if isinstance(raw, dict) else {}
        condition = [(str(key), _texts(values), str(test)) for test, keys in (st.get("Condition") or {}).items() if isinstance(keys, dict) for key, values in keys.items()] if isinstance(st.get("Condition"), dict) else []
        return {"allow": str(st.get("Effect", "Allow")) == "Allow", "actions": _texts(st.get("Action")), "not_actions": _texts(st.get("NotAction")), "resources": _texts(st.get("Resource")), "not_resources": _texts(st.get("NotResource")),
                "principal": {str(k): _texts(v) for k, v in principal.items()}, "condition": condition}
    if "actions" in st or "not_actions" in st:  # aws_iam_policy_document
        principal: dict[str, list[str]] = {}
        for block in (*items(st.get("principals")), *([{"type": "AWS", "identifiers": ["*"]}] if st.get("not_principals") else [])):
            if isinstance(block, dict):
                kind = "AWS" if block.get("type") == "*" else str(block.get("type"))
                principal.setdefault(kind, []).extend(_texts(block.get("identifiers")))
        condition = [(str(c.get("variable")), _texts(c.get("values")), str(c.get("test"))) for c in items(st.get("condition")) if isinstance(c, dict)]
        return {"allow": str(st.get("effect") or "Allow") == "Allow", "actions": _texts(st.get("actions")), "not_actions": _texts(st.get("not_actions")), "resources": _texts(st.get("resources")), "not_resources": _texts(st.get("not_resources")), "principal": principal, "condition": condition}
    return {}


def _texts(value: Any) -> list[str]:
    return [str(v) for v in items(value)]


def _anything(resources: Iterable[str]) -> bool:
    return any(re.fullmatch(r"\*|arn:aws[\w-]*:iam::(\*|\d{12}|[^:]*):(\*|(role|user|policy|group)/\*)", r) for r in resources)


# ---- judging ----------------------------------------------------------------
def _wide(file: File, st: dict[str, Any], line: int, name: str) -> list[Raw]:
    actions, everywhere = st["actions"], "*" in st["resources"] or not st["resources"] and not st["not_resources"]
    if "*" in actions and everywhere:
        return [hit("infra.wide-iam", file, line, f"{name} allows every action on every resource.", key=name)]
    if st["not_actions"] and everywhere:
        return [hit("infra.wide-iam", file, line, f"{name} allows everything except {', '.join(st['not_actions'][:3])}. New services of the provider are included from the day they start.", conf=MEDIUM, key=name)]
    whole = [a for a in actions if re.fullmatch(r"(iam|sts|s3|ec2|lambda|kms|secretsmanager|organizations|dynamodb|ssm):\*", a)]
    if whole and everywhere:
        return [hit("infra.wide-iam", file, line, f"{name} allows {', '.join(whole[:3])} on every resource.", conf=MEDIUM, key=name)]
    return []


def _strangers(file: File, st: dict[str, Any], line: int, name: str) -> list[Raw]:
    """A policy on the resource itself: a bucket, a queue, a role."""
    actions, condition = [a.lower() for a in st["actions"]], st["condition"]
    out: list[Raw] = []
    for issuer in st["principal"].get("Federated", []):
        for host, words in TOKENS.items():
            if issuer.endswith((host, f"oidc-provider/{host}")):
                out += _token(file, host, words, condition, line, name)
    narrowed = any(NARROWS.search(key) and "*" not in values for key, values, _ in condition)
    if "*" not in st["principal"].get("AWS", []) or narrowed:
        return out
    if any(a.startswith("sts:assumerole") for a in actions):
        return [*out, hit("infra.open-trust", file, line, f"{name} can be taken by anyone with an AWS account.", key=name)]
    service = next((a.partition(":")[0] for a in actions if ":" in a), "")
    if service == "s3" or "*" in actions and not service:
        change = any(re.match(r"s3:(\*|put|delete)|\*$", a) for a in actions)
        read = any(re.match(r"s3:(\*|get|list)|\*$", a) for a in actions)
        if change or read:
            out.append(hit("infra.public-bucket", file, line, f"{name} lets everyone {'read and change' if change and read else 'change' if change else 'read'} the stored files.", severity="critical" if change else None, key=name))
    elif service in OPEN_SERVICES:
        out.append(hit("infra.public-policy", file, line, f"{name} lets everyone use this {OPEN_SERVICES[service]} ({', '.join(st['actions'][:3])}).", key=name))
    return out


def _token(file: File, host: str, words: tuple[str, str], condition: list, line: int, name: str) -> list[Raw]:
    """Trust in a build service that everyone can use. Only the subject tells your project from a stranger's."""
    company, unit = words
    subjects = [v for key, values, _ in condition if key == f"{host}:sub" for v in values]
    others = any(key.startswith(f"{host}:") and NARROWS.search(key) and not key.endswith(":sub") and "*" not in values for key, values, _ in condition)
    if others:
        return []
    if not subjects:
        return [hit("infra.oidc-trust", file, line, f"{name} trusts {company}'s tokens and never checks the 'sub' value, so every {unit} on {company} fits.", key=name)]
    if any(re.match(r"\*|repo:\*|project_path:\*", s) for s in subjects):
        return [hit("infra.oidc-trust", file, line, f"{name} accepts every {unit}.", key=name)]
    if any(re.match(r"(repo|project_path):[\w.-]+/\*", s) for s in subjects):
        return [hit("infra.oidc-trust", file, line, f"{name} accepts every {unit} and branch of the organisation.", conf=MEDIUM, severity="medium", key=name)]
    if any(re.match(r"repo:[\w.-]+/[\w.-]+:(\*|pull_request)$", s) for s in subjects):
        return [hit("infra.oidc-trust", file, line, f"{name} accepts every branch and pull request of the repository, so code that nobody has reviewed yet can use this role.", conf=LOW, severity="low", key=name)]
    return []


def _grows(file: File, allowed: list[dict[str, Any]], line: int, name: str, denies: bool) -> list[Raw]:
    """Adds up the statements, because the parts of a dangerous mix are often spread over several."""
    free = [a.lower() for s in allowed if _anything(s["resources"]) and not s["condition"] for a in s["actions"]]
    some = free + [a.lower() for s in allowed for a in s["actions"]]

    def may(action: str, where: list[str]) -> bool:
        return any(fnmatchcase(action, given) for given in where)

    how = [f"{action}: {what}" for action, what in ALONE.items() if may(action, free)]
    if may("iam:passrole", free):
        how += [f"iam:passrole: start {what} that runs as a stronger role" for what, needs in WITH_ROLE if all(any(may(a, some) for a in group) for group in needs)]
    if not how:
        return []
    more = f" There are {len(how) - 2} more ways." if len(how) > 2 else ""
    doubt = " Another statement denies something, which may close this." if denies else ""
    return [hit("infra.iam-escalation", file, line, f"Whoever holds {name} can give themselves more rights. They can {_and([h.partition(': ')[2] for h in how[:2]])} ({', '.join(sorted({h.partition(':')[0] + ':' + h.split(':')[1] for h in how[:2]}))}).{more}{doubt}", conf=LOW if denies else MEDIUM, key=name)]


def _and(parts: list[str]) -> str:
    return ", or ".join(parts)
