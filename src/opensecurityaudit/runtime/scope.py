"""The written permission for a live test. Without a complete and current one, no request is sent."""

from __future__ import annotations

import hashlib
import ipaddress
from datetime import UTC, datetime
from pathlib import Path
from typing import Annotated, Literal
from urllib.parse import urlsplit

import yaml
from pydantic import AfterValidator, Field, ValidationError, model_validator

from ..core.models import Strict
from ..core.text import line

METADATA = {"169.254.169.254", "169.254.170.2", "100.100.100.200", "168.63.129.16", "192.0.0.192", "fd00:ec2::254", "fd20:ce::254"}
NAT64 = [ipaddress.ip_network("64:ff9b::/96"), ipaddress.ip_network("64:ff9b:1::/48")]
PROBES = {"exposed-files": ["/.env", "/.git/HEAD", "/.git/config"], "error-page": ["/opensecurityaudit-no-such-page"]}


def _origin(value: str) -> str:
    parts = urlsplit(value)
    if parts.scheme not in ("http", "https") or not parts.hostname or parts.username or parts.password or parts.query or parts.fragment or parts.path not in ("", "/") or "*" in value:
        raise ValueError("give one plain origin such as https://staging.example.org, without a path, login or wildcard")
    return value.rstrip("/")


def _path(value: str) -> str:
    if not value.startswith("/") or "://" in value or ".." in value:
        raise ValueError("a path starts with / and has no ..")
    return value


Path_ = Annotated[str, AfterValidator(_path)]


class Limits(Strict):
    requests_per_second: float = Field(default=5, gt=0, le=20)
    total_requests: int = Field(default=200, ge=1, le=2000)
    seconds: int = Field(default=300, ge=5, le=3600)
    max_response_kb: int = Field(default=512, ge=1, le=4096)
    errors_in_a_row: int = Field(default=5, ge=1, le=20)


class Target(Strict):
    url: Annotated[str, AfterValidator(_origin)]
    addresses: list[str] = Field(min_length=1, max_length=16)

    @model_validator(mode="after")
    def _addresses(self) -> Target:
        for value in self.addresses:
            ipaddress.ip_address(value)
        return self


class Identity(Strict):
    header: Literal["Authorization", "Cookie", "X-API-Key"] = "Authorization"
    env: str = Field(pattern=r"^[A-Z][A-Z0-9_]{2,60}$")  # the name of an environment variable, never the token


class OwnedObject(Strict):
    path: Path_  # a real address of one record that belongs to `owner`
    owner: str
    marker: str = Field(default="", max_length=200)  # text that only this record contains


class Scope(Strict):
    version: Literal[1]
    authorized_by: str = Field(min_length=3, max_length=200)
    reference: str = Field(min_length=3, max_length=300)  # ticket, mail or contract that holds the permission
    valid_from: datetime
    valid_until: datetime
    environment: Literal["local", "staging", "production"]
    targets: list[Target] = Field(min_length=1, max_length=5)
    methods: list[Literal["GET", "HEAD", "OPTIONS"]] = Field(default_factory=lambda: ["GET", "HEAD", "OPTIONS"])
    paths: list[Path_] = Field(default_factory=lambda: ["/"], min_length=1, max_length=100)  # exactly these pages, nothing below them
    probes: list[Literal["exposed-files", "error-page"]] = Field(default_factory=list)  # fixed extra addresses, see PROBES
    excluded_paths: list[Path_] = Field(default_factory=list, max_length=200)
    limits: Limits = Field(default_factory=Limits)
    identities: dict[str, Identity] = Field(default_factory=dict, max_length=2)
    objects: list[OwnedObject] = Field(default_factory=list, max_length=50)

    @model_validator(mode="after")
    def _whole(self) -> Scope:
        start, end = (d if d.tzinfo else d.replace(tzinfo=UTC) for d in (self.valid_from, self.valid_until))
        if end <= start or (end - start).days > 31:
            raise ValueError("the permission must end after it starts and last 31 days at most")
        for item in self.objects:
            if item.owner not in self.identities:
                raise ValueError(f"object {item.path} names an owner that isn't in identities")
        return self

    def allowed(self) -> set[str]:
        """Every address that may be asked for. A GET can have effects too, so nothing is guessed."""
        return {*self.paths, *(o.path for o in self.objects), *(p for name in self.probes for p in PROBES[name])}

    def current(self) -> bool:
        now = datetime.now(UTC)
        return all((d if d.tzinfo else d.replace(tzinfo=UTC)) <= now if first else now < (d if d.tzinfo else d.replace(tzinfo=UTC)) for d, first in ((self.valid_from, True), (self.valid_until, False)))


def load(path: Path) -> tuple[Scope, str]:
    try:
        raw = path.read_bytes()
        if len(raw) > 200_000:
            raise ValueError("the file is too large")
        return Scope.model_validate(yaml.safe_load(raw)), hashlib.sha256(raw).hexdigest()
    except (OSError, yaml.YAMLError, ValidationError, ValueError) as exc:
        raise ValueError(f"The scope file can't be used: {line(str(exc), 500)}") from exc


def inner(value: str) -> ipaddress.IPv4Address | ipaddress.IPv6Address:
    """The address that a connection really ends at. IPv6 can carry an IPv4 address inside."""
    address = ipaddress.ip_address(value)
    if isinstance(address, ipaddress.IPv4Address):
        return address
    if any(address in net for net in NAT64):
        return ipaddress.IPv4Address(int(address) & 0xFFFFFFFF)
    return address.ipv4_mapped or address.sixtofour or (address.teredo[1] if address.teredo else None) or address


def refuse(scope: Scope, profile: str, allow_local: bool) -> str:
    """Why this test must not run, or an empty text."""
    if not scope.current():
        return "The permission in the scope file isn't valid today."
    if scope.environment == "production" and profile == "active-staging":
        return "active-staging uses two accounts and must never run against production."
    if profile == "active-staging" and (len(scope.identities) != 2 or not scope.objects):
        return "active-staging needs two identities and at least one object that belongs to one of them."
    for target in scope.targets:
        for value in target.addresses:
            address = inner(value)
            if address.is_link_local or address.is_multicast or address.is_unspecified or address.is_reserved and not address.is_loopback or str(address) in METADATA:
                return f"{value} is a metadata, link-local or special address. It is never tested."
            near = not address.is_global
            if near and not allow_local:
                return f"{value} is on this machine or a private network. If that is what you want, add --allow-local-target."
            if not near and scope.environment == "local":
                return f"{value} is a public address, but the scope file says the environment is local."
    return ""
