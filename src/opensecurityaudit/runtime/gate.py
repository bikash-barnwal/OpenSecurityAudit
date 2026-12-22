"""The only door to the network. Every request is checked against the scope file, sent to a fixed address and written down."""

from __future__ import annotations

import http.client
import ipaddress
import re
import socket
import ssl
import time
from dataclasses import dataclass, field
from pathlib import Path
from urllib.parse import unquote, urlsplit

from ..core.text import line
from .scope import Scope, Target


class Blocked(Exception):
    """The gate refused. Nothing was sent."""


class Stopped(Exception):
    """The whole live test ends here."""


@dataclass(slots=True)
class Reply:
    status: int
    headers: list[tuple[str, str]]
    body: bytes
    tls: str = ""
    cut: bool = False

    def get(self, name: str) -> str:
        return next((v for k, v in self.headers if k.lower() == name.lower()), "")

    def every(self, name: str) -> list[str]:
        return [v for k, v in self.headers if k.lower() == name.lower()]

    @property
    def text(self) -> str:
        return self.body.decode("utf-8", "replace")


@dataclass(slots=True)
class Gate:
    scope: Scope
    scan_id: str
    stop_file: Path
    log: list[dict] = field(default_factory=list)
    sent: int = 0
    failures: int = 0
    started: float = field(default_factory=time.monotonic)
    last: float = 0.0
    pinned: dict[str, str] = field(default_factory=dict)

    def pin(self) -> None:
        """Resolves each name once. Every answer has to be on the approved list, and later requests use that address and never ask again."""
        for target in self.scope.targets:
            parts = urlsplit(target.url)
            port = parts.port or (443 if parts.scheme == "https" else 80)
            try:
                found = {info[4][0].split("%")[0] for info in socket.getaddrinfo(parts.hostname, port, type=socket.SOCK_STREAM)}
            except OSError as exc:
                raise Stopped(f"{parts.hostname} has no address ({exc}).") from exc
            allowed = {str(ipaddress.ip_address(a)) for a in target.addresses}
            strange = {a for a in found if str(ipaddress.ip_address(a)) not in allowed}
            if strange:
                raise Stopped(f"{parts.hostname} also points to {', '.join(sorted(strange))}, which the scope file doesn't approve. Nothing was sent.")
            self.pinned[target.url] = sorted(found, key=lambda a: ":" in a)[0]

    def check(self, target: Target, method: str, path: str) -> str:
        if self.stop_file.exists():
            raise Stopped(f"The stop file {self.stop_file} exists.")
        if not self.scope.current():
            raise Stopped("The permission ended during the test.")
        limits = self.scope.limits
        if self.sent >= limits.total_requests:
            raise Stopped(f"The limit of {limits.total_requests} requests is reached.")
        if time.monotonic() - self.started > limits.seconds:
            raise Stopped(f"The limit of {limits.seconds} seconds is reached.")
        if self.failures >= limits.errors_in_a_row:
            raise Stopped(f"{self.failures} server errors in a row. The test stopped, so that it does no harm.")
        if target not in self.scope.targets or target.url not in self.pinned:
            raise Blocked("not a target in the scope file")
        if method not in self.scope.methods:
            raise Blocked(f"method {method} isn't in the scope file")
        plain = plain_path(path)
        if path not in self.scope.allowed():
            raise Blocked("this address isn't in the scope file")
        for shut in self.scope.excluded_paths:
            if plain == shut.rstrip("/") or plain.startswith(shut.rstrip("/") + "/") or plain.startswith(shut) and shut.endswith("*"):
                raise Blocked(f"the scope file excludes {shut}")
        return plain

    def send(self, target: Target, method: str, path: str, headers: dict[str, str] | None = None, who: str = "nobody") -> Reply:
        try:
            self.check(target, method, path)
        except (Blocked, Stopped) as exc:
            self.log.append({"method": method, "path": line(path, 200), "as": who, "decision": "blocked", "why": str(exc)})
            raise
        wait = self.last + 1 / self.scope.limits.requests_per_second - time.monotonic()
        if wait > 0:
            time.sleep(wait)
        self.last, self.sent = time.monotonic(), self.sent + 1
        try:
            reply = self._request(target, method, path, {"User-Agent": f"OpenSecurityAudit/1.0 (authorized test {self.scan_id})", "Accept": "*/*", "Connection": "close", **(headers or {})})
        except (OSError, http.client.HTTPException, ssl.SSLError) as exc:
            self.failures += 1
            self.log.append({"method": method, "path": line(path, 200), "as": who, "decision": "sent", "address": self.pinned[target.url], "result": f"failed: {type(exc).__name__}"})
            raise ConnectionError(f"{type(exc).__name__}: {line(str(exc), 160)}") from exc
        self.failures = self.failures + 1 if reply.status >= 500 else 0
        self.log.append({"method": method, "path": line(path, 200), "as": who, "decision": "sent", "address": self.pinned[target.url], "result": reply.status, "bytes": len(reply.body)})
        return reply  # a redirect is returned as it is and never followed

    def _request(self, target: Target, method: str, path: str, headers: dict[str, str]) -> Reply:
        parts = urlsplit(target.url)
        secure = parts.scheme == "https"
        address, port = self.pinned[target.url], parts.port or (443 if secure else 80)
        raw = socket.create_connection((address, port), timeout=10)
        tls = ""
        try:
            if raw.getpeername()[0].split("%")[0] != address:
                raise ConnectionError("connected to another address than the approved one")
            if secure:
                raw = ssl.create_default_context().wrap_socket(raw, server_hostname=parts.hostname)
                tls = raw.version() or ""
            link = http.client.HTTPConnection(parts.hostname, port, timeout=10)
            link.sock = raw
            link.request(method, path, headers=headers)
            answer = link.getresponse()
            top = self.scope.limits.max_response_kb * 1024
            body = answer.read(top + 1)
            return Reply(answer.status, answer.getheaders(), body[:top], tls, len(body) > top)
        finally:
            raw.close()


def plain_path(path: str) -> str:
    """The path as a server may read it. Tricks such as %2e%2e, double slashes and backslashes are refused, not cleaned up."""
    if not path.startswith("/") or path.startswith("//") or re.search(r"[\x00-\x20\x7f\\#]", path):
        raise Blocked("the path isn't a plain path on this server")
    only = path.split("?")[0]
    once = unquote(only)
    if unquote(once) != once or "\\" in once or "//" in once or any(part in (".", "..") for part in once.split("/")):
        raise Blocked("the path hides another path")
    return once.rstrip("/") or "/"
