"""Ports that should not face the internet."""

from __future__ import annotations

from typing import Any

from ..core.models import Raw
from ..discover.walk import File
from .common import hit

ADMIN_PORTS = {22: "SSH", 3389: "remote desktop", 3306: "MySQL", 5432: "PostgreSQL", 1433: "SQL Server", 27017: "MongoDB", 6379: "Redis", 9200: "Elasticsearch", 2375: "Docker", 5984: "CouchDB", 11211: "Memcached", 10250: "kubelet", 5601: "Kibana", 15672: "RabbitMQ"}
EVERYONE = ("0.0.0.0/0", "::/0")


def port_hits(file: File, line: int, name: str, start: Any, end: Any, protocol: Any = "tcp") -> list[Raw]:
    try:
        low, high = int(start), int(end if end is not None else start)
    except (TypeError, ValueError):
        low, high = -1, -1
    if str(protocol) in ("-1", "all"):
        low, high = 0, 65535
    if low == 0 and high >= 65535:
        return [hit("infra.open-port", file, line, f"'{name}' opens every port to the internet.", key=name)]
    reached = [f"{label} ({port})" for port, label in ADMIN_PORTS.items() if low <= port <= high]
    return [hit("infra.open-port", file, line, f"'{name}' opens {', '.join(reached[:4])} to the internet.", key=f"{name}:{low}")] if reached else []
