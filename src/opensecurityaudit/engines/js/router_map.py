"""What is known about the routers of a project before the routes are read."""

from __future__ import annotations

from dataclasses import dataclass, field

from tree_sitter import Node

from .parse import Module

Key = tuple[str, int, str]  # file, start of the function that owns the router (0: the file), its name


@dataclass(slots=True)
class Use:
    at: int
    prefix: str
    name: str


@dataclass(slots=True)
class Mount:
    parent: Key
    at: int
    prefix: str
    checks: list[str]


@dataclass(slots=True)
class Entry:
    key: Key
    module: Module
    at: int
    line: int
    verb: str
    path: str
    items: list[Node]


@dataclass(slots=True)
class Map:
    uses: dict[Key, list[Use]] = field(default_factory=dict)
    entries: list[Entry] = field(default_factory=list)
    children: list[tuple[Mount, Module, Node]] = field(default_factory=list)
    above: dict[Key, list[Mount]] = field(default_factory=dict)
    unread: list[str] = field(default_factory=list)
