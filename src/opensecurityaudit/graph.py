"""Links findings into attack paths. A path is reported only when it runs from someone outside to a real effect, and every guess on the way is listed."""

from __future__ import annotations

from collections import deque

from .core.models import AttackPath, Confidence, Edge, Finding, Inventory, Node, Provenance, Severity, Validation

MAX_HOPS, MAX_PATHS = 5, 20
ENTRIES = {"internet": "Someone on the internet", "contributor": "Anyone who can open a pull request or issue", "reader": "Anyone who can read the repository", "supplier": "Whoever controls an outside package or action", "opener": "Hostile code that arrives in the repository"}
# What an attacker holds after using a weakness.
STATES = {
    "commands": ("Runs commands on the server", True), "database": ("Reads or changes the database", True), "internal": ("Sends requests from inside the network", False), "cloud": ("Holds cloud credentials", True), "host": ("Controls the host machine", True), "files": ("Reads or writes server files", True),
    "script": ("Runs script in another user's browser", False), "account": ("Acts as another user", True), "admin": ("Uses administrator functions", True), "pipeline": ("Runs code in the build pipeline", True), "developer": ("Runs code on a developer's machine", True), "money": ("Changes prices, balances or payments", True), "data": ("Reads or changes other people's records", True), "model": ("Steers the AI model", False), "service": ("Uses a paid or private service as you", True),
}
GIVES = {
    "inj.cmd": "commands", "inj.code": "commands", "inj.ssti": "commands", "inj.deser": "commands", "ai.dangerous-tool": "commands", "inj.sql": "database", "inj.nosql": "database", "inj.ssrf": "internal", "inj.path": "files", "file.zip-slip": "files", "file.tar-extract": "files", "inj.xxe": "files", "proxy.alias-traversal": "files", "secret.data-file": "data",
    "inj.xss": "script", "client.raw-html": "script", "auth.jwt-unverified": "account", "auth.fixed-key": "account", "auth.default-credentials": "account", "auth.reset-host": "account", "authz.client-role": "admin", "authz.admin-open": "admin", "auth.missing": "data", "auth.server-action": "data", "authz.object-owner": "data", "inj.massassign": "data",
    "baas.no-rls": "data", "baas.open-policy": "data", "baas.firebase-open": "data", "infra.public-bucket": "data", "infra.public-db": "database", "secret.database": "database", "secret.key": "service", "secret.private-key": "account", "secret.history": "service", "client.public-secret": "service", "ai.browser-key": "service",
    "ci.untrusted-checkout": "pipeline", "ci.injection": "pipeline", "ci.self-hosted": "pipeline", "ci.untrusted-artifact": "pipeline", "infra.oidc-trust": "cloud", "logic.client-price": "money", "logic.check-then-act": "money", "api.webhook-unsigned": "money", "dep.malicious": "developer", "dep.known-exploited": "commands",
    "ws.agent-hook": "developer", "ws.editor-task": "developer", "ws.git-hook": "developer", "ws.container-hook": "developer", "api.debug-on": "commands", "fail.open-auth": "account", "ai.output-to-sink": "commands", "ai.input-in-system": "model", "api.cors-any": "account", "client.csrf-off": "account", "mal.reverse-shell": "developer", "mal.exfil": "developer",
}
# A second weakness that becomes usable from a state, and what it adds.
NEXT = {
    "internal": {"infra.metadata-v1": "cloud"}, "commands": {"docker.root": "", "k8s.privileged": "host", "k8s.docker-socket": "host", "k8s.host-access": "host", "infra.metadata-v1": "cloud"}, "script": {"auth.cookie-httponly": "account", "client.token-storage": "account"}, "cloud": {"infra.wide-iam": "admin"},
    "database": {"auth.fast-hash": "account", "auth.plain-password": "account"}, "pipeline": {"ci.secret-dump": "cloud", "ci.wide-token": "admin", "infra.oidc-trust": "cloud"}, "files": {"infra.secret-literal": "service"}, "account": {"authz.admin-open": "admin"}, "model": {"ai.dangerous-tool": "commands", "ai.output-to-sink": "commands"},
}
FROM = {"ci.": "contributor", "secret.": "reader", "auth.fixed-key": "reader", "dep.malicious": "supplier", "dep.known": "internet", "ws.": "opener", "mal.": "opener", "infra.oidc-trust": "contributor"}


def _entry(rule: str) -> str:
    return next((who for prefix, who in FROM.items() if rule.startswith(prefix)), "internet")


def _gives(item: Finding) -> str | None:
    if item.rule == "ai.output-to-sink":  # it depends on where the text ends up
        kind = " ".join(s.rule for s in item.sources)
        return next((state for word, state in (("xss", "script"), ("sql", "database"), ("path", "files"), ("ssrf", "internal")) if word in kind), "commands")
    return GIVES.get(item.rule)


def build(items: list[Finding], inventory: Inventory) -> tuple[list[Node], list[Edge], list[AttackPath]]:
    nodes: dict[str, Node] = {f"entry:{k}": Node(id=f"entry:{k}", type="Entry", label=v) for k, v in ENTRIES.items()}
    nodes |= {f"state:{k}": Node(id=f"state:{k}", type="State", label=v[0]) for k, v in STATES.items()}
    edges: list[Edge] = []
    for route in inventory.routes[:400]:
        rid = f"route:{route.label}"
        nodes[rid] = Node(id=rid, type="Route", label=route.label, file=route.file, line=route.line)
        edges.append(Edge(source="entry:internet", target=rid, provenance=Provenance.ASSUMPTION, note=f"{route.label} can be reached from the internet"))
    for item in items:
        if item.severity is Severity.INFO:
            continue
        key = f"finding:{item.id}"
        gives = _gives(item)
        follows = {state: table[item.rule] for state, table in NEXT.items() if item.rule in table}
        if not gives and not follows:
            continue
        nodes[key] = Node(id=key, type="Finding", label=f"{item.id} {item.title}", file=item.file, line=item.line)
        proof = Provenance.STATIC if item.validation is Validation.STRONG else Provenance.RUNTIME if item.validation in (Validation.RUNTIME, Validation.FIXTURE) else Provenance.ASSUMPTION
        if gives and not (item.confidence is Confidence.LOW and item.rule != "auth.missing"):
            edges.append(_into(item, key, nodes))
            edges.append(Edge(source=key, target=f"state:{gives}", provenance=proof, note="" if proof is not Provenance.ASSUMPTION else f"{item.id} is real: {item.validation.value.lower()}"))
        for state, adds in follows.items():
            edges.append(Edge(source=f"state:{state}", target=key, provenance=Provenance.CONFIG, note=f"The affected parts run together with {item.file}"))
            if adds and adds != gives:
                edges.append(Edge(source=key, target=f"state:{adds}", provenance=Provenance.CONFIG, note=""))
    used = {e.source for e in edges} | {e.target for e in edges}
    return [n for n in nodes.values() if n.id in used], edges, _paths(nodes, edges, {f"finding:{i.id}": i for i in items})


def _into(item: Finding, key: str, nodes: dict[str, Node]) -> Edge:
    rid = f"route:{item.route}"
    if item.route and rid in nodes:
        return Edge(source=rid, target=key, provenance=Provenance.STATIC)
    who = _entry(item.rule)
    note = {"internet": f"The code at {item.file}:{item.line} can be reached from outside", "contributor": "Outsiders may open pull requests or issues", "reader": "Someone unwanted can read the repository or a copy", "supplier": "The package was installed", "opener": "Someone opens or runs this project"}[who]
    return Edge(source=f"entry:{who}", target=key, provenance=Provenance.ASSUMPTION, note=note)


def _paths(nodes: dict[str, Node], edges: list[Edge], items: dict[str, Finding]) -> list[AttackPath]:
    out_of: dict[str, list[Edge]] = {}
    for edge in edges:
        out_of.setdefault(edge.source, []).append(edge)
    found: list[list[Edge]] = []
    queue: deque[list[Edge]] = deque([e] for n in nodes if n.startswith("entry:") for e in out_of.get(n, []))
    steps = 0
    while queue and steps < 50_000:
        steps += 1
        path = queue.popleft()
        last = path[-1].target
        if last.startswith("state:") and STATES[last[6:]][1]:
            found.append(path)
        weak = sum(e.target.startswith("finding:") for e in path)
        if weak >= MAX_HOPS or len(path) > MAX_HOPS * 2 + 1:
            continue
        seen = {e.source for e in path} | {last}
        queue.extend([*path, e] for e in out_of.get(last, []) if e.target not in seen)
    return _choose(found, nodes, items)


def _choose(found: list[list[Edge]], nodes: dict[str, Node], items: dict[str, Finding]) -> list[AttackPath]:
    def used(path: list[Edge]) -> list[Finding]:
        return [items[e.target] for e in path if e.target in items]

    def score(path: list[Edge]) -> tuple:
        weak = used(path)
        guesses = sum(e.provenance is Provenance.ASSUMPTION for e in path)
        return (min(f.severity.rank for f in weak), guesses, -len(weak))

    best: dict[tuple, list[Edge]] = {}
    for path in sorted(found, key=score):
        weak = used(path)
        first = weak[0]
        if len(weak) == 1 and (first.confidence is not Confidence.HIGH or first.severity.rank > Severity.HIGH.rank):
            continue
        key = (*sorted({f.rule for f in weak}), path[-1].target)
        best.setdefault(key, path)
    chosen = sorted(best.values(), key=score)
    out = []
    for index, path in enumerate(chosen[:MAX_PATHS], 1):
        weak = used(path)
        first = path[0].source
        guesses = list(dict.fromkeys(e.note for e in path if e.provenance in (Provenance.ASSUMPTION, Provenance.CONFIG) and e.note))
        goal = STATES[path[-1].target[6:]][0]
        out.append(AttackPath(
            id=f"AP-{index:02d}", title=f"{ENTRIES[first[6:]]}: {goal[0].lower()}{goal[1:]} through {' and '.join(f.id for f in weak)}", nodes=[first, *(e.target for e in path)], edges=path, findings=[f.id for f in weak], entry=weak[0].entry_point, privilege=weak[0].prerequisites,
            impact=f"{goal}. {weak[-1].impact}", assumptions=guesses, demonstrated=all(e.provenance is Provenance.RUNTIME for e in path),
        ))
    return out
