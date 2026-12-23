"""Finding a route is only half of it. Every check that runs before the route has to be found as well."""

from __future__ import annotations

from conftest import put

HEAD = "import { Hono } from 'hono';\nimport { requireAuth } from './auth';\nimport { db } from './db';\n"


def guards(scan, repo) -> dict[str, bool]:
    return {r.label: bool(r.auth) for r in scan(repo)[0].inventory.routes}


def test_order_decides(repo, scan):
    put(repo, {"a.ts": HEAD + "const app = new Hono();\napp.get('/before', h);\napp.use('*', requireAuth);\napp.get('/after', h);\n"})
    assert guards(scan, repo) == {"GET /before": False, "GET /after": True}


def test_a_path_limits_the_check(repo, scan):
    put(repo, {"a.ts": HEAD + "const app = new Hono();\napp.use('/admin/*', requireAuth);\napp.get('/admin/users', h);\napp.get('/news', h);\n"})
    assert guards(scan, repo) == {"GET /admin/users": True, "GET /news": False}


def test_two_builders_with_the_same_variable(repo, scan):
    build = "export function {0}() {{\n  const router = new Hono();\n  {1}\n  router.get('/{0}', h);\n  return router;\n}}\n"
    put(repo, {"a.ts": HEAD + build.format("one", "router.use('*', requireAuth);") + build.format("two", "")})
    assert guards(scan, repo) == {"GET /one": True, "GET /two": False}


def test_unread_routes_are_reported(repo, scan):
    put(repo, {"a.ts": HEAD + "const app = new Hono();\nfor (const x of list) app.get(x.path, h);\napp.get('/plain', h);\n"})
    result, _ = scan(repo)
    row = next((r for r in result.coverage if r.name == "JavaScript routes"), None)
    assert row is not None and row.status.value == "Partial"
