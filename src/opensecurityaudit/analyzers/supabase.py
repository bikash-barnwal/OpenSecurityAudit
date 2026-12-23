"""Supabase: the public key is in every visitor's browser, so the row policies are the only lock on the data."""

from __future__ import annotations

import re

from ..core.models import Confidence, Raw
from ..discover.walk import File
from .common import Context, hit, search

LOW, MEDIUM, HIGH = Confidence.LOW, Confidence.MEDIUM, Confidence.HIGH
JS = (".js", ".jsx", ".mjs", ".cjs", ".ts", ".tsx", ".vue", ".svelte")
NAME = r"(?:public\.|\"public\"\.)?\"?(\w+)\"?"
PRIVATE = re.compile(r"\"?\b(e?mail\w*|phone\w*|address\w*|birth\w*|passw\w*|\w*token\w*|\w*secret\w*|api_key\w*|ssn|iban|card_\w+|salary|ip_address)\b\"?\s+(?:text|varchar|character|citext|jsonb?|date|inet|numeric|int)", re.I)


def scan(ctx: Context) -> list[Raw]:
    """Migrations run in order, so a table counts as protected if any file turns row level security on."""
    sql = sorted((f for f in ctx.repo.files.values() if f.suffix == ".sql" and f.text and not f.copied and not f.test), key=lambda f: f.path)
    is_supabase = any("supabase" in f.path.lower() or re.search(r"auth\.uid\(\)|service_role|\banon\b", f.text or "") for f in sql) or "@supabase/supabase-js" in ctx.packages or "supabase" in ctx.packages
    if not is_supabase or not sql:
        return []
    everything = "\n".join(f.text or "" for f in sql)
    protected = {n.lower() for n in re.findall(rf"alter\s+table\s+(?:if\s+exists\s+)?(?:only\s+)?{NAME}\s+enable\s+row\s+level\s+security", everything, re.I)}
    private = {m.group(1).lower(): sorted({c.lower() for c in PRIVATE.findall(m.group(2))}) for m in re.finditer(rf"create\s+table\s+(?:if\s+not\s+exists\s+)?{NAME}\s*\(([^;]*)", everything, re.I)}
    out: list[Raw] = []
    for file in sql:
        out += [*_tables(file, protected), *_policies(file, private), *_functions(file), *_views(file, everything)]
    return out + _browser(ctx)


def _tables(file: File, protected: set[str]) -> list[Raw]:
    out = []
    for number, m in search(file, r"^[ \t]*create\s+table\s+(?:if\s+not\s+exists\s+)?(?:(\w+|\"\w+\")\.)?\"?(\w+)\"?", re.I | re.M):
        schema = (m.group(1) or "public").strip('"').lower()
        if schema == "public" and m.group(2).lower() not in protected:
            out.append(hit("baas.no-rls", file, number, f"Table '{m.group(2)}' is created in the public schema and no migration turns row level security on.", key=m.group(2)))
    return out


def _policies(file: File, private: dict[str, list[str]]) -> list[Raw]:
    out = []
    for number, m in search(file, r"create\s+policy\s+(\"[^\"]*\"|\w+)\s+on\s+([\w.\"]+)([^;]*);", re.I):
        name, table, rule = m.group(1), m.group(2), m.group(3)
        if re.search(r"user_metadata|raw_user_meta_data", rule, re.I):
            out.append(hit("baas.user-metadata", file, number, f"The policy {name} on {table} trusts user_metadata. A user can change that data about themselves.", key=name))
        if not re.search(r"(?:using|with\s+check)\s*\(\s*(?:true|1\s*=\s*1)\s*\)", rule, re.I) or re.search(r"to\s+(?:service_role|postgres)", rule, re.I):
            continue
        what = re.search(r"for\s+(select|insert|update|delete)", rule, re.I)
        verb, members = what.group(1).lower() if what else "all", " who is logged in" if re.search(r"to\s+authenticated", rule, re.I) else ""
        columns = private.get(table.rpartition(".")[2].strip('"').lower(), [])
        if verb == "select" and not columns:
            out.append(hit("baas.open-policy", file, number, f"The policy {name} on {table} is always true, for reading only. That is right for public data.", conf=LOW, severity="low", key=name))
        elif verb == "select":
            out.append(hit("baas.open-policy", file, number, f"The policy {name} on {table} lets everyone{members} read every row, and the table has private columns: {', '.join(columns[:4])}.", conf=MEDIUM, key=name))
        else:
            words = {"insert": "add rows", "update": "change every row", "delete": "delete every row", "all": "read, change and delete every row"}[verb]
            out.append(hit("baas.open-policy", file, number, f"The policy {name} on {table} lets everyone{members} {words}.", conf=HIGH, severity="medium" if verb == "insert" else None, key=name))
    return out


def _functions(file: File) -> list[Raw]:
    return [hit("baas.definer-function", file, number, f"Function {m.group(1)} is SECURITY DEFINER and doesn't fix its search_path.", conf=MEDIUM, key=m.group(1))
            for number, m in search(file, r"create\s+(?:or\s+replace\s+)?function\s+([\w.\"]+)[\s\S]{0,1500}?security\s+definer([\s\S]{0,300})", re.I) if not re.search(r"set\s+search_path", m.group(0), re.I)]


def _views(file: File, everything: str) -> list[Raw]:
    out = []
    for number, m in search(file, rf"^[ \t]*create\s+(?:or\s+replace\s+)?view\s+{NAME}\s*(with\s*\([^)]*\))?\s*as\b", re.I | re.M):
        later = re.search(rf"alter\s+view\s+(?:if\s+exists\s+)?(?:public\.)?\"?{re.escape(m.group(1))}\"?\s+set\s*\(\s*security_invoker|revoke\s+[^;]*\bon\s+(?:public\.)?\"?{re.escape(m.group(1))}\"?\s+from\s+[^;]*anon", everything, re.I)
        if not re.search(r"security_invoker\s*(?:=\s*(?:true|on|1))?", m.group(2) or "", re.I) and not later:
            out.append(hit("baas.view-bypass", file, number, f"The view '{m.group(1)}' runs with its owner's rights, so the row policies of the tables behind it don't apply.", conf=MEDIUM, key=m.group(1)))
    return out


def _browser(ctx: Context) -> list[Raw]:
    out = []
    for file in ctx.repo.own(*JS):
        if re.search(r"^[ \t]*['\"]use client['\"]|(^|/)(components|pages(?!/api)|views|src/App)", file.text[:300] + "\n" + file.path) or file.suffix in (".vue", ".svelte"):
            for number, _ in search(file, r"SERVICE_ROLE|service_role"):
                out.append(hit("client.public-secret", file, number, "The service role key skips every row policy, and this file runs in the browser.", conf=MEDIUM, severity="critical", key="service_role"))
                break
    return out
