"""Hosted databases, AI features and business logic."""

from __future__ import annotations

import re

from ..core.models import Confidence, Raw
from ..discover.walk import File
from .common import Context, hit, line_at, search

LOW, MEDIUM, HIGH = Confidence.LOW, Confidence.MEDIUM, Confidence.HIGH
JS = (".js", ".jsx", ".mjs", ".cjs", ".ts", ".tsx", ".vue", ".svelte")


def scan(ctx: Context) -> list[Raw]:
    return [*_supabase(ctx), *_firebase(ctx), *_ai(ctx), *_logic(ctx), *_data_files(ctx), *_mcp_server(ctx)]


# ---- Supabase and Firebase --------------------------------------------------
def _supabase(ctx: Context) -> list[Raw]:
    """Migrations run in order, so a table counts as protected if any file turns row level security on."""
    out: list[Raw] = []
    sql = sorted((f for f in ctx.repo.files.values() if f.suffix == ".sql" and f.text and not f.copied and not f.test), key=lambda f: f.path)
    is_supabase = any("supabase" in f.path.lower() or re.search(r"auth\.uid\(\)|service_role|\banon\b", f.text) for f in sql) or "@supabase/supabase-js" in ctx.packages or "supabase" in ctx.packages
    if not is_supabase or not sql:
        return out
    everything = "\n".join(f.text for f in sql)
    protected = {n.lower() for n in re.findall(r"alter\s+table\s+(?:if\s+exists\s+)?(?:only\s+)?(?:public\.|\"public\"\.)?\"?(\w+)\"?\s+enable\s+row\s+level\s+security", everything, re.I)}
    for file in sql:
        for number, m in search(file, r"^\s*create\s+table\s+(?:if\s+not\s+exists\s+)?(?:(\w+|\"\w+\")\.)?\"?(\w+)\"?", re.I | re.M):
            schema = (m.group(1) or "public").strip('"').lower()
            if schema == "public" and m.group(2).lower() not in protected:
                out.append(hit("baas.no-rls", file, number, f"Table '{m.group(2)}' is created in the public schema and no migration turns row level security on.", key=m.group(2)))
        for number, m in search(file, r"create\s+policy\s+(\"[^\"]*\"|\w+)\s+on\s+([\w.\"]+)([^;]*);", re.I):
            rule = m.group(3)
            if re.search(r"(?:using|with\s+check)\s*\(\s*(?:true|1\s*=\s*1)\s*\)", rule, re.I) and not re.search(r"to\s+(?:service_role|postgres)", rule, re.I):
                read_only = re.search(r"for\s+select", rule, re.I)
                out.append(hit("baas.open-policy", file, number, f"The policy {m.group(1)} on {m.group(2)} is always true" + (", for reading only. That is right for public data." if read_only else "."), conf=LOW if read_only else HIGH, severity="low" if read_only else None, key=m.group(1)))
        for number, m in search(file, r"create\s+(?:or\s+replace\s+)?function\s+([\w.\"]+)[\s\S]{0,1500}?security\s+definer([\s\S]{0,300})", re.I):
            if not re.search(r"set\s+search_path", m.group(0), re.I):
                out.append(hit("baas.definer-function", file, number, f"Function {m.group(1)} is SECURITY DEFINER and doesn't fix its search_path.", conf=MEDIUM, key=m.group(1)))
    for file in ctx.repo.own(*JS):
        if re.search(r"^\s*['\"]use client['\"]|(^|/)(components|pages(?!/api)|views|src/App)", file.text[:300] + "\n" + file.path) or file.suffix in (".vue", ".svelte"):
            for number, _ in search(file, r"SERVICE_ROLE|service_role"):
                out.append(hit("client.public-secret", file, number, "The service role key skips every row policy, and this file runs in the browser.", conf=MEDIUM, severity="critical", key="service_role"))
                break
    return out


def _firebase(ctx: Context) -> list[Raw]:
    out: list[Raw] = []
    for file in ctx.repo.files.values():
        if file.text is None or file.test:
            continue
        if file.suffix == ".rules":
            for number, m in search(file, r"allow\s+([\w,\s]+?)\s*(?::\s*if\s+true)?\s*;"):
                verbs = re.sub(r"\s+", "", m.group(1))
                writes = re.search(r"write|create|update|delete", verbs)
                out.append(hit("baas.firebase-open", file, number, f"'{verbs}' is allowed for everyone.", severity=None if writes else "medium", conf=HIGH if writes else MEDIUM, key=str(number)))
            for number, _ in search(file, r"allow\s+[^:;]*(?:write|read)[^:;]*:\s*if\s+request\.auth\s*!=\s*null\s*;"):
                out.append(hit("authz.object-owner", file, number, "Any logged-in user passes this rule. It doesn't compare the owner.", conf=MEDIUM))
            for number, _ in search(file, r"request\.time\s*<\s*timestamp\.date\("):
                out.append(hit("baas.firebase-open", file, number, "This is the test-mode rule: open to everyone until a date.", conf=HIGH))
        elif file.name.endswith("database.rules.json"):
            for number, m in search(file, r"\"\.(read|write)\"\s*:\s*(?:true|\"true\")"):
                out.append(hit("baas.firebase-open", file, number, f"'.{m.group(1)}' is allowed for everyone.", key=m.group(1) + str(number)))
    return out


# ---- AI ---------------------------------------------------------------------
def _ai(ctx: Context) -> list[Raw]:
    out: list[Raw] = []
    if not ctx.inventory.ai:
        return out
    for file in ctx.repo.own(".py", *JS):
        text = file.text
        model_call = re.search(r"chat\.completions\.create|messages\.create|generate_content|generateText|\.invoke\(|responses\.create", text)
        if file.suffix == ".py":
            out += _py_ai(file)
        for number, m in search(file, r"(?:similarity_search(?:_with_score)?|max_marginal_relevance_search|vectorStore\.(?:similaritySearch|asRetriever)|index\.query|collection\.query|as_retriever)\s*\("):
            call = "\n".join(file.lines[number - 1 : number + 10])
            call = call[: call.find(";") if ";" in call else len(call)]
            if not re.search(r"filter|where|namespace|tenant|partition|user_?id|org", call, re.I) and re.search(r"tenant|org(?:anization)?_?id|workspace|customer_?id|user_?id", text, re.I):
                out.append(hit("ai.vector-no-tenant", file, number, f"{m.group(0)}…) searches every document, and this file knows about tenants or users.", conf=LOW))
        if model_call and re.search(r"(?:name|description)\s*[:=][^\n]*(?:shell|bash|terminal|execute (?:sql|code|command)|run (?:sql|code|command)|delete file)", text, re.I):
            number = line_at(text, re.search(r"(?:name|description)\s*[:=][^\n]*(?:shell|bash|terminal|execute (?:sql|code|command)|run (?:sql|code|command)|delete file)", text, re.I).start())
            if not re.search(r"approv|confirm|human_in|interrupt|allow_?list|whitelist|permission", text, re.I):
                out.append(hit("ai.dangerous-tool", file, number, "The model is offered a tool that runs commands or code, and no approval step was seen in this file.", conf=MEDIUM))
        for number, _ in search(file, r"(?:chat\.completions|responses|completions)\.create\("):
            call = "\n".join(file.lines[number - 1 : number + 25])
            if not re.search(r"max_(?:completion_|output_)?tokens", call.split("\n)", 1)[0]):
                out.append(hit("ai.no-limit", file, number, "The call sets no output limit.", conf=LOW))
                break
    return out


def _py_ai(file: File) -> list[Raw]:
    """Follows names from a model call to a dangerous call inside one function's worth of lines."""
    out: list[Raw] = []
    text = file.text
    names: dict[str, int] = {}
    for number, row in enumerate(file.lines, 1):
        if re.match(r"\s*(?:async\s+)?def\s", row):
            names = {}
        if m := re.match(r"\s*(\w+)\s*(?::[^=]+)?=\s*(?:await\s+)?.*(?:chat\.completions\.create|messages\.create|generate_content|\.invoke|\.predict|responses\.create|llm\()", row):
            names[m.group(1)] = number
            continue
        if m := re.match(r"\s*(\w+)\s*=\s*(.+)", row):
            source = next((n for n in names if re.search(rf"\b{n}\b", m.group(2))), None)
            if source and not re.search(r"json\.loads|model_validate|parse_obj|int\(|float\(|bool\(|in\s+ALLOWED", m.group(2)):
                names[m.group(1)] = names[source]
        for name, start in names.items():
            if m := re.search(rf"\b(eval|exec|os\.system|subprocess\.\w+|cursor\.execute|\w+\.execute|db\.execute|session\.execute|text|Markup|mark_safe|render_template_string)\(\s*[^)]*\b{name}\b", row):
                out.append(hit("ai.output-to-sink", file, number, f"The model's answer from line {start} goes into {m.group(1)}() unchecked.", conf=MEDIUM, entry="Text in the model's input", key=m.group(1)))
    for number, m in search(file, r"['\"]role['\"]\s*:\s*['\"](?:system|developer)['\"]\s*,\s*['\"]content['\"]\s*:\s*(f['\"]{1,3}[^\n]*\{[^}\n]*(?:request|user_input|question|query|message|body|payload|prompt|input|topic)\w*[^}\n]*\}|[^\n,}]*(?:request\.|user_input|\.format\())"):
        out.append(hit("ai.input-in-system", file, number, "A value that looks like user input is formatted into the system prompt.", conf=LOW))
    del text
    return out


def _mcp_server(ctx: Context) -> list[Raw]:
    out: list[Raw] = []
    for file in ctx.repo.own(".py", *JS):
        if not re.search(r"FastMCP|McpServer|modelcontextprotocol", file.text):
            continue
        open_port = next(iter(search(file, r"host\s*[=:]\s*['\"]0\.0\.0\.0['\"]|transport\s*=\s*['\"](?:sse|streamable-http|http)['\"]|(?:SSE|StreamableHTTP)ServerTransport\(")), None)
        if open_port and not re.search(r"auth|bearer|token|verify|oauth", file.text, re.I):
            out.append(hit("auth.missing", file, open_port[0], "This AI tool server listens on the network and no login check was seen in the file.", conf=MEDIUM))
    return out


# ---- Business logic ---------------------------------------------------------
def _logic(ctx: Context) -> list[Raw]:
    out: list[Raw] = []
    for (path, line), body in ctx.bodies.items():
        file = ctx.repo.files.get(path)
        if file is None or file.test:
            continue
        clean = re.sub(r"//[^\n]*|#[^\n]*", "", body)
        for m in re.finditer(r"\b(?:unit_?)?(price|amount|total|discount|subtotal|cost)\b\s*[:=]\s*(?:Number\(|parseFloat\(|parseInt\(|float\(|Decimal\(|int\()?\s*(?:req(?:uest)?\.(?:body|query|json|form)|body|data|payload|input|dto)(?:\.|\[['\"]|\.get\(['\"])(\w*(?:price|amount|total|discount|cost)\w*)", clean, re.I):
            if re.search(r"charge|checkout|order|payment|invoice|purchase|stripe|razorpay|paypal|cart|refund", clean, re.I) and not re.search(r"refund|expense|transfer|donat|claim|quote|budget|loan", path + body[:300], re.I):
                out.append(hit("logic.client-price", file, line + clean[: m.start()].count("\n"), f"'{m.group(2)}' from the request is used as the {m.group(1).lower()} of an order or payment.", conf=LOW, entry=f"The field '{m.group(2)}' in the request"))
                break
        m = re.search(r"\bif\s*\(?[^\n]*\b(balance|stock|quantity|credits?|seats|inventory|remaining|available)\b[^\n]*(?:<|>|<=|>=)", clean, re.I)
        if m:
            rest = clean[m.end() :]
            write = re.search(rf"\b{m.group(1)}\b\s*(?:-=|\+=|[:=][^=\n]*\b{m.group(1)}\b\s*[-+])", rest, re.I)
            if write and not re.search(r"transaction|for[_ ]?update|with_for_update|select_for_update|\block\b|mutex|atomic|F\(|decrement|\$inc|serializable|version", clean, re.I):
                out.append(hit("logic.check-then-act", file, line + clean[: m.start()].count("\n"), f"'{m.group(1)}' is checked, then written back, with no lock or transaction in between.", conf=LOW))
        if re.search(r"payment_intent\.succeeded|checkout\.session\.completed|invoice\.paid|payment\.captured|charge\.succeeded", clean) and not re.search(r"event\.id|event\[['\"]id|idempot|processed|already|unique|upsert|status\s*[!=]==?|\.status", clean, re.I):
            out.append(hit("logic.replay", file, line, "The handler acts on a payment event and never looks at the event's id or the order's state.", conf=LOW))
    return out


# ---- Files that should not be here ------------------------------------------
DATA = [
    (r"\.tfstate(\.backup)?$", "Terraform state holds every value of the infrastructure, passwords included.", HIGH), (r"(^|/)(id_rsa|id_dsa|id_ecdsa|id_ed25519)$", "This is the usual name of a private SSH key.", MEDIUM),
    (r"\.(pfx|p12|jks|keystore|kdbx|ppk)$", "A key store is in the repository.", MEDIUM), (r"(^|/)[^/]*(dump|backup|prod|export)[^/]*\.(sql|sql\.gz|dump|bak)$|\.(rdb|mdb|bak)$", "This looks like a database dump.", LOW),
    (r"\.(sqlite3?|db)$", "A database file is in the repository.", LOW), (r"(^|/)(\.htpasswd|\.pgpass|\.netrc|\.git-credentials|credentials\.csv|service-?account[^/]*\.json|\.dockercfg)$", "Files with this name hold logins.", MEDIUM),
    (r"\.(har)$", "A recorded browser session usually holds cookies and tokens.", MEDIUM), (r"(^|/)(core|heapdump)[^/]*\.(hprof|heapsnapshot|dmp)$|\.(hprof|heapsnapshot|dmp)$", "A memory dump may hold passwords and customer data.", MEDIUM),
]


def _data_files(ctx: Context) -> list[Raw]:
    out: list[Raw] = []
    for file in ctx.repo.files.values():
        if file.test:
            continue
        for pattern, words, conf in DATA:
            if re.search(pattern, file.path, re.I) and file.size > 0:
                if file.suffix in (".sql",) and not re.search(r"insert\s+into|copy\s+\S+.*from\s+stdin", file.text or "", re.I):
                    continue
                out.append(hit("secret.data-file", file, 1, words, conf=conf, code=f"{file.name} ({file.size} bytes)"))
                break
    return out
