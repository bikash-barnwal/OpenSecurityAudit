"""What the engine knows about Python libraries: sources, sinks, sanitisers."""

from __future__ import annotations

import re
from dataclasses import dataclass

from .values import ALL


@dataclass(frozen=True, slots=True)
class Sink:
    cls: str
    args: tuple[int | str, ...] = (0,)
    when: str = ""  # extra condition checked by the engine


REQUEST_TAINTED = frozenset(
    ["args", "form", "values", "json", "data", "files", "cookies", "headers", "GET", "POST", "FILES", "COOKIES", "META", "body", "query_params", "path_params", "query", "match_info", "rel_url", "query_string", "path", "full_path", "url", "path_info", "params", "forms", "get_json", "get_data", "post", "read", "text", "stream", "view_args", "query_arguments", "body_arguments", "arguments", "raw_post_data", "content", "uri", "media", "get_param", "get_param_as_list", "bounded_stream", "form_params", "base_url", "environ", "get_argument", "referrer", "referer"]
)
# The visitor can only point these at themselves, so they are not redirect / SSRF inputs.
REQUEST_SELF_URL = frozenset(["path", "full_path", "url", "path_info", "base_url", "uri", "rel_url", "referrer", "referer", "environ", "META", "headers"])
REQUEST_MODULES = (
    "flask.request", "bottle.request", "quart.request", "sanic.request", "flask.globals.request",
)
WEB_FRAMEWORKS = frozenset(["flask", "django", "rest_framework", "aiohttp", "falcon", "pyramid", "bottle", "tornado", "starlette", "sanic", "fastapi", "quart", "webob", "werkzeug", "cherrypy", "web", "connexion"])
REQUEST_PARAM_NAMES = frozenset({"request", "req"})
REQUEST_TYPES = re.compile(r"(^|\.)(Request|HttpRequest|WSGIRequest|WebSocket|HTTPConnection)$")
ROUTE_DECORATORS = frozenset(
    ["route", "get", "post", "put", "delete", "patch", "options", "head", "websocket", "api_route", "websocket_route", "view", "api_view", "expose"]
)
SAFE_ANNOTATIONS = frozenset(
    ["int", "float", "bool", "UUID", "Decimal", "date", "datetime", "complex", "PositiveInt", "NonNegativeInt", "UUID4", "Session", "AsyncSession"]
)

SELF_SOURCES = {  # method on self in a web handler class
    "get_argument", "get_arguments", "get_query_argument", "get_query_arguments",
    "get_body_argument", "get_body_arguments", "get_cookie",
}
HTTP_HANDLER_BASES = re.compile(r"(BaseHTTPRequestHandler|SimpleHTTPRequestHandler|CGIHTTPRequestHandler)$")
HTTP_HANDLER_ATTRS = frozenset({"path", "headers", "rfile", "requestline"})
GRAPHQL_BASES = re.compile(r"(Mutation|ObjectType|Query|InputObjectType)$")

SOURCE_CALLS = {
    "input": ("cli", "input()"),
    "raw_input": ("cli", "raw_input()"),
    "sys.stdin.read": ("cli", "stdin"),
    "sys.stdin.readline": ("cli", "stdin"),
    "os.getenv": ("cli", "environment variable"),
    "web.input": ("remote", "web.input()"),
    "cgi.FieldStorage": ("remote", "CGI form"),
    "starlette.requests.Request": ("remote", "request"),
}
SOURCE_REFS = {"sys.argv": ("cli", "command-line argument"), "os.environ": ("cli", "environment variable")}

HTTP_VERBS = ("get", "post", "put", "delete", "patch", "head", "options", "request")
SINKS: dict[str, Sink] = {
    # shell
    "os.system": Sink("cmd"), "os.popen": Sink("cmd"), "popen2.popen2": Sink("cmd"),
    "commands.getoutput": Sink("cmd"), "commands.getstatusoutput": Sink("cmd"),
    "subprocess.getoutput": Sink("cmd"), "subprocess.getstatusoutput": Sink("cmd"),
    "asyncio.create_subprocess_shell": Sink("cmd"), "pexpect.spawn": Sink("cmd"), "pexpect.run": Sink("cmd"),
    **{f"subprocess.{f}": Sink("cmd", (0, "args"), "shell") for f in ("run", "call", "Popen", "check_call", "check_output")},
    # code
    "eval": Sink("code"), "exec": Sink("code"), "compile": Sink("code", (0,), "exec-compile"),
    "builtins.eval": Sink("code"), "builtins.exec": Sink("code"),
    # deserialisation
    **{n: Sink("deser") for n in (
        "pickle.loads", "pickle.load", "pickle.Unpickler", "cPickle.loads", "cPickle.load", "_pickle.loads",
        "dill.loads", "dill.load", "cloudpickle.loads", "cloudpickle.load", "marshal.loads", "marshal.load",
        "jsonpickle.decode", "jsonpickle.loads", "yaml.unsafe_load", "yaml.unsafe_load_all", "yaml.full_load",
        "shelve.open", "joblib.load", "pandas.read_pickle")},
    "yaml.load": Sink("deser", (0, "stream"), "yaml"), "yaml.load_all": Sink("deser", (0, "stream"), "yaml"),
    # templates
    "flask.render_template_string": Sink("ssti", (0, "source")), "jinja2.Template": Sink("ssti"),
    "django.template.Template": Sink("ssti"), "mako.template.Template": Sink("ssti", (0, "text")),
    "quart.render_template_string": Sink("ssti"), "bottle.template": Sink("ssti", (0,)),
    "jinja2.Environment.from_string": Sink("ssti"), "jinja2.environment.Environment.from_string": Sink("ssti"),
    "tornado.template.Template": Sink("ssti"),
    # files
    **{n: Sink("path") for n in (
        "open", "io.open", "codecs.open", "aiofiles.open", "os.open", "os.remove", "os.unlink", "os.rmdir",
        "os.listdir", "os.scandir", "os.makedirs", "os.mkdir", "shutil.rmtree", "zipfile.ZipFile",
        "tarfile.open", "builtins.open", "file")},
    **{n: Sink("path", (0, 1)) for n in ("os.rename", "os.replace", "shutil.copy", "shutil.copyfile", "shutil.copy2", "shutil.move", "shutil.copytree")},
    "flask.send_file": Sink("path", (0, "path_or_file", "filename_or_fp")),
    "fastapi.responses.FileResponse": Sink("path", (0, "path")),
    "starlette.responses.FileResponse": Sink("path", (0, "path")),
    "aiohttp.web.FileResponse": Sink("path", (0, "path")), "sanic.response.file": Sink("path"),
    **{f"pathlib.Path.{m}": Sink("path", ("self",)) for m in (
        "open", "read_text", "read_bytes", "write_text", "write_bytes", "unlink", "rmdir", "mkdir", "iterdir", "rename")},
    # outbound requests
    **{f"requests.{v}": Sink("ssrf", ((1 if v == "request" else 0), "url")) for v in HTTP_VERBS},
    **{f"httpx.{v}": Sink("ssrf", ((1 if v == "request" else 0), "url")) for v in HTTP_VERBS},
    **{f"{c}.{v}": Sink("ssrf", ((1 if v == "request" else 0), "url")) for v in HTTP_VERBS for c in (
        "requests.Session", "requests.session", "httpx.Client", "httpx.AsyncClient", "aiohttp.ClientSession")},
    "urllib.request.urlopen": Sink("ssrf", (0, "url")), "urllib2.urlopen": Sink("ssrf", (0, "url")),
    "urllib.urlopen": Sink("ssrf", (0, "url")), "urllib.request.urlretrieve": Sink("ssrf", (0, "url")),
    "urllib.request.Request": Sink("ssrf", (0, "url")), "urllib3.PoolManager.request": Sink("ssrf", (1, "url")),
    "aiohttp.request": Sink("ssrf", (1, "url")),
    # redirects
    **{n: Sink("redirect", (0, "location", "url", "to", "redirect_to")) for n in (
        "flask.redirect", "werkzeug.utils.redirect", "django.shortcuts.redirect", "django.http.HttpResponseRedirect",
        "django.http.HttpResponsePermanentRedirect", "fastapi.responses.RedirectResponse",
        "starlette.responses.RedirectResponse", "aiohttp.web.HTTPFound", "bottle.redirect", "sanic.response.redirect")},
    # HTML output
    **{n: Sink("xss") for n in (
        "markupsafe.Markup", "flask.Markup", "jinja2.Markup", "django.utils.safestring.mark_safe",
        "django.utils.html.format_html")},
    "django.http.HttpResponse": Sink("xss", (0, "content"), "html-response"),
    "flask.make_response": Sink("xss", (0,), "html-response"), "flask.Response": Sink("xss", (0, "response"), "html-response"),
    "fastapi.responses.HTMLResponse": Sink("xss", (0, "content")), "starlette.responses.HTMLResponse": Sink("xss", (0, "content")),
    "aiohttp.web.Response": Sink("xss", ("text", "body"), "aiohttp-html"), "sanic.response.html": Sink("xss"),
    # SQL text
    "sqlalchemy.text": Sink("sql"), "sqlalchemy.sql.text": Sink("sql"), "sqlalchemy.sql.expression.text": Sink("sql"),
    "django.db.models.expressions.RawSQL": Sink("sql"), "pandas.read_sql": Sink("sql"), "pandas.read_sql_query": Sink("sql"),
    # XPath / LDAP
    **{f"re.{n}": Sink("regex", (0, "pattern")) for n in ("compile", "search", "match", "fullmatch", "findall", "finditer", "sub", "split")},
    "lxml.etree.XPath": Sink("xpath"), "elementpath.select": Sink("xpath", (1,)),
}

METHOD_SINKS: dict[str, Sink] = {  # matched by method name when the receiver type is unknown
    "execute": Sink("sql", (0, "statement", "query", "sql"), "sql-text"),
    "executemany": Sink("sql", (0,), "sql-text"), "executescript": Sink("sql", (0,), "sql-text"),
    "execute_sql": Sink("sql", (0,), "sql-text"), "execute_query": Sink("sql", (0,), "sql-text"),
    "fetch_all": Sink("sql", (0,), "sql-text"), "fetchrow": Sink("sql", (0,), "sql-text"),
    "fetchval": Sink("sql", (0,), "sql-text"), "raw": Sink("sql", (0,), "sql-text"),
    "extra": Sink("sql", ("where", "select", "order_by", "tables"), "sql-text"),
    "exec_command": Sink("cmd", (0,)),
    "xpath": Sink("xpath", (0,)),
    "search_s": Sink("ldap", (2, "filterstr")), "search_ext_s": Sink("ldap", (2, "filterstr")),
    "search_st": Sink("ldap", (2, "filterstr")), "search_ext": Sink("ldap", (2, "filterstr")),
    "search": Sink("ldap", (1, "search_filter"), "ldap3"),
    "from_string": Sink("ssti", (0,), "jinja-env"),
    "read_text": Sink("path", ("self",)), "read_bytes": Sink("path", ("self",)),
    "write_text": Sink("path", ("self",)), "write_bytes": Sink("path", ("self",)),
    "save": Sink("path", (0,), "upload-save"),
    **{n: Sink("nosql", (0, "filter", "query"), "mongo") for n in (
        "find_one", "find", "update_one", "update_many", "delete_one", "delete_many", "replace_one", "find_one_and_update", "find_one_and_delete", "find_one_and_replace", "count_documents", "aggregate")},
}

SANITISERS: dict[str, frozenset[str]] = {
    **{n: ALL for n in (
        "int", "float", "bool", "len", "uuid.UUID", "hash", "ord", "id", "isinstance", "decimal.Decimal", "abs", "round",
        "ipaddress.ip_address", "ipaddress.ip_network", "ipaddress.IPv4Address", "secrets.token_hex",
        "datetime.datetime.strptime", "datetime.datetime.fromisoformat", "datetime.date.fromisoformat")},
    "shlex.quote": frozenset({"cmd"}), "pipes.quote": frozenset({"cmd"}),
    "werkzeug.utils.secure_filename": frozenset({"path", "cmd"}), "secure_filename": frozenset({"path", "cmd"}),
    "os.path.basename": frozenset({"path"}), "werkzeug.utils.safe_join": frozenset({"path"}),
    "flask.safe_join": frozenset({"path"}), "django.utils._os.safe_join": frozenset({"path"}),
    "django.utils.text.get_valid_filename": frozenset({"path"}),
    **{n: frozenset({"xss"}) for n in (
        "html.escape", "cgi.escape", "markupsafe.escape", "flask.escape", "django.utils.html.escape", "bleach.clean",
        "django.utils.html.conditional_escape", "django.utils.html.strip_tags", "xml.sax.saxutils.escape", "nh3.clean",
        "jinja2.escape", "tornado.escape.xhtml_escape", "django.utils.html.escapejs")},
    "urllib.parse.quote": frozenset({"xss", "ssrf", "redirect"}), "urllib.quote": frozenset({"xss", "ssrf", "redirect"}),
    "urllib.parse.quote_plus": frozenset({"xss", "ssrf", "redirect", "path"}),
    "urllib.parse.urlencode": frozenset({"xss", "ssrf", "redirect", "path"}),
    "ldap.filter.escape_filter_chars": frozenset({"ldap"}), "ldap3.utils.conv.escape_filter_chars": frozenset({"ldap"}),
    "re.escape": frozenset({"regex"}),
    "ast.literal_eval": frozenset({"code", "deser"}),
    "yaml.safe_load": frozenset({"deser"}), "json.loads": frozenset({"deser"}),
    "hashlib.md5": ALL, "hashlib.sha1": ALL, "hashlib.sha256": ALL, "hashlib.sha512": ALL,
    "binascii.hexlify": ALL,
    "base64.b64encode": ALL - {"deser"}, "base64.urlsafe_b64encode": ALL - {"deser"},
}
CLEAN_METHODS = frozenset(["hexdigest", "digest", "isdigit", "isalnum", "isalpha", "startswith", "endswith", "count", "find", "index", "exists", "is_file", "is_dir", "status_code", "rowcount"])

PASS_THROUGH = frozenset(
    ["str", "bytes", "bytearray", "repr", "list", "dict", "tuple", "set", "frozenset", "sorted", "reversed", "next", "iter", "map", "filter", "zip", "enumerate", "format", "max", "min", "sum", "any", "vars", "print", "copy.copy", "copy.deepcopy", "os.path.join", "os.path.abspath", "os.path.realpath", "os.path.normpath", "os.path.expanduser", "os.path.expandvars", "os.path.dirname", "os.path.splitext", "os.path.split", "os.fspath", "os.path.relpath", "urllib.parse.unquote", "urllib.parse.unquote_plus", "urllib.unquote", "urllib.parse.urlparse", "urllib.parse.urlsplit", "urllib.parse.parse_qs", "urllib.parse.parse_qsl", "urllib.parse.urljoin", "urllib.parse.urlunparse", "urlparse.urlparse", "base64.b64decode", "base64.urlsafe_b64decode", "base64.decodebytes", "base64.b32decode", "binascii.unhexlify", "codecs.decode", "codecs.encode", "json.loads", "json.load", "ujson.loads", "orjson.loads", "simplejson.loads", "io.BytesIO", "io.StringIO", "pathlib.Path", "pathlib.PurePath", "pathlib.PosixPath", "re.sub", "re.split", "re.findall", "html.unescape", "textwrap.dedent", "zlib.decompress", "gzip.decompress", "json.dumps", "yaml.safe_load", "urllib.parse.quote", "urllib.parse.quote_plus", "flask.escape", "typing.cast", "six.text_type", "six.ensure_str", "six.moves.urllib.parse.unquote", "unicode", "shlex.split", "string.Template", "django.utils.encoding.force_str", "django.utils.encoding.smart_str", "werkzeug.utils.secure_filename", "secure_filename", "os.path.basename"]
)
MONGO = re.compile(r"(^|\.)(pymongo|motor|flask_pymongo|mongoengine|beanie|bson)(\.|$)")
OBJECT_INPUT = re.compile(r"request\.(?:get_)?(?:json|body|data)\b|request parameter|parse_args")  # inputs that can hold an object, unlike the text of an address
RESPONSE_CALLS = frozenset(
    [f"{c}.{v}" for c in ("requests", "httpx", "requests.Session", "httpx.Client", "aiohttp.ClientSession") for v in HTTP_VERBS]
    + ["urllib.request.urlopen", "urllib2.urlopen"]
)
VALIDATOR_NAME = re.compile(r"(valid|safe|allow|permit|check|verify|whitelist|sanit|clean|is_|ensure|assert)", re.I)
URL_HOST_VALIDATORS = re.compile(r"(is_safe_url|url_has_allowed_host_and_scheme|is_safe_redirect)")
SQL_WORDS = re.compile(r"\b(select|insert|update|delete|drop|create|alter|where|from|values|order by|union|exec|pragma|truncate|limit|set)\b", re.I)

INFO: dict[str, tuple[str, str, str, str]] = {  # cls -> (title, CWE, impact, fix)
    "cmd": ("Command injection", "CWE-78", "An attacker can run any command on the server.",
            "Call the program with a list of arguments and shell=False. If a shell is unavoidable, wrap each value in shlex.quote()."),
    "code": ("Code injection", "CWE-94", "An attacker can run their own Python code inside the application.",
             "Don't pass outside input to eval/exec. Use ast.literal_eval() for data, or a lookup table of allowed operations."),
    "sql": ("SQL injection", "CWE-89", "An attacker can read or change data in the database, or skip a login.",
            "Pass values as query parameters (placeholders), not inside the SQL string. Allow-list any table or column names."),
    "path": ("Path traversal", "CWE-22", "An attacker can use ../ to reach files outside the intended folder.",
             "Resolve the final path and check it is still inside the base folder, or use werkzeug's safe_join / a server-side file ID."),
    "ssrf": ("Server-side request forgery", "CWE-918", "An attacker can make the server call internal addresses, such as cloud metadata.",
             "Allow-list the hosts you call, block private address ranges after DNS resolution, and don't follow redirects blindly."),
    "xss": ("Cross-site scripting", "CWE-79", "An attacker can run script in another user's browser and act as them.",
            "Escape the value (markupsafe.escape / html.escape) or render it through an auto-escaping template."),
    "ssti": ("Template injection", "CWE-1336", "An attacker can run template expressions on the server, which usually leads to running code.",
             "Keep the template text constant and pass outside values as template variables."),
    "deser": ("Unsafe deserialisation", "CWE-502", "Loading attacker-made data can run code on the server.",
              "Use a data-only format: json.loads or yaml.safe_load. If pickle is required, verify a signature first."),
    "redirect": ("Open redirect", "CWE-601", "A link to your site can send people to an attacker's page.",
                 "Redirect only to relative paths or an allow-list of hosts."),
    "ldap": ("LDAP injection", "CWE-90", "An attacker can change the directory search, for example to skip a login.",
             "Escape values with ldap.filter.escape_filter_chars()."),
    "xpath": ("XPath injection", "CWE-643", "An attacker can change the query and read other parts of the XML.",
              "Use XPath variables ($name) instead of joining strings."),
    "xxe": ("XML external entity", "CWE-611", "A crafted XML file can read local files or call internal addresses.",
            "Parse with defusedxml, or turn entity resolution off."),
    "regex": ("Pattern from outside", "CWE-1333", "One crafted pattern can keep a worker busy for minutes.", "Escape the value with re.escape()."),
    "nosql": ("NoSQL injection", "CWE-943", "An attacker can change the database query.",
              "Cast inputs to the expected type and don't build $where strings."),
}
