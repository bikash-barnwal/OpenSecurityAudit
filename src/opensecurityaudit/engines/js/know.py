"""What the JavaScript engine knows about frameworks, unsafe calls and safe ones."""

from __future__ import annotations

import re

ALL = frozenset({"cmd", "code", "sql", "nosql", "path", "ssrf", "xss", "redirect", "ssti", "deser", "xxe", "regex", "proto", "massassign", "system"})
REQUEST_NAMES = re.compile(r"^_?(req|request|ctx|nextRequest)$")
REQUEST_FIELDS = {"query", "body", "params", "cookies", "headers", "param", "files", "file", "rawBody", "url", "originalUrl", "hostname", "nextUrl", "searchParams", "formData", "json", "text", "header", "get", "host", "path", "ip", "valid", "parseBody", "queries"}
PATH_PARAM_FIELDS = {"params", "param", "headers", "header", "cookies", "get", "url", "originalUrl", "hostname", "host", "path", "nextUrl", "searchParams", "formData"}  # always text, so no query operators
BROWSER_SOURCES = re.compile(r"^(window\.|document\.|self\.)?location\.(hash|search|href|pathname)$|^document\.(URL|documentURI|referrer)$|^window\.name$")
VERBS = {"get", "post", "put", "patch", "delete", "del", "options", "head", "all"}
ROUTERS = re.compile(r"(^|\.)(app|router|api|server|fastify|routes?|\w*(Router|Routes|App|Api))$")

CMD = {"child_process.exec", "child_process.execSync", "shelljs.exec", "execa.command", "execa.commandSync", "execa.execaCommand", "execa.execaCommandSync"}
CMD_FILE = {"child_process.spawn", "child_process.spawnSync", "child_process.execFile", "child_process.execFileSync", "child_process.fork", "execa", "execa.execa", "execa.execaSync", "cross-spawn", "Bun.spawn"}
CODE = {"eval", "Function", "vm.runInNewContext", "vm.runInThisContext", "vm.runInContext", "vm.Script", "safe-eval", "static-eval", "vm.compileFunction"}
SQL_ALWAYS = {"$queryRawUnsafe", "$executeRawUnsafe", "whereRaw", "orderByRaw", "havingRaw", "selectRaw", "joinRaw", "groupByRaw", "fromRaw", "unsafe"}
SQL_METHODS = {"query", "execute", "raw", "literal", "run", "all", "each", "exec", "prepare", "get", "queryObject", "queryArray", "one", "many", "any", "none", "oneOrNone", "manyOrNone"}
DB_NAME = re.compile(r"(^|[._])(\w*(db|database|conn|connection|client|pool|sequelize|knex|prisma|sqlite|mysql|pg|sql|entitymanager|manager|queryrunner|datasource|repository|trx|tx))(\(\))?$", re.I)
SQL_TEXT = re.compile(r"\b(select\b[\s\S]{1,400}\bfrom|insert\s+into|update\b[\s\S]{1,200}\bset|delete\s+from|where\s+[\w.\"`]+\s*(=|like|in|<|>)|order\s+by|drop\s+table|exec\s+\w)\b", re.I)
NOSQL_METHODS = {"find", "findOne", "findOneAndUpdate", "findOneAndDelete", "findOneAndReplace", "updateOne", "updateMany", "deleteOne", "deleteMany", "countDocuments", "exists", "aggregate", "count", "remove", "distinct"}
FS_READ = {"readFile", "readFileSync", "createReadStream", "writeFile", "writeFileSync", "createWriteStream", "appendFile", "appendFileSync", "unlink", "unlinkSync", "rm", "rmSync", "rmdir", "rmdirSync", "readdir",
           "readdirSync", "open", "openSync", "copyFile", "copyFileSync", "rename", "renameSync", "mkdir", "mkdirSync", "readJson", "readJSON", "outputFile", "remove", "stat", "access", "lstat"}
FS_QUIET = {"stat", "access", "lstat", "mkdir", "mkdirSync"}  # weak effect: not reported
HTTP_CLIENTS = re.compile(r"^(fetch|node-fetch|cross-fetch|undici\.(fetch|request|stream)|axios(\.(get|post|put|patch|delete|head|request|options))?|got(\.(get|post|put|patch|delete|head|stream))?|request(\.(get|post|put|patch|delete|head))?|request-promise(\.\w+)?|needle(\.\w+)?|superagent\.\w+|https?\.(get|request)|ky(\.\w+)?|bent)$")
TEMPLATE = re.compile(r"^(ejs\.(render|compile)|pug\.(render|compile)|jade\.(render|compile)|handlebars\.compile|nunjucks\.(renderString|compile)|(lodash|underscore)\.template|_\.template|mustache\.render|dot\.(template|compile)|eta\.renderString|hogan\.js\.compile|marko\.load)$", re.I)
DESER = {"node-serialize.unserialize", "serialize-to-js.deserialize", "funcster.deepDeserialize", "cryo.parse"}
MODEL_CALL = re.compile(r"(chat\.completions\.create|\.messages\.create|\.messages\.stream|\.responses\.create|completions\.create|generateContent(Stream)?|ollama\.(chat|generate)|(^|\.)ai\.(generateText|streamText|generateObject))$|(^|\.)(llm|model|chain|chatModel|agentExecutor)\.(invoke|call|predict|run|stream)$")
MERGE = re.compile(r"^(lodash|underscore|_)\.(merge|defaultsDeep|mergeWith|set|setWith|zipObjectDeep)$|^(deepmerge|merge-deep|object-path\.set|dot-prop\.set|set-value|deep-extend|just-extend)$")
WRITE_MODEL = {"create", "update", "updateOne", "updateMany", "findByIdAndUpdate", "findOneAndUpdate", "insert", "insertOne", "insertMany", "upsert", "save", "bulkCreate", "updateById", "set", "values"}

ANY_CLEAN = {"parseInt", "parseFloat", "Number", "Boolean", "BigInt", "Date", "Number.parseInt", "Number.parseFloat", "isNaN", "Math.floor", "Math.min", "Math.max", "Math.round", "Math.abs", "Math.ceil"}
CLEANERS: list[tuple[re.Pattern[str], frozenset[str]]] = [
    (re.compile(r"(^|\.)(basename|extname)$"), frozenset({"path"})),
    (re.compile(r"(^|\.)(sanitize-?filename|sanitizeFile[Nn]ame|safeJoin|slugify)$"), frozenset({"path", "cmd"})),
    (re.compile(r"^encodeURIComponent$|(^|\.)escapeUrl$"), frozenset({"path", "redirect", "xss", "ssrf"})),
    (re.compile(r"(^|\.)(escapeHtml|escapeHTML|htmlEscape|escape-html|encodeHTML|sanitizeHtml|sanitize-html|stripTags|xss|filterXSS)$|(^|\.)(he|entities|html-entities)\.(encode|escape)$|dompurify.*\.sanitize$|(lodash|_|validator|mustache|handlebars|ejs)\.(escape|escapeXML|escapeExpression)$", re.I), frozenset({"xss"})),
    (re.compile(r"(^|\.)(escapeId|escapeLiteral|escapeIdentifier)$|(mysql2?|sqlstring|connection|pool|db|conn|client)\.escape$|(mysql2?|sqlstring|pg-format)\.format$|^pg-format$"), frozenset({"sql"})),
    (re.compile(r"^shell-?quote(\.quote)?$|^shell-?escape$|(^|\.)shellescape$"), frozenset({"cmd"})),
    (re.compile(r"(^|\.)escapeRegExp$|^escape-string-regexp$|(^|\.)escapeRegex$"), frozenset({"regex"})),
    (re.compile(r"^String$|(^|\.)toString$|(^|\.)(trim|toLowerCase|toUpperCase|normalize|slice|substring|split|replace|replaceAll|concat|padStart|charAt)$"), frozenset({"nosql", "massassign"})),
    (re.compile(r"^JSON\.stringify$"), frozenset({"xss", "nosql", "massassign", "proto", "redirect"})),
    (re.compile(r"ObjectId$|(^|\.)(hash|hashSync|digest|createHash|createHmac|randomUUID|randomBytes)$|(^|\.)uuid(v4)?$|(^|\.)getTime$|(^|\.)length$"), ALL),
    (re.compile(r"(^|\.)(pick)$"), frozenset({"massassign"})),
]
# Calls that hand their input on as it is.
CARRY = {"String", "URL", "URLSearchParams", "Promise.resolve", "JSON.parse", "JSON.stringify", "decodeURIComponent", "decodeURI", "encodeURI", "encodeURIComponent", "unescape", "escape", "Buffer.from", "atob", "btoa", "Object.assign", "Object.values",
         "Object.entries", "Object.keys", "Object.fromEntries", "Array.from", "Array.isArray", "structuredClone", "util.format", "util.promisify", "Promise.all", "Promise.allSettled", "path.join", "path.resolve", "path.normalize", "path.dirname", "url.parse",
         "url.format", "qs.parse", "querystring.parse", "qs.stringify", "querystring.stringify", "lodash.get", "lodash.merge", "Array", "Object", "Error", "RegExp", "Set", "Map", "Headers", "Request", "Response", "Buffer"}
CARRY_METHODS = {"trim", "toString", "toLowerCase", "toUpperCase", "replace", "replaceAll", "slice", "substring", "substr", "split", "join", "concat", "map", "filter", "find", "pop", "shift", "at", "reduce", "flat", "flatMap", "reverse", "sort", "normalize", "padStart",
                 "padEnd", "repeat", "get", "getAll", "json", "text", "formData", "param", "header", "then", "catch", "finally", "toJSON", "valueOf", "charAt", "values", "keys", "entries", "push", "unshift", "searchParams", "arrayBuffer", "blob", "buffer", "append", "match", "exec", "forEach", "some", "every", "file", "toFile", "single", "array"}
LOOKUPS = re.compile(r"^(find(Unique|First|Many|ById|ByPk|One|All|OrFail|UniqueOrThrow|FirstOrThrow|OneBy|By|AndCountAll|ByEmail|OneOrFail)\w*|find|query|execute|run|all|count\w*|aggregate|exists|select|insert\w*|update\w*|delete\w*|destroy|create\w*|save|upsert|fetch\w*|verify\w*|compare\w*|sign|stat|exists\w*)$")
LIST_NAME = re.compile(r"allow|permit|valid|safe|white|trusted|known|supported|accepted|approved|options|choices|enum|^[A-Z][A-Z0-9_]+$|(types|roles|statuses|columns|fields|hosts|origins|domains|paths|categories|formats)$", re.I)
BASE_NAME = re.compile(r"(root|base|dir|folder|upload|public|static|safe)", re.I)
SAFE_SCHEMA = re.compile(r"\.(uuid|enum|nativeEnum|literal|number|int|boolean|bool|date|datetime|cuid2?|nanoid|ulid|bigint|isUUID|isInt|valid|guid)\(|coerce\.(number|boolean|date)")
AUTH_WORD = re.compile(r"(auth|login|logged|session|jwt|token|passport|protect|guard|require|ensure|verify|permission|role|admin|acl|rbac|current_?user|get_?user|user_?id|clerk|cookies|credential|principal|api_?key|signature|withUser|identity|staff|(?<!read)(?<!Read)Only\b)", re.I)


NOT_AUTH = re.compile(r"^(?:cors|csrf|csurf|helmet|express\.|body-?parser|cookie-?parser|cookies$|session$|cookie-?session|morgan|compression|passport\.(?:initialize|session)|\w*(?:rate|limit|throttle|log(?:ger|Request)|multer|upload|router|routes)\w*)", re.I)


def is_check(name: str) -> bool:
    """Whether a middleware looks like a login or role check. Judged by its name only, not by its options."""
    head = name.split("(")[0].strip()
    return bool(AUTH_WORD.search(head)) and not NOT_AUTH.search(head)
