"""Checks on code that need no data flow: browser code, crypto, logins, logging, files, errors that open the door."""

from __future__ import annotations

import re

from ..core.models import Confidence, Raw
from ..discover.walk import File
from .common import Context, hit, line_at, search

JS = (".js", ".jsx", ".mjs", ".cjs", ".ts", ".tsx", ".mts", ".cts", ".vue", ".svelte")
CODE = (*JS, ".py", ".go", ".java", ".kt", ".cs", ".rb", ".php", ".rs", ".swift", ".scala")
WEB = (*JS, ".html", ".htm", ".ejs", ".hbs", ".php")
LOW, MEDIUM, HIGH = Confidence.LOW, Confidence.MEDIUM, Confidence.HIGH
SECRET_WORD = r"(?:passw(?:or)?d|passwd|secret|token|api_?key|credential|private_?key|authorization|cookie|cvv|ssn|card_?number)"
# rule, file kinds, pattern, words, confidence, text that rules it out on the same line
SIMPLE: list[tuple[str, tuple[str, ...], str, str, Confidence, str]] = [
    ("client.token-storage", JS, r"(?:localStorage|sessionStorage)\.setItem\(\s*['\"`][^'\"`]*(?:token|jwt|auth|session|secret)[^'\"`]*['\"`]", "The login token is written to browser storage.", MEDIUM, r"csrf|theme|removeItem"),
    ("ai.browser-key", JS, r"dangerouslyAllowBrowser\s*:\s*true", "The AI client is told to run in the browser, so the key is in the page.", HIGH, ""),
    ("auth.jwt-unverified", JS, r"(?:jwt|jsonwebtoken|jose)\.verify\([^)]{0,200}algorithms\s*:\s*\[[^\]]*['\"]none['\"]", "The token check accepts the 'none' algorithm.", HIGH, ""),
    ("auth.jwt-unverified", JS, r"jwt\.verify\(\s*[\w.]+\s*,\s*(?:null|undefined|['\"]{2})", "The token is checked without a key.", HIGH, ""),
    ("auth.jwt-unverified", (".go",), r"ParseUnverified\(", "ParseUnverified() reads a token without checking its signature.", MEDIUM, ""),
    ("auth.jwt-unverified", (".java", ".kt"), r"\.parseClaimsJwt\(|JWT\.decode\(", "The token is read without a signature check.", MEDIUM, ""),
    ("crypto.tls-off", JS, r"rejectUnauthorized\s*:\s*false|NODE_TLS_REJECT_UNAUTHORIZED['\"]?\]?\s*=\s*['\"]?0", "Any certificate is accepted.", HIGH, ""),
    ("crypto.tls-off", (".go",), r"InsecureSkipVerify\s*:\s*true", "Any certificate is accepted.", HIGH, ""),
    ("crypto.tls-off", (".php",), r"CURLOPT_SSL_VERIFY(?:PEER|HOST)\s*,\s*(?:false|0)", "Any certificate is accepted.", HIGH, ""),
    ("crypto.tls-off", (".rb",), r"VERIFY_NONE", "Any certificate is accepted.", HIGH, ""),
    ("crypto.tls-off", (".java", ".kt"), r"ALLOW_ALL_HOSTNAME_VERIFIER|NoopHostnameVerifier|TrustAllStrategy", "Any certificate or host name is accepted.", HIGH, ""),
    ("crypto.tls-off", (".cs",), r"ServerCertificateCustomValidationCallback\s*=\s*[^;]*(?:=>\s*true|DangerousAcceptAny)", "Any certificate is accepted.", HIGH, ""),
    ("crypto.tls-off", (".rs",), r"danger_accept_invalid_(?:certs|hostnames)\(true\)", "Any certificate is accepted.", HIGH, ""),
    ("crypto.weak-cipher", CODE, r"createCipheriv?\(\s*['\"](?:des|rc4|rc2|bf|aes-\d+-ecb)|KeyGenerator\.getInstance\(\s*\"(?:DES|DESede|RC4)\"|(?:Cipher|crypto)\.getInstance\(\s*\"(?:DES|DESede|RC4|AES\"|AES/ECB)|\b(?:DES3?|ARC4|Blowfish)\.new\(|modes\.ECB\(|AES\.MODE_ECB|des\.New(?:Triple)?(?:DES)?Cipher\(|rc4\.NewCipher\(|CipherMode\.ECB|OpenSSL::Cipher\.new\(['\"](?:des|rc4|aes-\d+-ecb)", "This cipher or block mode is broken or leaks patterns.", HIGH, ""),
    ("crypto.weak-hash", (".java", ".kt", ".cs"), r"MessageDigest\.getInstance\(\s*\"(?:MD[245]|SHA-?1)\"|\b(?:MD5|SHA1)(?:\.Create\(|CryptoServiceProvider\()", "Collisions for this hash can be made. That matters when it protects or identifies something.", LOW, r"(?i)passw|etag|checksum|cache"),
    ("auth.cookie-secure", (".java", ".kt"), r"\.setSecure\(\s*false\s*\)", "The cookie is allowed on plain HTTP.", MEDIUM, ""),
    ("crypto.fixed-iv", CODE, r"createCipheriv\([^,]+,[^,]+,\s*(?:['\"]|Buffer\.alloc\(\d+\)|Buffer\.from\(\s*['\"])|\b(?:iv|nonce)\s*=\s*(?:b?['\"][^'\"]{8,}['\"]|bytes\(\d+\)|b?['\"]\\x00['\"]\s*\*\s*\d+|new byte\[\d+\]\s*;)", "The IV or nonce is a fixed value.", MEDIUM, r"random|urandom|test"),
    ("crypto.short-key", CODE, r"(?:modulusLength\s*:\s*|generate_private_key\([^)]*key_size\s*=\s*|RSA\.generate\(\s*|rsa\.GenerateKey\([^,]+,\s*)(?:512|768|1024)\b", "The RSA key has 1024 bits or fewer.", HIGH, ""),
    ("auth.fast-hash", CODE, r"(?:createHash\(\s*['\"](?:md5|sha1|sha256|sha512)['\"]\)\s*\.update\(\s*[\w.]*passw|\b(?:md5|sha1)\(\s*\$?[\w.\[\]'\">-]*passw|MessageDigest\.getInstance\(\"(?:MD5|SHA-1|SHA-256)\"\)[^;]{0,120}passw|Digest::(?:MD5|SHA1|SHA256)\.hexdigest\([^)]*passw)", "The password is hashed with a function that is built for speed.", MEDIUM, ""),
    ("auth.weak-random", JS, r"(?i)\b\w*(?:token|secret|password|otp|nonce|salt|session_?id|api_?key|reset_?code|invite_?code|verification_?code)\w*['\"]?\s*[:=]\s*[^;\n]{0,80}Math\.random\(", "Math.random() is predictable, and the name suggests a token or code.", MEDIUM, r"key=\{"),
    ("auth.weak-random", (".go",), r"(?i)(?:token|secret|otp|password|nonce)\w*\s*:?=\s*[^\n]{0,60}\brand\.(?:Int|Read|Intn)", "math/rand is predictable.", LOW, r"crypto"),
    ("auth.weak-random", (".php",), r"(?i)(?:token|secret|otp|password)\w*\s*=\s*[^;\n]{0,60}\b(?:rand|mt_rand|uniqid)\(", "This generator is predictable.", MEDIUM, ""),
    ("auth.weak-random", (".java", ".kt"), r"(?i)(?:token|secret|otp|password)\w*\s*=\s*[^;\n]{0,80}(?:new Random\(|Math\.random\()", "This generator is predictable.", MEDIUM, ""),
    ("auth.default-credentials", (*CODE, ".sql", ".yml", ".yaml", ".json"), r"(?i)(?:user(?:name)?|login|email)['\"]?\s*[:=]\s*['\"](?:admin|root|administrator)(?:@[\w.]+)?['\"][^\n]{0,80}passw(?:or)?d['\"]?\s*[:=]\s*['\"](?:admin|password|root|123456|admin123|changeme|secret)['\"]", "A well-known login is written here.", MEDIUM, r"example|placeholder"),
    ("auth.oauth-no-state", CODE, r"['\"`]https://[\w./-]*/(?:oauth2?|authorize)[\w./-]*\?(?![^'\"`\n]*(?:state=|code_challenge))[^'\"`\n]*client_id=", "The login address is built without state or a PKCE challenge.", MEDIUM, r"state"),
    ("client.no-sri", (".html", ".htm", ".ejs", ".hbs", ".php", ".jinja", ".jinja2", ".j2", ".erb"), r"<script\b(?![^>]*\bintegrity=)[^>]*\bsrc=['\"](?:https?:)?//(?!(?:www\.)?(?:googletagmanager|google-analytics|js\.stripe|maps\.googleapis|www\.google|accounts\.google|connect\.facebook|cdn\.tailwindcss)\.)[^'\"]+['\"]", "The page loads this script from another site and doesn't check its content.", MEDIUM, ""),
    ("client.csp-weak", (*WEB, ".py", ".conf", ".json", ".toml", ".yml", ".yaml"), r"(?i)script-src[^;\"\n]*?(?:'unsafe-inline'|'unsafe-eval'|\s\*(?:\s|;|$)|\shttps?:(?:\s|;))", "The script rule allows inline script, eval or any site.", MEDIUM, r"nonce-|strict-dynamic"),
    ("client.frame-any", (*CODE, ".conf"), r"(?i)frame-ancestors\s+\*|X-Frame-Options['\"]?\s*[,:]\s*['\"]?ALLOWALL|xframe_options_exempt|frameguard\s*:\s*false", "Any site may frame these pages.", MEDIUM, ""),
    ("client.raw-html", (".vue",), r"\bv-html\s*=", "v-html prints the value without escaping.", LOW, r"sanitize|purify"),
    ("client.raw-html", (".svelte",), r"\{@html\s", "@html prints the value without escaping.", LOW, r"sanitize|purify"),
    ("client.raw-html", (".jsx", ".tsx", ".js"), r"dangerouslySetInnerHTML=\{\{\s*__html:\s*(?!['\"`]|JSON\.stringify|[\w.]*(?:sanitize|purify|escape))", "This value is placed in the page as raw HTML.", LOW, r"sanitize|purify|highlight|json-?ld|schema"),
    ("client.raw-html", (".ts",), r"bypassSecurityTrust(?:Html|Script|Url|ResourceUrl)\(", "Angular's escaping is switched off for this value.", MEDIUM, ""),
    ("client.csrf-off", (".rb",), r"skip_before_action\s+:verify_authenticity_token|protect_from_forgery\s+with:\s*:null_session", "Rails' cross-site check is switched off here.", MEDIUM, ""),
    ("client.csrf-off", (".java", ".kt"), r"csrf\(\)\s*\.disable\(\)|csrf\([^)]*(?:->|::)\s*\w*\.?disable", "Spring's cross-site check is switched off.", MEDIUM, ""),
    ("client.csrf-off", (".cs",), r"\[IgnoreAntiforgeryToken\]", "ASP.NET's cross-site check is switched off here.", MEDIUM, ""),
    ("api.graphql-open", (*JS, ".py", ".go", ".java"), r"(?:introspection|graphiql|playground|GraphQLPlayground)\s*[:=]\s*[Tt]rue", "The schema or a query console is open.", LOW, r"NODE_ENV|isDev|DEBUG|development"),
    ("api.cors-any", (*JS,), r"origin\s*:\s*(?:true|['\"]\*['\"]|\(?\w*,?\s*\w*\)?\s*=>\s*\w*\(\s*null\s*,\s*true)[^}]{0,120}credentials\s*:\s*true|credentials\s*:\s*true[^}]{0,120}origin\s*:\s*(?:true|['\"]\*['\"])", "Every site is accepted while cookies are allowed.", HIGH, ""),
    ("api.cors-any", (".java", ".kt"), r"allowedOriginPatterns\(\s*\"\*\"[^;]{0,200}allowCredentials\(true\)", "Every site is accepted while cookies are allowed.", HIGH, ""),
    ("api.cors-any", (".go",), r"AllowAllOrigins\s*:\s*true[^}]{0,200}AllowCredentials\s*:\s*true", "Every site is accepted while cookies are allowed.", HIGH, ""),
    ("auth.reset-host", CODE, r"(?i)(?:reset|verify|confirm|invite|magic)\w*(?:url|link)\w*\s*=\s*[^\n;]{0,60}(?:req(?:uest)?\.(?:headers\.host|get\(['\"]host|host\b|hostname)|request\.(?:get_host\(|host_url|url_root|build_absolute_uri))", "The link takes its address from the request's Host header.", MEDIUM, r"ALLOWED"),
    ("file.world-writable", (*CODE, ".sh"), r"(?:chmod(?:Sync)?\([^,\n]+,\s*(?:0o?777|['\"]0?777)|\bos\.chmod\([^,\n]+,\s*0o?777|chmod\s+(?:-R\s+)?0?777\s)", "Everybody may write to this file.", MEDIUM, ""),
    ("file.upload-name", JS, r"(?:cb|callback)\(\s*null\s*,\s*(?:file\.originalname|[^)\n]*\+\s*file\.originalname|`[^`]*\$\{file\.originalname\}[^`]*`)\s*\)", "The stored file keeps the visitor's own name and extension.", MEDIUM, r"fileFilter"),
    ("log.secret", CODE, r"(?:console\.(?:log|info|debug|error|warn)|logger?\.(?:info|debug|warn(?:ing)?|error|log)|logging\.(?:info|debug|warning|error)|print(?:ln|f)?|log\.(?:Print\w*|Info\w*))\(\s*(?![^)\n]*(?:redact|mask|\*\*\*))(?:[^)\n]*?[,+{]\s*)?(?:[\w.\[\]'\"]*\.)?" + SECRET_WORD + r"(?!_?(?:url|uri|endpoint|id|name|type|count|path|length|expir|status|provider|version|store|manager)s?\w*)\w{0,12}\s*[,)}]", "A value named like a credential is written to the log.", LOW, r"length|exists|missing|typeof|bool\(|is_|has_|count|!!|required|reset|invalid|name\b"),
    ("crypto.timing", JS, r"(?:[!=]==?\s*process\.env\.\w*(?:SECRET|KEY|TOKEN|PASSWORD)\b|process\.env\.\w*(?:SECRET|KEY|TOKEN|PASSWORD)\s*[!=]==?\s*(?!['\"]|undefined|null))", "A secret is compared with an ordinary equality test.", MEDIUM, r"typeof|undefined"),
    ("crypto.timing", (".py",), r"(?:[!=]=\s*(?:settings|config|os\.environ|app\.config)\b[\w.\[\]'\"()]*(?:SECRET|API_KEY|TOKEN)|\b\w*(?:signature|hmac|digest)\w*\s*[!=]=\s*(?!['\"]|None)\w)", "A secret or signature is compared with an ordinary equality test.", MEDIUM, r"compare_digest|len\("),
    ("inj.header", JS, r"\.(?:setHeader|header|set|append)\(\s*['\"][\w-]+['\"]\s*,\s*(?:`[^`]*\$\{)?\s*req\.(?:query|params|body|headers)\b", "A request value is written into a response header.", LOW, r"encodeURIComponent"),
    ("inj.header", (".py",), r"\.headers\[['\"][\w-]+['\"]\]\s*=\s*(?:f['\"][^'\"]*\{\s*)?request\.(?:args|form|GET|POST|headers|query_params)\b", "A request value is written into a response header.", LOW, r"quote\("),
    ("inj.header", (".php",), r"\bheader\(\s*['\"](?!location)[\w-]+:[^;]*\$_(?:GET|POST|REQUEST|COOKIE)\b", "A request value is written into a response header.", LOW, r"(?i)location|urlencode"),
    ("log.injection", JS, r"(?:console|logger|log)\.(?:log|info|warn|error|debug)\(\s*(?:['\"`][^'\"`\n]*['\"`]\s*\+\s*|`[^`\n]*\$\{\s*)req\.(?:query|params|body|headers)\b", "A request value becomes part of the log text, line breaks included.", LOW, r"JSON\.stringify|encodeURI"),
    ("log.injection", (".py",), r"(?:logger|logging|log)\.(?:info|warning|error|debug)\(\s*(?:f['\"][^'\"\n]*\{\s*request\.(?:args|form|GET|POST|headers|query_params)|['\"][^'\"\n]*['\"]\s*[+%]\s*request\.(?:args|form|GET|POST|headers))", "A request value becomes part of the log text, line breaks included.", LOW, r"!r\}|repr\("),
    ("log.injection", (".java", ".kt"), r"(?:logger|log|LOG)\.(?:info|warn|error|debug)\([^;\n]*\+\s*request\.getParameter\(", "A request value becomes part of the log text, line breaks included.", LOW, ""),
    ("api.error-detail", JS, r"\b(?:res|reply|response|ctx)\.(?:status\([^)]*\)\.)?(?:json|send|end)\([^;\n]*\b(?:err|error|e|ex)\.stack\b", "The error's stack trace is sent to the caller.", MEDIUM, ""),
    ("api.error-detail", JS, r"\b(?:res|reply|response)\.status\(\s*5\d\d\s*\)\.(?:json|send)\([^;\n]*\b(?:err|error|e|ex)\.message\b", "The internal error message is sent to the caller.", LOW, ""),
    ("electron.node-in-page", JS, r"nodeIntegration\s*:\s*true", "Pages in this window get Node.js.", HIGH, ""),
    ("electron.no-isolation", JS, r"contextIsolation\s*:\s*false|webSecurity\s*:\s*false|sandbox\s*:\s*false", "A window protection is switched off.", HIGH, ""),
    ("electron.open-any", JS, r"shell\.openExternal\(\s*(?!['\"`]https)[\w.]+\s*\)", "The address isn't checked before the system opens it.", LOW, ""),
    ("db.no-tls", (*CODE, ".env", ".yml", ".yaml", ".toml", ".properties"), r"(?i)sslmode=disable|useSSL=false|[?&]ssl=false|encrypt=false|TrustServerCertificate=true", "The connection to the database isn't encrypted or not checked.", MEDIUM, r"localhost|127\.0\.0\.1|example"),
    ("db.grant-all", (".sql",), r"(?i)grant\s+all(?:\s+privileges)?\s+on\s+(?:\*\.\*|all\s+tables|database|schema)[^;]{0,120}\bto\b", "The account may do everything.", MEDIUM, ""),
    ("native.unsafe-copy", (".c", ".cc", ".cpp", ".h", ".hpp"), r"(?<![\w>.])(?:strcpy|strcat|sprintf|vsprintf|gets)\s*\(", "This function writes without checking the size of the target.", MEDIUM, r"snprintf|\"[^\"%]*\"\s*\)\s*;"),
    ("native.format-string", (".c", ".cc", ".cpp"), r"(?<![\w])(?:printf|syslog\(\s*\w+\s*,|fprintf\(\s*\w+\s*,)\s*\(?\s*(?!\")[a-z_]\w*\s*\)\s*;", "The format text is a variable.", MEDIUM, ""),
    ("native.unsafe-block", (".rs",), r"(?<![\w!\[(])unsafe\s*(?:\{|fn|impl)", "Memory checks are off in this block.", HIGH, r"^\s*//|unsafe_code"),
    ("ai.unsafe-model-load", (".py",), r"trust_remote_code\s*=\s*True|torch\.load\((?![^)\n]*weights_only\s*=\s*True)|joblib\.load\(|allow_dangerous_deserialization\s*=\s*True", "Loading this model may run code that comes with it.", MEDIUM, ""),
    ("ai.dangerous-tool", (".py",), r"\b(?:PythonREPLTool|PythonAstREPLTool|ShellTool|BashProcess|TerminalTool)\s*\(|allow_dangerous_(?:code|requests)\s*=\s*True|create_(?:pandas_dataframe|csv|python)_agent\(|code_execution_config\s*=\s*\{(?![^}]*use_docker['\"]?\s*:\s*True)", "The agent gets a tool that runs code or commands on this machine.", HIGH, ""),
]


def scan(ctx: Context) -> list[Raw]:
    out: list[Raw] = []
    for rule, kinds, pattern, words, conf, unless in SIMPLE:
        skip = re.compile(unless, re.I) if unless else None
        for file in ctx.repo.own(*kinds):
            per_file = 0
            for number, m in search(file, pattern):
                row = file.lines[number - 1]
                if skip and skip.search(row) or _comment(row):
                    continue
                per_file += 1
                if per_file > 25:
                    ctx.gaps.append(f"{rule}: more than 25 places in {file.path}. The rest are not listed one by one.")
                    break
                out.append(hit(rule, file, number, words, conf=conf, end_line=line_at(file.text, min(m.end(), len(file.text)))))
    for file in ctx.repo.own(*JS):
        out += _post_message(file)
        out += _jwt_expiry(file)
        out += _websocket(file)
        out += _webhook(file)
        out += _js_cookies(file)
        out += _fail_open(file)
        out += _zip_slip(file)
    for file in ctx.repo.own(".java", ".kt"):
        out += _java_random(file)
    for file in ctx.repo.own(".py"):
        out += _py_webhook(file)
        out += _py_expiry(file)
    out = _habits(out)
    out += _fail_open_py(ctx)
    out += _login_limit(ctx)
    out += _public_env(ctx)
    return out


def _habits(found: list[Raw]) -> list[Raw]:
    """A minor pattern that a project repeats everywhere is one finding with a count, not a hundred."""
    out: list[Raw] = []
    for rule in ("api.error-detail", "log.injection", "log.secret", "native.unsafe-block", "client.no-sri", "crypto.weak-hash"):
        rows = [r for r in found if r.rule == rule and (r.confidence is LOW or rule in ("native.unsafe-block", "client.no-sri"))]
        if len(rows) > 5:
            first = rows[0]
            first.what += f" The same pattern is in {len(rows)} places in {len({r.file for r in rows})} files. This is the first one."
            first.extra = {"places": [f"{r.file}:{r.line}" for r in rows[:200]]}
            drop = {id(r) for r in rows[1:]}
            found = [r for r in found if id(r) not in drop]
    out += found
    return out


def _comment(row: str) -> bool:
    return row.lstrip().startswith(("//", "#", "*", "/*", "<!--"))


def _block(file: File, line: int, size: int = 40) -> str:
    """The lines after a point, up to the matching end of the block."""
    out, depth = [], 0
    for row in file.lines[line - 1 : line - 1 + size]:
        out.append(row)
        depth += row.count("{") - row.count("}") + row.count("(") - row.count(")")
        if depth <= 0 and len(out) > 1:
            break
    return "\n".join(out)


def _post_message(file: File) -> list[Raw]:
    out = []
    for number, _ in search(file, r"addEventListener\(\s*['\"]message['\"]|\bonmessage\s*=\s*(?:async\s*)?(?:function|\()"):
        body = _block(file, number, 60)
        named = re.search(r"['\"]message['\"]\s*,\s*(?:this\.)?([\w$]+)\s*[,)]", file.lines[number - 1])
        if named:
            body += "\n".join(_block(file, n, 60) for n, _ in search(file, rf"(?:function\s+{re.escape(named.group(1))}\b|\b{re.escape(named.group(1))}\s*=)"))
        if re.search(r"\.origin\b|\.source\s*[!=]==?|isTrusted", body) or re.search(r"\b(?:self|worker|port\d?|ws|socket|channel|eventSource|es|bc|\w*Worker|parentPort)\.(?:addEventListener|onmessage)", file.lines[number - 1], re.I) or "importScripts" in (file.text or ""):
            continue
        out.append(hit("client.postmessage", file, number, "The handler never looks at event.origin.", conf=Confidence.MEDIUM, entry="A message from any window"))
    return out


def _jwt_expiry(file: File) -> list[Raw]:
    if "jsonwebtoken" not in file.text and "jwt." not in file.text:
        return []
    out = []
    for number, _ in search(file, r"\bjwt\.sign\("):
        call = _block(file, number, 12)
        if not re.search(r"expiresIn|\bexp\b", call):
            out.append(hit("auth.jwt-no-expiry", file, number, "The token is signed without expiresIn or exp.", conf=Confidence.MEDIUM))
    return out


def _py_expiry(file: File) -> list[Raw]:
    out = []
    for number, _ in search(file, r"\bjwt\.encode\("):
        near = "\n".join(file.lines[max(0, number - 12) : number + 6])
        if not re.search(r"['\"]exp['\"]|\bexp\s*=|expires", near):
            out.append(hit("auth.jwt-no-expiry", file, number, "The token is signed and no 'exp' claim is set nearby.", conf=Confidence.MEDIUM))
    return out


def _websocket(file: File) -> list[Raw]:
    out = []
    for number, _ in search(file, r"new\s+(?:WebSocketServer|WebSocket\.Server|WSServer)\(|new\s+Server\([^)]*\{[^}]*cors\s*:\s*\{\s*origin\s*:\s*['\"]\*"):
        if not re.search(r"verifyClient|\borigin\b", file.text.replace("origin: '*'", "").replace('origin: "*"', "")):
            out.append(hit("api.ws-no-origin", file, number, "Neither verifyClient nor an origin check was found in this file.", conf=Confidence.MEDIUM))
    return out


def _webhook(file: File) -> list[Raw]:
    out = []
    for number, m in search(file, r"\.(?:post|all)\(\s*['\"`][^'\"`]*(?:webhook|/hooks?/)[^'\"`]*['\"`]"):
        body = _block(file, number, 90)
        if re.search(r"/(?:test|replay|:id|\{id\})\b|require\w*Auth|authenticate|isAdmin|requireRole", m.group(0) + body.split("=>")[0]):
            continue  # managing one's own webhooks, not receiving them
        if not re.search(r"signature|constructEvent|createHmac|timingSafeEqual|verify\w*\(|svix|x-hub|hmac|WebhookSecret|webhook_?secret", body, re.I) and body.count("\n") > 1:
            out.append(hit("api.webhook-unsigned", file, number, "The handler reads the event and no signature check was seen.", conf=Confidence.MEDIUM, route=m.group(0)[:120]))
    if re.search(r"(^|/)app/.*webhooks?/.*route\.(t|j)s$|pages/api/.*webhook", file.path) and not re.search(r"webhooks?(?:Endpoint|Subscription)?\.create\(|(?:target|callback|endpoint)_?url|getServerSession|requireAuth|await auth\(", file.text, re.I) and not re.search(r"signature|constructEvent|createHmac|timingSafeEqual|verify\w*\(|svix|hmac", file.text, re.I):
        number = next((n for n, _ in search(file, r"export\s+(?:async\s+)?function\s+POST|export\s+default")), 1)
        out.append(hit("api.webhook-unsigned", file, number, "The handler reads the event and no signature check was seen.", conf=Confidence.MEDIUM))
    return out


def _py_webhook(file: File) -> list[Raw]:
    out = []
    for number, _ in search(file, r"@\w+(?:\.\w+)*\.(?:post|route)\(\s*['\"][^'\"]*webhook"):
        body = "\n".join(file.lines[number - 1 : number + 45])
        if not re.search(r"signature|construct_event|hmac|compare_digest|verify|svix", body, re.I):
            out.append(hit("api.webhook-unsigned", file, number, "The handler reads the event and no signature check was seen.", conf=Confidence.MEDIUM))
    return out


def _js_cookies(file: File) -> list[Raw]:
    out = []
    for number, m in search(file, r"\b(?:res|response|reply|cookies\(\)|cookieStore)\.(?:cookie|setCookie|set)\(\s*['\"]([\w.-]*(?:token|sess|auth|jwt|sid)[\w.-]*)['\"]", re.I):
        call = _block(file, number, 12)
        if re.search(r"maxAge\s*:\s*0|expires\s*:\s*new Date\(0|\.\.\.\w*(?:cookie|options)|,\s*\w*(?:[oO]ptions|[oO]pts|COOKIE\w*)\s*\)|,\s*['\"]{2}", call):
            continue
        for flag, rule, words in (("httpOnly", "auth.cookie-httponly", "HttpOnly isn't set."), ("secure", "auth.cookie-secure", "Secure isn't set.")):
            if not re.search(rf"\b{flag}\b\s*(?::\s*(?!false)|[,}}])", call):
                out.append(hit(rule, file, number, f"Cookie '{m.group(1)}' looks like a login cookie. {words}", conf=Confidence.MEDIUM, key=flag))
    return out


JAVA_METHOD = re.compile(r"\s*(?:(?:public|private|protected|static|final|synchronized|fun|override)\s+)+[^=;]*\([^;]*$")


def _java_random(file: File) -> list[Raw]:
    """java.util.Random close to a login, a session or a token. Elsewhere it is fine."""
    out = []
    for number, _ in search(file, r"new\s+(?:java\.util\.)?Random\(|\bMath\.random\("):
        starts = [n for n, row in enumerate(file.lines) if JAVA_METHOD.match(row)]
        first, last = max((n for n in starts if n < number), default=0), min((n for n in starts if n >= number), default=len(file.lines))
        near = "\n".join(file.lines[max(first, number - 40) : min(last, number + 80)])
        if re.search(r"remember_?me|session_?id|\btoken|\botp\b|passw(?:or)?d|\bcookie|reset_?code|api_?key|\bcaptcha", near, re.I) and not re.search(r"(?i)token\w*\s*[:=]\s*[^;\n]{0,80}(?:new Random|Math\.random)", file.lines[number - 1]):
            out.append(hit("auth.weak-random", file, number, "This generator is predictable, and the code around it handles a login, a cookie or a token.", conf=Confidence.LOW))
    return out


CHECK_NAME = r"(?:is|has|can|check|verify|validate|authenticate|authorize|require|ensure)\w*(?:auth\w*|admin|permission|access|token|user|role|login|allowed|signature|owner|session)\w*"


def _fail_open(file: File) -> list[Raw]:
    out = []
    for number, m in search(file, rf"(?:function\s+|const\s+|async\s+)({CHECK_NAME})\s*(?:=\s*(?:async\s*)?)?\(", re.I):
        body = _block(file, number, 60)
        caught = re.search(r"catch\s*(?:\([^)]*\))?\s*\{((?:[^{}]|\{[^{}]*\}){0,600})\}", body)
        if caught and re.search(r"return\s+true\b|\bnext\(\s*\)|callback\(null,\s*true", caught.group(1)):
            at = number + body[: caught.start()].count("\n")
            out.append(hit("fail.open-auth", file, at, f"When {m.group(1)}() hits an error, it lets the caller through.", symbol=m.group(1)))
        elif caught and not caught.group(1).strip():
            at = number + body[: caught.start()].count("\n")
            out.append(hit("fail.swallowed", file, at, f"{m.group(1)}() ignores its errors.", conf=Confidence.LOW, symbol=m.group(1)))
    return out


def _fail_open_py(ctx: Context) -> list[Raw]:
    import ast

    out: list[Raw] = []
    if ctx.py is None:
        return out
    for module in ctx.py.modules.values():
        file = ctx.repo.files.get(module.path)
        if file is None or file.test:
            continue
        for name, func in module.funcs.items():
            short = name.rpartition(".")[2]
            if not re.fullmatch(CHECK_NAME, short.lstrip("_"), re.I):
                continue
            for node in ast.walk(func.node):
                if not isinstance(node, ast.ExceptHandler):
                    continue
                if any(isinstance(n, ast.Return) and isinstance(n.value, ast.Constant) and n.value.value is True for n in ast.walk(node)):
                    out.append(hit("fail.open-auth", file, node.lineno, f"When {short}() hits an error, it returns True.", symbol=name))
                elif len(node.body) == 1 and isinstance(node.body[0], ast.Pass):
                    out.append(hit("fail.swallowed", file, node.lineno, f"{short}() ignores its errors.", conf=Confidence.LOW, symbol=name))
    return out


def _zip_slip(file: File) -> list[Raw]:
    """Archive entries whose own name is joined to a folder, in code that also writes files."""
    out = []
    for number, m in search(file, r"path\.(?:join|resolve)\([^)\n]*\b(entry\.(?:path|name|entryName|fileName)|header\.name|zipEntry\.\w+|file\.path)\b"):
        near = "\n".join(file.lines[max(0, number - 8) : number + 14])
        if re.search(r"unzip|yauzl|tar\b|adm-zip|zip|archive|extract", file.text, re.I) and re.search(r"write|pipe\(|mkdir", near) and not re.search(r"startsWith\(|path\.relative\(|basename\(", near):
            out.append(hit("file.zip-slip", file, number, f"The archive decides the path through {m.group(1)}, and nothing nearby keeps it inside the folder.", conf=Confidence.MEDIUM))
    return out


def _login_limit(ctx: Context) -> list[Raw]:
    logins = [r for r in ctx.routes if re.search(r"(^|[/:-])(log-?in|sign-?in|authenticate|token|password-?reset|forgot-?password|otp|verify-?code)$", r.path, re.I) and {"POST", "ANY"} & set(r.methods) and not ctx.repo.files[r.file].test]
    if not logins:
        return []
    limiter = re.compile(r"rate.?limit|throttl|slow-?down|brute|limiter|limit_req|captcha|turnstile|lockout|failed_?attempts|django.?axes|bucket4j|@upstash/ratelimit", re.I)
    for file in ctx.repo.files.values():
        if file.text and not file.copied and file.suffix not in (".md", ".lock") and file.name not in ("package-lock.json", "yarn.lock", "pnpm-lock.yaml") and limiter.search(file.text):
            return []
    first = logins[0]
    return [hit("auth.no-login-limit", first.file, first.line, f"{first.label} checks a login, and nothing in the repository limits attempts.", repo=ctx.repo, conf=Confidence.LOW, route=first.label, symbol=first.symbol)]


def _public_env(ctx: Context) -> list[Raw]:
    out, seen = [], set()
    pattern = r"\b((?:NEXT_PUBLIC|VITE|REACT_APP|EXPO_PUBLIC|NUXT_PUBLIC|GATSBY|PUBLIC)_[A-Z0-9_]*(?:SECRET|PRIVATE|SERVICE_ROLE|PASSWORD|OPENAI|ANTHROPIC|STRIPE_SK|ADMIN_KEY|ACCESS_TOKEN)[A-Z0-9_]*)\b"
    for file in ctx.repo.files.values():
        if file.text is None or file.copied or file.test or file.suffix in (".md", ".lock"):
            continue
        for number, m in search(file, pattern):
            if m.group(1) in seen or re.search(r"PUBLISHABLE|PUBLIC_KEY|SITE_KEY|ANON", m.group(1)):
                continue
            seen.add(m.group(1))
            out.append(hit("client.public-secret", file, number, f"{m.group(1)} has the prefix that makes the build copy it into the browser, and its name says it's a secret.", conf=Confidence.MEDIUM, key=m.group(1), entry="Anyone who opens the page's source"))
    return out
