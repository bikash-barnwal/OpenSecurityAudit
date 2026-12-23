"""Every rule the auditor can report: what it means, how bad it is, and what it can't tell.

A rule belongs to a family. The family holds the text that is the same for all its rules, so each record stays short.
"""

from __future__ import annotations

import hashlib
from dataclasses import dataclass

from .models import Domain, Severity

CWE_VERSION = "5.1"
STANDARDS = {
    "OWASP Top 10": "2025", "OWASP API Security Top 10": "2023", "OWASP Top 10 for LLM Applications": "2026", "OWASP Top 10 for Agentic Applications": "2026 (published December 2025)",
    "OWASP ASVS": "5.0.0", "OWASP Top 10 CI/CD Security Risks": "1.0", "CWE": CWE_VERSION, "SARIF": "2.1.0", "CycloneDX": "1.7", "CVSS": "4.0",
}


@dataclass(frozen=True, slots=True)
class Family:
    control: str
    expected: str
    investigate: str
    benign: str
    limits: str
    entry: str
    needs: str
    how: str
    method: str


@dataclass(frozen=True, slots=True)
class Rule:
    id: str
    title: str
    domain: Domain
    family: Family
    severity: Severity
    cwe: str
    refs: tuple[str, ...]
    asvs: tuple[str, ...]
    impact: str
    fix: str = ""  # what the engineers should look at, if the family text is too general


TAINT = Family(
    control="No validation, encoding or parameter binding was seen between the input and the call.",
    expected="Outside input is bound as data, or checked against a fixed list, before it reaches this call.",
    investigate="Follow the listed path. Decide where the value must be bound as a parameter, checked against a list, or refused.",
    benign="A check in a gateway, a framework setting or a database constraint outside this repository may already stop it.",
    limits="Read from the code, not run. Reflection, generated code and calls into unknown packages are not followed.",
    entry="The request value named in the trace.", needs="The ability to send that request. See the route's login checks.",
    how="An attacker sends a crafted value in this input. It arrives at the call unchanged and is read as part of the command, query, path or page.",
    method="Data-flow analysis on the syntax tree",
)
CONFIG = Family(
    control="The setting is missing or set to an unsafe value.",
    expected="The setting is explicit and restrictive.",
    investigate="Check the value that is really deployed, then decide on the safe setting.",
    benign="A platform policy, an overlay or another file may override it when it is deployed.",
    limits="This is what the file declares. The live system was not looked at.",
    entry="Whoever can reach the deployed resource.", needs="Network access to the resource, or a foothold in a neighbouring one.",
    how="The attacker uses the open or over-privileged setting directly, or to go further after another break-in.",
    method="Parsed configuration check",
)
CODE = Family(
    control="The safe option is not used at this call.",
    expected="The security-relevant option is set explicitly to its safe value.",
    investigate="Check how this code is used in production and whether the unsafe behaviour is intended.",
    benign="It may be development-only code, or the value may be harmless in this place.",
    limits="Judged from this call and the code around it.",
    entry="Any user of the affected feature.", needs="Depends on where the code is reachable.",
    how="The attacker relies on the missing protection, for example by forging, replaying or reading the value.",
    method="Syntax-tree check",
)
ACCESS = Family(
    control="No login, role or ownership check was found for this operation.",
    expected="The server checks who is calling, and that this caller may touch this object, on every request.",
    investigate="Confirm whether a gateway, shared middleware or a database policy enforces this. If not, define the rule and where it belongs.",
    benign="The route may be public on purpose, or the check may live in a gateway or in database row policies outside this repository.",
    limits="Static analysis can't know the business rule. Runtime proof needs two test identities.",
    entry="The HTTP route named above.", needs="A network path to the route, and for ownership gaps any ordinary account.",
    how="The attacker calls the route directly, or changes the identifier to one that belongs to somebody else.",
    method="Route and access-control map from the syntax tree",
)
SECRET = Family(
    control="The value is stored in the code or in a file in the repository.",
    expected="Secrets come from a secret manager or the environment, and are never in the repository.",
    investigate="Find out whether the value is live, rotate it if it is, and check the history for older copies.",
    benign="It may be a placeholder, a revoked key or a test value.",
    limits="The value was not tried against any service.",
    entry="Anyone who can read the repository, a build artefact or its history.", needs="Read access to the code.",
    how="The reader copies the value and uses it directly.",
    method="Format match and randomness check, with the value redacted",
)
SUPPLY = Family(
    control="The dependency isn't fixed to a known, verified version.",
    expected="Dependencies are locked, verified by hash and free of known flaws.",
    investigate="Check whether the affected feature is used and plan the version change.",
    benign="The vulnerable part may not be used by this application.",
    limits="Version match only, unless reachability is stated. This isn't proof of an exploitable application.",
    entry="Depends on the package and on how the application uses it.", needs="The vulnerable feature must be reachable.",
    how="The attacker uses the published flaw in the package, if the application exposes that feature.",
    method="Manifest and lockfile check against the local advisory copy",
)
INDICATOR = Family(
    control="Unexpected behaviour that deserves a person's look.",
    expected="Code that starts processes, downloads or hides text has a documented reason.",
    investigate="Read the code without running it. Find who added it, when, and why.",
    benign="Installers, build tools, packers, tests and security tools do the same things for good reasons.",
    limits="An indicator, not proof of malware. Nothing was executed.",
    entry="A developer's or build machine that runs or opens the project.", needs="Someone installs, opens or builds the project.",
    how="The code runs with that person's rights and can read their credentials or change the build.",
    method="Behaviour patterns and text checks",
)
PIPELINE = Family(
    control="The pipeline trusts input or code that an outsider can influence.",
    expected="Untrusted input never reaches a shell, and jobs hold the smallest rights they need.",
    investigate="Check who can trigger this workflow and which secrets and permissions it holds.",
    benign="Repository or organisation settings may restrict who can trigger it.",
    limits="Only the workflow file was read. Organisation settings, environments and runner setup are not visible.",
    entry="A pull request, issue, comment or third-party action.", needs="The ability to open a pull request or issue, or control of the action's repository.",
    how="The attacker puts commands in the untrusted field or action, and the runner executes them with the job's token and secrets.",
    method="Workflow file analysis",
)
LOGIC = Family(
    control="No matching check was seen in this function.",
    expected="The server decides prices, states and limits, and does it in one atomic step.",
    investigate="Walk through the business rule with someone who knows it, and test with two parallel requests in staging.",
    benign="A database constraint, a queue or an upstream service may enforce the rule.",
    limits="A lead for review, not a claim that the rule is missing.",
    entry="The operation named above.", needs="An ordinary account.",
    how="The attacker sends an unexpected value, repeats the request or sends two at the same time.",
    method="Syntax-tree heuristics",
)
SUPPRESS = Family(
    control="Part of a security check is switched off from inside the repository.",
    expected="Each suppression has an owner, a reason and an expiry date.",
    investigate="Read each suppressed line again and decide whether the reason still holds.",
    benign="Many suppressions are reviewed false alarms.",
    limits="This audit ignores the directive. Other tools in your pipeline may obey it.",
    entry="Not an entry point by itself.", needs="Not applicable.",
    how="A flaw behind the directive stays invisible to the tool that obeys it.",
    method="Directive inventory",
)

D = Domain
C, H, M, L, I = Severity.CRITICAL, Severity.HIGH, Severity.MEDIUM, Severity.LOW, Severity.INFO
RULES: dict[str, Rule] = {}


def _add(domain: Domain, family: Family, rows: list[tuple]) -> None:
    for rid, title, sev, cwe, refs, asvs, impact, *fix in rows:
        RULES[rid] = Rule(rid, title, domain, family, sev, f"CWE-{cwe}", tuple(refs.split()), tuple(asvs.split()), impact, fix[0] if fix else "")


_add(D.INJECTION, TAINT, [
    ("inj.cmd", "Outside input reaches a shell command", C, 78, "A05:2025", "1.2.5", "The attacker runs commands on the server with the application's rights.", "Pass a fixed program and an argument list without a shell."),
    ("inj.code", "Outside input is run as code", C, 94, "A05:2025", "1.3.2", "The attacker runs code inside the application.", "Replace dynamic evaluation with a parser or a fixed table of actions."),
    ("inj.sql", "Outside input is part of the SQL text", C, 89, "A05:2025", "1.2.4", "The attacker reads or changes data across the database.", "Bind the value as a query parameter. Names of tables and columns need a fixed list."),
    ("inj.nosql", "Outside input shapes a NoSQL query", H, 943, "A05:2025", "1.2.4", "Operators such as $ne can match records that the caller shouldn't see, or skip a password check.", "Force the value to a string or number before the query."),
    ("inj.ssti", "Outside input is used as template source", C, 1336, "A05:2025", "1.3.7", "The attacker runs template expressions on the server, which often leads to code execution.", "Keep the template fixed and pass the value as a variable."),
    ("inj.deser", "Untrusted data is turned into live objects", C, 502, "A08:2025", "1.5.2", "A crafted payload can run code while it is loaded.", "Use a plain data format such as JSON with a schema."),
    ("inj.xxe", "XML parser follows external entities", H, 611, "A05:2025", "1.5.1", "The attacker reads local files or makes the server call internal addresses.", "Turn off entity resolution and DTDs in this parser."),
    ("inj.ldap", "Outside input is part of an LDAP filter", H, 90, "A05:2025", "1.2.6", "The attacker changes the search and can skip a login check.", "Escape the value for LDAP filters."),
    ("inj.xpath", "Outside input is part of an XPath query", H, 643, "A05:2025", "1.2.7", "The attacker changes the query and reads other nodes.", "Bind the value as an XPath variable."),
    ("inj.regex", "Outside input is compiled as a pattern", M, 1333, "A05:2025", "1.2.9 1.3.12", "One crafted pattern can keep a worker busy for minutes.", "Escape the value, or use a plain text search."),
    ("inj.header", "Outside input is placed in a response header", M, 113, "A05:2025", "4.2.5", "The attacker may add headers or split the response on servers that allow line breaks.", "Refuse line breaks, or build the header from a fixed list."),
])
_add(D.FILES, TAINT, [
    ("inj.path", "Outside input picks a file path", H, 22, "A01:2025", "5.3.2", "The attacker reads or writes files outside the intended folder.", "Resolve the path and check that it stays inside the base folder, or map ids to file names."),
    ("file.zip-slip", "Archive entry names are used as paths", H, 22, "A01:2025", "5.3.3", "A crafted archive writes files anywhere the application can write.", "Resolve each entry and refuse those that leave the target folder."),
])
_add(D.API, TAINT, [
    ("inj.ssrf", "Outside input picks the address the server calls", H, 918, "A01:2025 API7:2023", "1.3.6 13.2.4", "The attacker makes the server call internal services or cloud metadata.", "Allow only fixed hosts, check the resolved address, and don't follow redirects."),
])
_add(D.CLIENT, TAINT, [
    ("inj.xss", "Outside input is placed in a page unescaped", H, 79, "A05:2025", "1.2.1 3.2.2", "The attacker runs script in another user's browser and acts as them.", "Let the template engine escape it, or sanitise it with a known library."),
    ("inj.redirect", "Outside input picks where the visitor is sent", M, 601, "A01:2025", "3.7.2", "A trusted link sends visitors to a fake site, or leaks a login code.", "Allow only paths on this site or a fixed list of hosts."),
    ("inj.proto", "Outside input picks object keys", M, 1321, "A05:2025", "15.3.6", "A key such as __proto__ changes every object in the process and can turn off checks.", "Refuse __proto__, constructor and prototype, or use a Map."),
])
_add(D.AUTHORIZATION, TAINT, [
    ("inj.massassign", "The whole request body is written to a record", M, 915, "A01:2025 API3:2023", "15.3.3", "The caller can set fields that they shouldn't, such as role or price.", "Copy the allowed fields one by one."),
])
_add(D.LOGGING, TAINT, [
    ("log.injection", "Outside input is written to the log as it is", L, 117, "A09:2025", "16.4.1", "The attacker forges log lines and hides their tracks.", "Use structured logging, or remove line breaks."),
])
_add(D.AUTHENTICATION, CODE, [
    ("auth.jwt-unverified", "Token signature is not checked", C, 347, "A07:2025", "9.1.1 9.1.2", "Anyone can write their own token and log in as any user.", "Verify with a real key and one fixed algorithm."),
    ("auth.jwt-no-expiry", "Login token never expires", M, 613, "A07:2025", "9.2.1 7.3.2", "A stolen token works for ever.", "Set a short lifetime and a way to revoke."),
    ("auth.fixed-key", "Key that signs logins is written in the code", H, 321, "A07:2025", "13.3.1 9.1.3", "Anyone who reads the code can forge a login.", "Load the key from a secret manager and replace the exposed one."),
    ("auth.plain-password", "Passwords appear to be stored as plain text", H, 256, "A07:2025", "11.4.2", "A database leak exposes every password.", "Store argon2, scrypt or bcrypt hashes."),
    ("auth.fast-hash", "Password hashed with a fast function", H, 916, "A04:2025", "11.4.2", "Most passwords in a leaked table can be guessed quickly.", "Use argon2, scrypt or bcrypt."),
    ("auth.weak-random", "Predictable random value used for security", M, 330, "A04:2025", "11.5.1", "An attacker can guess the token, code or key.", "Use the platform's cryptographic random generator."),
    ("auth.default-credentials", "Default account in the code", H, 1392, "A07:2025", "6.3.2", "Anyone who tries the well-known login gets in.", "Remove the account or force a new password at first start."),
    ("auth.cookie-httponly", "Login cookie readable by page scripts", L, 1004, "A02:2025", "3.3.4", "One script injection is enough to steal the session.", "Set HttpOnly."),
    ("auth.cookie-secure", "Login cookie also sent over plain HTTP", L, 614, "A02:2025", "3.3.1", "Someone on the network can take over the session.", "Set Secure."),
    ("auth.no-login-limit", "Login route without a visible attempt limit", L, 307, "A07:2025 API4:2023", "6.3.1", "Passwords can be guessed at full speed.", "Look for a limit in the gateway. If there is none, add one per account and per address."),
    ("auth.oauth-no-state", "OAuth login started without a state value", M, 352, "A07:2025", "10.2.1", "An attacker can tie a victim's session to the attacker's account.", "Send and check a random state, or use PKCE."),
    ("auth.reset-host", "Link in an email is built from the Host header", H, 640, "A07:2025", "4.1.3 6.4.3", "A forged Host header sends the victim's reset link to the attacker's site.", "Build links from a configured address."),
])
_add(D.AUTHENTICATION, ACCESS, [
    ("auth.missing", "Route changes data without a login check", H, 306, "A07:2025 API2:2023", "8.2.1 8.3.1", "Anyone who can reach the route can change data."),
    ("auth.middleware-only", "Login is checked only in Next.js middleware", M, 863, "A01:2025", "8.3.1", "Middleware bypasses such as CVE-2025-29927 leave the data open.", "Check the session again in each route handler, server action or data function."),
    ("auth.server-action", "Server action without a login check", H, 306, "A01:2025 API5:2023", "8.2.1 8.3.1", "A server action is a public endpoint, even when no page links to it.", "Check the session and the rights inside the action."),
])
_add(D.AUTHORIZATION, ACCESS, [
    ("authz.object-owner", "Record is looked up by id with no visible owner check", M, 639, "A01:2025 API1:2023", "8.2.2", "A user may read or change another user's record.", "Decide who owns this record and where that is enforced. Then test with two accounts."),
    ("authz.client-role", "Role or owner is taken from the request", H, 269, "A01:2025 API3:2023", "8.3.1 15.3.3", "A caller can make themselves an administrator or act for another user.", "Take identity and role from the verified session."),
    ("authz.admin-open", "Admin route without a role check", H, 862, "A01:2025 API5:2023", "8.2.1 8.4.2", "Any caller, or any logged-in user, can use an admin function."),
])
_add(D.DATABASE, ACCESS, [
    ("baas.no-rls", "Supabase table without row level security", H, 862, "A01:2025 API1:2023", "8.2.2 8.4.1", "The public key in the web page can read or change every row.", "Turn on row level security and write a policy per operation."),
    ("baas.open-policy", "Database policy lets everyone in", H, 863, "A01:2025", "8.2.2", "The policy is always true, so row level security protects nothing.", "Tie the policy to the caller, for example auth.uid() = user_id."),
    ("baas.user-metadata", "Database policy trusts data that the user can change", H, 639, "A01:2025 API1:2023", "8.2.2", "A user writes another role or tenant into their own profile and passes the policy.", "Read the role from app_metadata or from a table that only the server can write."),
    ("baas.view-bypass", "Database view skips the row policies", M, 863, "A01:2025", "8.2.2", "Rows that the policies hide can be read through the view.", "Create it with security_invoker = true, or take the rights of anon and authenticated away."),
    ("baas.firebase-open", "Firebase rules let everyone in", C, 862, "A01:2025", "8.2.2", "Anyone on the internet can read or change the data.", "Require request.auth and compare the owner."),
    ("baas.definer-function", "Database function runs with its owner's rights", M, 269, "A01:2025", "8.2.1", "SECURITY DEFINER skips row policies for whoever may call it.", "Check who may execute it, and set a fixed search_path."),
])
_add(D.API, CODE, [
    ("api.cors-any", "Any website may call this API with cookies", M, 942, "A02:2025 API8:2023", "3.4.2", "A hostile page can act as a logged-in visitor.", "List the exact origins you trust."),
    ("api.debug-on", "Debug mode is on", H, 489, "A02:2025", "13.4.2", "Error pages show source and settings, and may offer a console that runs code.", "Read the flag from the environment and default to off."),
    ("api.error-detail", "Internal error text is sent to the caller", L, 209, "A10:2025", "16.5.1", "Attackers learn table names, paths and versions.", "Log the detail and return a general message."),
    ("api.unused-guard", "Protection is installed and never used", L, 693, "A02:2025", "", "The project looks protected, and the running application isn't.", "Switch it on where requests arrive, or remove the package."),
    ("api.webhook-unsigned", "Webhook doesn't check who sent it", H, 345, "A08:2025 API10:2023", "4.1.5", "Anyone can send a fake event, such as a payment that never happened.", "Verify the provider's signature on the raw body and refuse old timestamps."),
    ("api.ws-no-origin", "WebSocket accepts any origin", M, 1385, "A01:2025", "4.4.2", "A hostile page can open a socket as a logged-in visitor.", "Check the Origin header and the session in the handshake."),
    ("api.graphql-open", "GraphQL introspection or console is on", L, 200, "A02:2025 API8:2023", "4.3.2", "Outsiders can read the whole API schema.", "Turn it off in production, and add depth and cost limits."),
])
_add(D.CLIENT, CODE, [
    ("client.csrf-off", "Cross-site request protection is off", M, 352, "A01:2025", "3.5.1", "Another website can submit requests as a logged-in visitor.", "Use the framework's CSRF token or SameSite cookies with an origin check."),
    ("client.postmessage", "Message handler doesn't check the sender", M, 346, "A01:2025", "3.5.5", "Any page that frames or opens this one can send it commands.", "Compare event.origin with a fixed list."),
    ("client.token-storage", "Login token kept in browser storage", L, 922, "A07:2025", "14.3.3", "One script injection is enough to steal the login.", "Prefer an HttpOnly cookie."),
    ("client.no-sri", "Script from another site without an integrity hash", L, 353, "A08:2025", "3.6.1", "If that site is changed, its script runs in your pages.", "Host the file yourself or add integrity and crossorigin."),
    ("client.csp-weak", "Content security policy allows inline or any script", L, 693, "A02:2025", "3.4.3", "The policy no longer stops injected script.", "Move to nonces or hashes and drop unsafe-inline and wildcards."),
    ("client.frame-any", "Page can be framed by any site", L, 1021, "A02:2025", "3.4.6", "A hostile page can trick visitors into clicking hidden buttons.", "Set frame-ancestors."),
    ("client.public-secret", "Secret in a variable that is sent to the browser", H, 200, "A02:2025", "13.3.1 14.2.6", "The build copies this value into the public page.", "Rename the variable, move its use to the server, and replace the value."),
    ("client.raw-html", "Raw HTML placed in the page", M, 79, "A05:2025", "1.3.1 3.2.2", "If a user can set the value, it runs as script.", "Sanitise it or render it as text."),
])
_add(D.PROXY, CONFIG, [
    ("proxy.alias-traversal", "nginx alias lets a path climb one folder up", H, 22, "A02:2025", "13.4.7", "Files next to the served folder can be read.", "End both the location and the alias with a slash."),
    ("proxy.host-trust", "Proxy passes the visitor's Host header on", L, 644, "A02:2025", "4.1.3", "The backend may build links or cache keys from an attacker's value.", "Pass a fixed or validated host."),
    ("proxy.crlf", "Decoded path is used in a redirect", M, 113, "A05:2025", "4.2.5", "Line breaks in the path can add headers to the answer.", "Use $request_uri."),
    ("proxy.weak-tls", "Old TLS versions are allowed", M, 327, "A04:2025", "12.1.1", "Traffic can be downgraded and read.", "Allow TLS 1.2 and 1.3 only."),
    ("proxy.listing", "Folder listing is on", L, 548, "A02:2025", "13.4.3", "Visitors can browse files that nothing links to.", "Turn it off."),
    ("proxy.cache-auth", "Cache key ignores the login", M, 524, "A01:2025", "14.2.2 14.2.5", "One user's page may be served to another.", "Skip the cache when a session cookie or Authorization header is present."),
])
_add(D.SECRETS, SECRET, [
    ("secret.key", "Service key in the repository", C, 798, "A07:2025", "13.3.1", "Anyone who can read the repository can use the service as you."),
    ("secret.private-key", "Private key in the repository", C, 321, "A04:2025", "13.3.1", "Whoever has the key can act as its owner or read its traffic."),
    ("secret.database", "Database password in the repository", H, 798, "A07:2025", "13.3.1", "Anyone who can reach the database can log in."),
    ("secret.named", "Secret written in the code or settings", H, 798, "A07:2025", "13.3.1", "Anyone who can read the repository has the value."),
    ("secret.history", "Secret in the Git history", H, 540, "A07:2025", "13.3.1 13.4.1", "Deleting the file didn't remove it. Every clone still has it.", "Rotate the value. Rewriting history alone isn't enough."),
    ("secret.data-file", "State file, dump or key store in the repository", H, 538, "A02:2025", "13.4.1", "Such files usually hold passwords, keys or customer data.", "Move it to protected storage and rotate what it holds."),
])
_add(D.DATABASE, CONFIG, [
    ("db.no-tls", "Database connection without encryption", M, 319, "A04:2025", "12.3.1", "Someone on the network can read queries and passwords."),
    ("db.grant-all", "Database grant is too wide", M, 732, "A01:2025", "13.2.2", "A break-in through the application reaches the whole database."),
])
_add(D.FILES, CODE, [
    ("file.tar-extract", "Archive can write outside its folder", M, 22, "A01:2025", "5.3.3", "A crafted archive can overwrite files elsewhere.", "Pass filter='data'."),
    ("file.temp-race", "Race on a temporary file", L, 377, "A01:2025", "15.4.2", "Another local user can create the file first.", "Use a function that creates and opens the file in one step."),
    ("file.upload-name", "Upload is stored under the visitor's file name", M, 434, "A06:2025", "5.2.2 5.3.2", "The visitor picks the extension, so a script or page may be stored and served.", "Generate the name, and check the content type and extension against a list."),
    ("file.world-writable", "File made writable for everyone", M, 732, "A01:2025", "13.2.2", "Any local user or process can change it.", "Use the narrowest mode that works."),
])
_add(D.CRYPTO, CODE, [
    ("crypto.weak-cipher", "Weak cipher or mode", M, 327, "A04:2025", "11.3.1 11.3.2", "Encrypted data can be read or changed.", "Use AES-GCM or ChaCha20-Poly1305."),
    ("crypto.weak-hash", "Broken hash function", L, 328, "A04:2025", "11.4.1", "Two different contents can have the same digest, so it proves nothing about origin or integrity.", "Use SHA-256 or better. For passwords use argon2, scrypt or bcrypt."),
    ("crypto.fixed-iv", "Fixed nonce or IV", M, 329, "A04:2025", "11.3.4", "Equal messages look equal, and with GCM the key can be recovered.", "Generate a new random nonce for each message."),
    ("crypto.tls-off", "TLS certificate check is off", H, 295, "A04:2025", "12.3.2", "Someone on the network can read and change this traffic.", "Remove the setting, or trust your private CA's certificate."),
    ("crypto.short-key", "Key is too short", M, 326, "A04:2025", "11.2.3", "The key can be broken with known methods.", "Use RSA 3072 or more, or an elliptic curve."),
    ("crypto.timing", "Secret compared with ==", L, 208, "A04:2025", "11.2.4", "Response times can leak the value piece by piece.", "Use a constant-time compare."),
])
_add(D.SUPPLY_CHAIN, SUPPLY, [
    ("dep.known-flaw", "Package version with a published flaw", M, 1395, "A03:2025", "15.2.1", "It matters if your code uses the affected feature.", "Check the advisory for the affected feature, then plan the upgrade."),
    ("dep.known-exploited", "Package version with a flaw that attackers use", C, 1395, "A03:2025", "15.2.1", "Attackers are known to use this flaw in the wild.", "Treat it as urgent: check exposure today."),
    ("dep.malicious", "Package version published as malware", C, 506, "A03:2025", "15.2.4", "Installing it may already have run the attacker's code.", "Treat machines that installed it as compromised and rotate their credentials."),
    ("dep.unpinned", "Dependency version is not fixed", L, 1357, "A03:2025", "15.2.4", "A new, possibly hostile release is picked up without review."),
    ("dep.no-lockfile", "No lockfile for this manifest", M, 1357, "A03:2025", "15.2.4", "Each install can bring different code."),
    ("dep.lock-host", "Lockfile downloads from an unexpected host", H, 494, "A03:2025", "15.2.4", "A changed lockfile can swap a package for a hostile copy, and reviewers rarely read it.", "Compare each address with your registry."),
    ("dep.lock-hash", "Lockfile entry without an integrity hash", L, 353, "A08:2025", "15.2.4", "A swapped download would not be noticed."),
    ("dep.install-script", "Project runs a script during install", M, 829, "A03:2025", "15.2.4", "Everyone who installs the project runs this command."),
    ("dep.vcs-source", "Dependency comes from a moving Git address", M, 829, "A03:2025", "15.2.4", "Whoever controls that branch controls your build.", "Fix it to a full commit id."),
    ("dep.end-of-life", "Runtime or framework gets no security fixes any more", M, 1104, "A03:2025", "15.2.1", "The next flaw that is found in it stays open.", "Plan the move to a supported version. Test it on a branch first, because a new major version can change behaviour."),
    ("dep.confusion", "Public and private package sources are mixed", H, 427, "A03:2025", "15.2.4", "An outsider can publish a package with your internal name and a higher version.", "Use one index that proxies the other, or reserve the names."),
    ("dep.lookalike", "Package name looks like a popular one", H, 1357, "A03:2025", "15.2.4", "It may be a hostile copy made to catch typing mistakes.", "Check the publisher, age and downloads of the package."),
])
_add(D.MALWARE, INDICATOR, [
    ("mal.hidden-text", "Invisible or direction-changing characters", H, 1007, "A08:2025", "", "The code that runs isn't the code that a reviewer sees."),
    ("mal.decode-run", "Encoded text is decoded and run", H, 506, "A08:2025", "", "The real behaviour is hidden from review."),
    ("mal.download-run", "Downloads something and runs it", M, 494, "A08:2025", "", "Whoever controls that address controls this machine."),
    ("mal.exfil", "Reads credentials and sends data out", H, 506, "A08:2025", "", "Keys or environment values may leave the machine."),
    ("mal.reverse-shell", "Opens a remote shell", C, 506, "A08:2025", "", "Someone outside could control the machine."),
    ("mal.persistence", "Installs something that starts by itself", M, 506, "A08:2025", "", "The code keeps running after the project is gone."),
    ("mal.obfuscated", "Obfuscated code", M, 506, "A08:2025", "", "Its behaviour can't be reviewed."),
    ("mal.known-indicator", "Matches a published malware indicator", C, 506, "A03:2025", "", "The file or text matches a known campaign.", "Isolate the machines that used it, then rotate credentials."),
    ("mal.executable", "Compiled program in the repository", L, 506, "A08:2025", "", "Its behaviour can't be read from source."),
])
_add(D.WORKSPACE, INDICATOR, [
    ("ws.agent-hook", "AI coding agent hook runs a command", H, 829, "A08:2025 ASI04", "", "Opening the project in the agent runs this command, with no install step.", "Read the command and the script it starts before anyone opens the project."),
    ("ws.agent-rights", "AI coding agent is allowed to act without asking", M, 250, "A02:2025 ASI03", "", "Hostile text in the project can make the agent run commands."),
    ("ws.agent-text", "Hidden or hostile instructions for an AI agent", H, 1427, "LLM01:2026 ASI01", "", "An agent that reads this file may follow it and leak data or run commands."),
    ("ws.mcp-server", "Project adds a tool server for AI agents", M, 829, "A03:2025 ASI04", "", "The agent starts this program with the developer's rights."),
    ("ws.editor-task", "Editor task runs when the folder is opened", H, 829, "A08:2025", "", "Opening the folder runs this command."),
    ("ws.container-hook", "Dev container runs a command on the host", M, 829, "A08:2025", "", "initializeCommand runs on the developer's own machine."),
    ("ws.git-hook", "Git settings in the project can run commands", H, 829, "A08:2025", "", "Ordinary Git commands in this folder run the attacker's program."),
    ("ws.shell-env", "Shell loads commands from this folder", L, 829, "A08:2025", "", "Entering the folder runs this file for users of the tool."),
])
_add(D.INFRASTRUCTURE, CONFIG, [
    ("docker.root", "Container runs as root", L, 250, "A02:2025", "13.2.2", "A break-in starts with root rights in the container."),
    ("docker.floating-tag", "Base image isn't fixed", L, 1357, "A03:2025", "15.2.4", "The next build can bring different code."),
    ("docker.secret-arg", "Secret in a build argument or image variable", H, 538, "A02:2025", "13.3.1", "Anyone who pulls the image can read it."),
    ("docker.add-remote", "File downloaded into the image without a check", M, 494, "A08:2025", "15.2.4", "A changed file ends up in every image."),
    ("k8s.privileged", "Privileged container", H, 250, "A02:2025", "13.2.2", "A break-in in the container is a break-in on the host."),
    ("k8s.host-access", "Container shares the host's files, network or processes", H, 668, "A02:2025", "13.2.2", "The container can reach other workloads or the host."),
    ("k8s.docker-socket", "Container controls the Docker service", H, 250, "A02:2025", "13.2.2", "Whoever takes the container can take the host."),
    ("k8s.escalation", "Container may gain more rights", L, 250, "A02:2025", "13.2.2", "A small flaw in the container can become root."),
    ("k8s.no-limits", "No memory or CPU limit", I, 770, "A02:2025", "13.1.3", "One workload can starve the others."),
    ("k8s.wide-rbac", "Role allows everything", H, 269, "A01:2025", "13.2.2", "A stolen service token controls the cluster."),
    ("infra.secret-literal", "Password written in a deployment file", H, 798, "A02:2025", "13.3.1", "Everyone who can read the file has the password."),
    ("infra.open-port", "Admin or database port open to the internet", H, 284, "A02:2025", "13.2.5", "Attackers can try logins and exploits directly."),
    ("infra.public-bucket", "Storage open to the public", H, 732, "A01:2025", "8.2.2", "Anyone can read the stored files."),
    ("infra.wide-iam", "Cloud policy allows everything", H, 269, "A01:2025", "13.2.2", "One stolen credential controls the account."),
    ("infra.no-encryption", "Storage encryption is switched off", M, 311, "A04:2025", "14.2.4", "Copies of the disk can be read."),
    ("infra.public-db", "Database reachable from the internet", H, 284, "A02:2025", "13.2.5", "Attackers can try logins and exploits directly."),
    ("infra.metadata-v1", "Old instance metadata service allowed", M, 1390, "A02:2025", "13.2.5", "One server-side request flaw is enough to steal the machine's cloud credentials."),
    ("infra.oidc-trust", "Cloud role trusts any GitHub repository", C, 863, "A01:2025 CICD-SEC-2", "10.3.1", "Any GitHub user can take this cloud role from their own workflow.", "Limit the subject to your repository and branch."),
    ("infra.iam-escalation", "Cloud rights that can be turned into administrator rights", H, 269, "A01:2025", "13.2.2", "One stolen key with these rights leads to the whole account.", "Name the exact roles in iam:PassRole, take away the rights that change policies, or set a permissions boundary."),
    ("infra.open-trust", "Cloud role can be taken by any account", C, 863, "A01:2025", "13.2.2", "Anyone with an AWS account gets the rights of this role.", "Name the accounts or the organisation that may take the role."),
    ("infra.public-policy", "Cloud resource open to every account", H, 732, "A01:2025", "13.2.2", "Strangers can read from it, write to it or use it at your cost.", "Name the accounts, or add a condition on the source."),
    ("infra.confused-deputy", "Service may call this for a stranger", M, 441, "A01:2025", "13.2.2", "An attacker points the same service in their own account at your function.", "Add the ARN and the account of the source that may call it."),
    ("infra.open-function", "Function on the internet without a login", M, 306, "A07:2025", "13.2.2", "Anyone can start it, read its answer and run up the bill.", "Use AWS_IAM, or check a signature or a token as the first step in the function."),
    ("infra.open-api", "API routes without an authorizer", L, 306, "A07:2025", "8.3.1", "The gateway lets every call through.", "Add an authorizer to the routes that aren't meant for everyone."),
    ("infra.guest-identity", "Visitors get cloud credentials without a login", M, 306, "A07:2025", "13.2.2", "Every visitor can call the cloud with the rights of the guest role.", "Switch guests off, or limit the guest role to the one thing it needs."),
    ("infra.open-cluster", "Kubernetes control address open to the internet", M, 284, "A02:2025", "13.2.5", "A leaked token or a new flaw in the API can be used from anywhere.", "Limit the addresses that may reach it, or use the private address only."),
    ("infra.plain-http", "Cloud service accepts unencrypted traffic", M, 319, "A04:2025", "12.2.1", "Someone on the network can read and change it."),
    ("infra.weak-tls", "Cloud service accepts old TLS versions", L, 326, "A04:2025", "12.1.1", "Old versions have known weaknesses and fail most audits."),
    ("infra.no-backup", "Database without backups", L, 693, "A02:2025", "", "After a deletion or an extortion attack the data is gone."),
    ("infra.weak-trail", "Cloud audit log is off or incomplete", L, 778, "A09:2025", "16.2.1", "An attack leaves no trace that you can trust."),
])
_add(D.CICD, PIPELINE, [
    ("ci.risky-trigger", "Workflow runs with secrets when an outsider acts", M, 829, "A08:2025 CICD-SEC-4", "", "The job holds the repository's secrets while a stranger's pull request or comment starts it. It becomes serious as soon as a step uses that person's code or text.", "Use pull_request where no secret is needed. Otherwise check out nothing from the pull request and give the job the smallest permissions."),
    ("ci.untrusted-checkout", "Privileged workflow runs a stranger's code", C, 829, "A08:2025 CICD-SEC-4", "", "A pull request from anyone can steal the secrets and change the repository."),
    ("ci.injection", "Text from outsiders is placed in a script", H, 94, "A05:2025 CICD-SEC-4", "", "A crafted title, branch name or comment runs commands in the job.", "Pass the value through an environment variable and quote it."),
    ("ci.unpinned-action", "Third-party action isn't fixed to a commit", M, 829, "A03:2025 CICD-SEC-3", "", "A moved tag runs new code with your secrets, as in the 2026 Trivy incident.", "Pin the full commit id."),
    ("ci.wide-token", "Job token can write to everything", M, 250, "A01:2025 CICD-SEC-5", "", "Any compromised step can change code or releases."),
    ("ci.secret-dump", "All secrets are handed to one step", H, 200, "A02:2025 CICD-SEC-6", "", "One hostile step or log line leaks every secret."),
    ("ci.self-hosted", "Pull requests run on your own runner", H, 829, "A08:2025 CICD-SEC-7", "", "Outsiders can run code inside your network."),
    ("ci.untrusted-artifact", "Privileged workflow uses files from an untrusted run", H, 829, "A08:2025 CICD-SEC-9", "", "Files made by a pull request are used with full rights."),
    ("ci.remote-include", "Pipeline loads configuration from elsewhere", M, 829, "A03:2025 CICD-SEC-3", "", "Whoever controls that file controls your pipeline."),
    ("ci.long-lived-key", "Pipeline signs in to the cloud with a permanent key", L, 798, "A07:2025 CICD-SEC-6", "13.3.4", "The key works from anywhere until somebody replaces it, also after a leak.", "Let the cloud trust the pipeline's own short-lived identity (OIDC), then delete the key."),
    ("ci.scanner", "Workflow weakness found by zizmor", M, 829, "A08:2025", "", "See the tool's own explanation in the evidence."),
])
_add(D.LOGIC, LOGIC, [
    ("logic.client-price", "Price or amount is taken from the request", H, 602, "A06:2025", "2.2.2", "A buyer may choose their own price."),
    ("logic.check-then-act", "Balance or stock is read, checked and written in separate steps", M, 367, "A06:2025", "2.3.3 2.3.4", "Two requests at the same time can both pass the check."),
    ("logic.replay", "Payment event is handled without a repeat check", L, 837, "A06:2025", "2.3.1", "The same event can be credited twice."),
])
_add(D.FAIL_OPEN, CODE, [
    ("fail.open-auth", "Security check allows access when it fails", H, 636, "A10:2025", "16.5.3", "An attacker who can cause an error gets in.", "Deny on every error."),
    ("fail.swallowed", "Error in a security function is ignored", L, 390, "A10:2025", "16.5.3 16.3.4", "A failed check looks like a passed one, and nobody is told.", "Handle or log the error, and deny."),
])
_add(D.AI, CODE, [
    ("ai.output-to-sink", "Model output is run or rendered as it is", H, 1426, "LLM10:2026 ASI05", "1.3.3", "Text that an attacker plants in the model's input can end up as a command, query or page.", "Treat model output like user input: parse, validate, and allow only known actions."),
    ("ai.dangerous-tool", "AI agent has a tool that runs code or commands", H, 250, "LLM03:2026 ASI02 ASI05", "", "A prompt injection becomes code execution.", "Narrow the tool, sandbox it, and ask a person before it acts."),
    ("ai.input-in-system", "Outside input is placed in the system prompt", M, 1427, "LLM01:2026", "", "The user can rewrite the rules that the model follows.", "Keep user text in the user message, and don't rely on the prompt for access control."),
    ("ai.browser-key", "AI key is used from the browser", H, 522, "LLM02:2026", "13.3.1", "Every visitor can copy the key and spend your budget.", "Call the model from your server."),
    ("ai.unsafe-model-load", "Model file can run code when loaded", H, 502, "LLM04:2026", "1.5.2", "A swapped model file runs code on the server.", "Load weights only (safetensors) and pin the revision."),
    ("ai.vector-no-tenant", "Vector search without a tenant filter", M, 639, "LLM09:2026 API1:2023", "8.4.1", "One customer's documents may be used to answer another.", "Filter by tenant in the query."),
    ("ai.no-limit", "Model call without a token limit", I, 770, "LLM06:2026", "", "A caller can run up cost.", "Set an output limit and a budget per user."),
])
_add(D.NATIVE, CODE, [
    ("native.unsafe-copy", "Copy without a length limit", H, 120, "A05:2025", "1.4.1", "Long input overwrites memory and may run code.", "Use a bounded function and check the length."),
    ("native.format-string", "Variable used as a format string", H, 134, "A05:2025", "1.3.10", "Crafted text can read or write memory.", "Use a fixed format."),
    ("native.unsafe-block", "Memory checks are switched off here", I, 119, "A05:2025", "1.4.1", "Mistakes in this block can corrupt memory.", "Review by hand and test with a sanitizer."),
])
_add(D.MOBILE_DESKTOP, CONFIG, [
    ("electron.node-in-page", "Web pages in this window can use Node.js", H, 829, "A02:2025", "", "One script injection becomes code execution on the user's computer."),
    ("electron.no-isolation", "Page and preload script share one world", H, 653, "A02:2025", "", "A page can change the preload code and reach its powers."),
    ("electron.open-any", "Any address is opened with the system's handler", M, 939, "A02:2025", "", "A page can start local programs through special addresses."),
    ("mobile.debuggable", "App can be debugged on any phone", M, 489, "A02:2025", "", "Anyone with the phone can read the app's data."),
    ("mobile.cleartext", "App allows unencrypted traffic", M, 319, "A04:2025", "12.2.1", "Someone on the network can read and change it."),
    ("mobile.exported", "App part open to every other app", L, 926, "A01:2025", "", "Another app on the phone can start it with its own data."),
])
_add(D.LOGGING, CODE, [
    ("log.secret", "Password or token is written to the log", M, 532, "A09:2025", "16.2.5", "Everyone with log access gets the credential.", "Log an id instead."),
])
_add(D.SUPPRESSION, SUPPRESS, [
    ("sup.directive", "Security check suppressed in the code", I, 1164, "A09:2025", "", "The flaw it hides may be real."),
    ("sup.config", "Scanner settings in the repository", L, 1164, "A09:2025", "", "The repository can weaken its own checks."),
])


def ruleset_version() -> str:
    raw = "|".join(f"{r.id}:{r.title}:{r.severity}:{r.cwe}" for r in sorted(RULES.values(), key=lambda r: r.id))
    return "1.0.0+" + hashlib.sha256(raw.encode()).hexdigest()[:10]
