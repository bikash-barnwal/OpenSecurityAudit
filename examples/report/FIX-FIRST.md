# Fix first

**Act now: at least one critical weakness has strong evidence.**

7 critical, 16 high, 14 medium, 6 low

## 1. Token signature is not checked

Critical, strong evidence, 1 place

- `api/app.py:95` (SEC-001): The JWT is decoded with signature checking off (or with the 'none' algorithm allowed).

**Why it matters.** Anyone can write their own token and log in as any user. The attacker writes a token that names another user and sends it. The server reads it without checking who signed it, and treats the attacker as that user.

**What to do**

1. Use the verifying function, with a fixed algorithm and your key.
2. Check expiry, issuer and audience.

**How to check it.** Change one letter in a token. The answer has to be 401.

## 2. Privileged workflow runs a stranger's code

Critical, strong evidence, 1 place

- `.github/workflows/review.yml:10` (SEC-002): Job 'build' runs on pull\_request\_target with the repository's secrets, and checks out the pull request's code.

**Why it matters.** A pull request from anyone can steal the secrets and change the repository. The attacker puts commands in the untrusted field or action, and the runner executes them with the job's token and secrets.

**What to do**

1. Use the pull\_request trigger for everything that runs the change.
2. Split the job: build without secrets, then publish from the main branch.

**How to check it.** Open a test pull request from a fork that prints the names of its variables. No secret may be there.

## 3. Outside input is part of the SQL text

Critical, strong evidence, 1 place

- `api/app.py:26` (SEC-003): Outside input (web request (request.args)) reaches cursor.execute() and nothing on the way makes it safe.

**Why it matters.** The attacker reads or changes data across the database. An attacker sends a crafted value in this input. It arrives at the call unchanged and is read as part of the command, query, path or page.

**What to do**

1. Pass the value as a parameter (\$1, ?, %s) and never join it into the text.
2. Pick column and table names from a fixed list, since they can't be parameters.

**How to check it.** Send a single quote. The answer has to be a normal result or a clean 400, not a database error.

## 4. Outside input reaches a shell command

Critical, strong evidence, 1 place

- `api/app.py:32` (SEC-004): Outside input (web request (request.args)) reaches subprocess.check\_output() and nothing on the way makes it safe.

**Why it matters.** The attacker runs commands on the server with the application's rights. An attacker sends a crafted value in this input. It arrives at the call unchanged and is read as part of the command, query, path or page.

**What to do**

1. Start the program directly with a list of arguments (execFile, subprocess.run(\[...\])), without a shell.
2. Allow only values from a fixed list or a strict pattern.
3. Refuse values that begin with a dash, because the program may read them as options.

**How to check it.** Send a value with a semicolon and a second command that only prints a word. The word must not appear.

## 5. Outside input is run as code

Critical, strong evidence, 1 place

- `api/app.py:37` (SEC-005): Outside input (web request (request.args)) reaches eval() and nothing on the way makes it safe.

**Why it matters.** The attacker runs code inside the application. An attacker sends a crafted value in this input. It arrives at the call unchanged and is read as part of the command, query, path or page.

**What to do**

1. Remove eval or exec. Use a parser, or a table that maps names to functions.
2. If users need formulas, use a small expression library that has no access to the system.

**How to check it.** Send a sum such as 7\*7. The answer must not be 49.

## 6. Outside input is used as template source

Critical, strong evidence, 1 place

- `api/app.py:42` (SEC-006): Outside input (web request (request.args)) reaches flask.render\_template\_string() and nothing on the way makes it safe.

**Why it matters.** The attacker runs template expressions on the server, which often leads to code execution. An attacker sends a crafted value in this input. It arrives at the call unchanged and is read as part of the command, query, path or page.

**What to do**

1. Load templates from files only.
2. Hand the input to the template as a variable.

**How to check it.** Send the template syntax for 7\*7. The page has to show it as text.

## 7. Untrusted data is turned into live objects

Critical, strong evidence, 1 place

- `api/app.py:47` (SEC-007): Outside input (web request (request.data)) reaches pickle.loads() and nothing on the way makes it safe.

**Why it matters.** A crafted payload can run code while it is loaded. An attacker sends a crafted value in this input. It arrives at the call unchanged and is read as part of the command, query, path or page.

**What to do**

1. Read the data as JSON, or use the safe loader (yaml.safe\_load).
2. Check the shape with a schema.

**How to check it.** Send data in the old format. It has to be refused.

## 8. Outside input picks the address the server calls

High, strong evidence, 1 place

- `api/app.py:80` (SEC-008): Outside input (web request (request.args)) reaches requests.get() and nothing on the way makes it safe.

**Why it matters.** The attacker makes the server call internal services or cloud metadata. An attacker sends a crafted value in this input. It arrives at the call unchanged and is read as part of the command, query, path or page.

**What to do**

1. Allow only hosts from a fixed list.
2. Resolve the name, refuse private and link-local addresses, and connect to the address that you checked.
3. Switch redirects off, or check each new address the same way.

**How to check it.** Send http&#58;//127.0.0.1 and http&#58;//169.254.169.254. Both have to be refused before a request goes out.

## 9. Debug mode is on

High, strong evidence, 1 place

- `api/app.py:156` (SEC-009): The app starts with debug=True, which serves an interactive Python console on errors.

**Why it matters.** Error pages show source and settings, and may offer a console that runs code. The attacker causes an error and reads source, settings or keys from the page. Some debug consoles also accept code.

**What to do**

1. Switch debug off in production, and read it from the environment with off as the default.

**How to check it.** Open an address that doesn't exist. The page must not show code or settings.

## 10. Key that signs logins is written in the code

High, strong evidence, 1 place

- `api/app.py:20` (SEC-010): 'secret\_key' is set to a fixed value.

**Why it matters.** Anyone who reads the code can forge a login. Someone who has seen the code signs their own login token or session with this key. The server can't tell it from a real one.

**What to do**

1. Make a new random key of at least 32 bytes and read it from the environment.
2. Refuse to start if it is missing. Don't fall back to a default.
3. Expect every current login to end.

**How to check it.** Start the application without the setting. It has to stop with a clear message.

## After that

| Weakness | Severity | Places |
|---|---|---|
| Text from outsiders is placed in a script | high | 1 |
| All secrets are handed to one step | high | 1 |
| TLS certificate check is off | high | 1 |
| Security check allows access when it fails | high | 1 |
| Outside input picks a file path | high | 1 |
| XML parser follows external entities | high | 1 |
| Outside input is part of an LDAP filter | high | 1 |
| Outside input is part of an XPath query | high | 1 |
| Link in an email is built from the Host header | high | 1 |
| Password hashed with a fast function | high | 1 |
| Privileged workflow uses files from an untrusted run | high | 1 |
| Pull requests run on your own runner | high | 1 |
| Route changes data without a login check | high | 1 |
| Any website may call this API with cookies | medium | 1 |
| Job token can write to everything | medium | 1 |
| Third-party action isn't fixed to a commit | medium | 1 |
| Outside input is placed in a page unescaped | medium | 1 |
| Outside input picks where the visitor is sent | medium | 1 |
| Outside input is compiled as a pattern | medium | 1 |
| No lockfile for this manifest | medium | 1 |
| Login token never expires | medium | 1 |
| Predictable random value used for security | medium | 1 |
| Workflow runs with secrets when an outsider acts | medium | 1 |
| Archive can write outside its folder | medium | 1 |
| File made writable for everyone | medium | 1 |
| Workflow weakness found by zizmor | medium | 1 |
| Password or token is written to the log | medium | 1 |

## How to read this

- **Strong evidence** means the audit followed the flaw in the code. **Possible** means a person has to look first.
- Try the checks on a test system that you own.
- No finding doesn't mean no flaw. Business rules and the live cloud account need a person.
- Every detail and the full list are in OpenSecurityAudit.md.
