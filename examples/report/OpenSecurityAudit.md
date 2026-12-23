# Security audit report

Target `/tmp/shop`, scan `20261223025226-2f9eacbb`

> This is an audit only. Nothing in the audited folder was changed and none of its code was run. A report with no findings doesn't prove that the software is safe.

Short on time? FIX-FIRST.md is one page with the most urgent work, and what to do about it.

## 1. Audit Metadata, Authorization Scope, and Reproducibility

| | |
|---|---|
| Scan id | `20261223025226-2f9eacbb` |
| Auditor | OpenSecurityAudit 1.2.0, record format 1.0.0 |
| Started and finished | 2026-12-23T02:52:26+00:00 to 2026-12-23T02:52:38+00:00 (8.7 seconds) |
| Profile | standard |
| Commit | not a Git checkout |
| Git history | skipped: ask for it with --include-git-history |
| Rules | 180 rules, version `1.0.0+7e281d84ac` |
| Advisory copy | built 2026-12-22T13:05:12+00:00, newest advisory 2026-12-22, 0 days old |
| Sandbox | enforced: limits, namespaces, read\_only\_mount, no\_new\_privileges, landlock, capabilities\_dropped, seccomp |
| Network during the code audit | blocked, and the block was tested |
| Digest of the folder before | `d15d7861e782ef1c0a1794031fa8b2546b0e7948cabf20eeb3e2ecf03eef935f` |
| Digest of the folder after | `d15d7861e782ef1c0a1794031fa8b2546b0e7948cabf20eeb3e2ecf03eef935f` |
| Folder unchanged | yes |
| Machine | Linux 6.6.87.2-microsoft-standard-WSL2 x86\_64, Python 3.12.3 |
| Permission for live tests | none given, and none needed: no request was sent to any system |

Scanners:

- opengrep: missing, opengrep is not installed.
- semgrep 1.190.0: ready, matches the shipped lock
- bandit 1.9.4: ready, matches the shipped lock
- zizmor 1.33.1: ready, matches the shipped lock

Standards used: OWASP Top 10 2025, OWASP API Security Top 10 2023, OWASP Top 10 for LLM Applications 2026, OWASP Top 10 for Agentic Applications 2026 (published December 2025), OWASP ASVS 5.0.0, OWASP Top 10 CI/CD Security Risks 1.0, CWE 5.1, SARIF 2.1.0, CycloneDX 1.7, CVSS 4.0.

## 2. Executive Summary and Risk Posture

**Act now: at least one critical weakness has strong evidence.**

| Severity | Strong evidence | Possible, needs a look | Total |
|---|---|---|---|
| critical | 7 | 0 | 7 |
| high | 11 | 5 | 16 |
| medium | 7 | 7 | 14 |
| low | 0 | 6 | 6 |
| informational | 0 | 0 | 0 |

Severity says how bad it would be. Confidence says how sure the audit is. They are separate on purpose.

Most urgent:

1. SEC-001 Token signature is not checked in `api/app.py:95`: The JWT is decoded with signature checking off (or with the 'none' algorithm allowed).
2. SEC-002 Privileged workflow runs a stranger's code in `.github/workflows/review.yml:10`: Job 'build' runs on pull\_request\_target with the repository's secrets, and checks out the pull request's code.
3. SEC-003 Outside input is part of the SQL text in `api/app.py:26`: Outside input (web request (request.args)) reaches cursor.execute() and nothing on the way makes it safe.
4. SEC-004 Outside input reaches a shell command in `api/app.py:32`: Outside input (web request (request.args)) reaches subprocess.check\_output() and nothing on the way makes it safe.
5. SEC-005 Outside input is run as code in `api/app.py:37`: Outside input (web request (request.args)) reaches eval() and nothing on the way makes it safe.

## 3. Repository Inventory, Architecture, and Trust Boundaries

| | |
|---|---|
| Files read | 4, 0.0 MB |
| Languages | Python (1) |
| Frameworks | Flask |
| Package managers | none |
| Packages | 0 |
| Data stores | none recognised |
| AI | none recognised |
| Outside services | none recognised |
| HTTP routes | 20 |

- CI pipelines: `.github/workflows/after.yml`, `.github/workflows/review.yml`

Trust boundaries that the files show:

```mermaid
flowchart LR
  U["Visitors"]
  A["Application: Flask"]
  U -->|20 routes| A
```

1 of 20 routes have a check that this audit recognises. Routes without one:

- `ANY /user` in `api/app.py:25`
- `ANY /ping` in `api/app.py:31`
- `ANY /calc` in `api/app.py:36`
- `ANY /hello` in `api/app.py:41`
- `POST /load` in `api/app.py:46`
- `POST /xml` in `api/app.py:51`
- `ANY /people` in `api/app.py:57`
- `ANY /find` in `api/app.py:63`
- `ANY /match` in `api/app.py:69`
- `ANY /file` in `api/app.py:74`
- `ANY /fetch` in `api/app.py:79`
- `ANY /greet` in `api/app.py:84`
- `ANY /next` in `api/app.py:89`
- `ANY /token` in `api/app.py:94`
- `ANY /reset` in `api/app.py:104`
- `POST /register` in `api/app.py:111`
- `POST /unpack` in `api/app.py:121`
- `ANY /proxy` in `api/app.py:143`
- `ANY /broken` in `api/app.py:148`

- Assumption: every route can be reached from outside, unless a file shows otherwise.

## 4. Security Coverage and Suppression Audit

"CompletedNoFindings" means that these checks saw nothing. It doesn't mean that nothing is there.

### Security domains

| Name | Status | What this means |
|---|---|---|
| authentication | CompletedWithFindings | Password policy, multi-factor login and session behaviour at run time are not checked. |
| authorization | CompletedNoFindings | Business rules can't be known from code. Object ownership needs a test with two accounts. |
| injection | CompletedWithFindings | Reflection, generated code and calls into unknown packages are not followed. |
| api | CompletedWithFindings | Rate limits and resource limits in gateways are not visible. |
| client-side | CompletedWithFindings | Pages were not opened in a browser. |
| proxy-cache | CompletedNoFindings | Only nginx files are read. Request smuggling and live cache behaviour are not tested. |
| input-validation | CompletedNoFindings | Covered as part of injection. There is no separate check for missing schemas. |
| secrets | CompletedNoFindings | Found values were not tried against any service. |
| database | CompletedNoFindings | Only what migrations and settings show. The live database was not looked at. |
| files | CompletedWithFindings | File type checks at run time are not tested. |
| cryptography | CompletedWithFindings | Key handling and random quality at run time are not checked. |
| supply-chain | CompletedWithFindings | Images and system packages are not scanned. Release signatures are not verified. |
| malware-indicators | CompletedNoFindings | Signs only. No clean result can be promised for hostile code. |
| infrastructure | CompletedNoFindings | Helm templates and Terraform modules are not expanded. The live cloud was not looked at. |
| ci-cd | CompletedWithFindings | GitHub Actions and GitLab only. Organisation settings are not visible. |
| business-logic | CompletedNoFindings | Leads only. Needs a person who knows the business rules. |
| fail-open | CompletedWithFindings | Python and JavaScript only. |
| ai-llm | CompletedNoFindings | Prompt injection was not tried against a live model. |
| native-code | NotRun | No C, C++, Rust code. |
| mobile-desktop | CompletedNoFindings | Manifest and Electron settings only. App packages are not opened. |
| logging-privacy | CompletedWithFindings | Retention, access and alerting are not visible. |
| suppression | CompletedNoFindings |  |
| workspace-autorun | CompletedNoFindings | Settings in a developer's own home folder are not visible. |

### Languages

| Name | Status | What this means |
|---|---|---|
| Python | CompletedWithFindings | Data flow across files, routes and access checks. |

### Outside scanners

| Name | Status | What this means |
|---|---|---|
| semgrep | SkippedByPolicy | No Go, Java, PHP, Ruby or C# files. |
| bandit | CompletedWithFindings | Used as a second opinion. |
| zizmor | CompletedWithFindings | Offline checks only. |

### Steps of this audit

| Name | Status | What this means |
|---|---|---|
| read the files | CompletedNoFindings | This step finished. |
| package files | CompletedNoFindings | This step finished. |
| declared packages | CompletedNoFindings | This step finished. |
| inventory | CompletedNoFindings | This step finished. |
| suppressions | CompletedNoFindings | 0 places noted. |
| Python data flow | CompletedWithFindings | 25 places noted. |
| JavaScript data flow | NotRun | No JavaScript or TypeScript files. |
| access rules | CompletedWithFindings | 1 places noted. |
| code patterns | CompletedWithFindings | 8 places noted. |
| logins and keys | CompletedNoFindings | 0 places noted. |
| cookies and encryption | CompletedNoFindings | 0 places noted. |
| templates | CompletedNoFindings | 0 places noted. |
| cloud and container files | CompletedNoFindings | 0 places noted. |
| pipelines | CompletedWithFindings | 7 places noted. |
| workspace files | CompletedNoFindings | 0 places noted. |
| malware signs | CompletedNoFindings | 0 places noted. |
| data and AI services | CompletedNoFindings | 0 places noted. |
| unused protection | CompletedNoFindings | 0 places noted. |
| secrets | CompletedNoFindings | 0 places noted. |
| package hygiene | CompletedWithFindings | 1 places noted. |
| end of life | CompletedNoFindings | 0 places noted. |
| known flaws in packages | CompletedNoFindings | 0 places noted. |

### Suppressions in the repository

None found.

## 5. Attack-Path Analysis

20 paths. None of them was carried out, unless it says so. Each lists what has to be true.

### AP-01: Anyone who can open a pull request or issue: holds cloud credentials through SEC-002 and SEC-012

```mermaid
flowchart LR
  N0["Anyone who can open a pull request or issue"]
  N1["SEC-002 Privileged workflow runs a stranger s code"]
  N2["Runs code in the build pipeline"]
  N3["SEC-012 All secrets are handed to one step"]
  N4["Holds cloud credentials"]
  N0 -->|unverified_assumption| N1
  N1 -->|static_proven| N2
  N2 -->|config_inferred| N3
  N3 -->|config_inferred| N4
```

- Findings: SEC-002, SEC-012
- What the attacker needs: The ability to open a pull request or issue, or control of the action's repository.
- Effect: Holds cloud credentials. One hostile step or log line leaks every secret.
- Carried out in a live test: no
- Assumption: Outsiders may open pull requests or issues
- Assumption: The affected parts run together with .github/workflows/review.yml

### AP-02: Anyone who can open a pull request or issue: uses administrator functions through SEC-002 and SEC-025

```mermaid
flowchart LR
  N0["Anyone who can open a pull request or issue"]
  N1["SEC-002 Privileged workflow runs a stranger s code"]
  N2["Runs code in the build pipeline"]
  N3["SEC-025 Job token can write to everything"]
  N4["Uses administrator functions"]
  N0 -->|unverified_assumption| N1
  N1 -->|static_proven| N2
  N2 -->|config_inferred| N3
  N3 -->|config_inferred| N4
```

- Findings: SEC-002, SEC-025
- What the attacker needs: The ability to open a pull request or issue, or control of the action's repository.
- Effect: Uses administrator functions. Any compromised step can change code or releases.
- Carried out in a live test: no
- Assumption: Outsiders may open pull requests or issues
- Assumption: The affected parts run together with .github/workflows/review.yml

### AP-03: Someone on the internet: acts as another user through SEC-003 and SEC-020

```mermaid
flowchart LR
  N0["Someone on the internet"]
  N1["ANY /user"]
  N2["SEC-003 Outside input is part of the SQL text"]
  N3["Reads or changes the database"]
  N4["SEC-020 Password hashed with a fast function"]
  N5["Acts as another user"]
  N0 -->|unverified_assumption| N1
  N1 -->|static_proven| N2
  N2 -->|static_proven| N3
  N3 -->|config_inferred| N4
  N4 -->|config_inferred| N5
```

- Findings: SEC-003, SEC-020
- What the attacker needs: No login check was seen on ANY /user, so perhaps only network access.
- Effect: Acts as another user. Most passwords in a leaked table can be guessed quickly.
- Carried out in a live test: no
- Assumption: ANY /user can be reached from the internet
- Assumption: The affected parts run together with api/app.py

### AP-04: Anyone who can open a pull request or issue: runs code in the build pipeline through SEC-002

```mermaid
flowchart LR
  N0["Anyone who can open a pull request or issue"]
  N1["SEC-002 Privileged workflow runs a stranger s code"]
  N2["Runs code in the build pipeline"]
  N0 -->|unverified_assumption| N1
  N1 -->|static_proven| N2
```

- Findings: SEC-002
- What the attacker needs: The ability to open a pull request or issue, or control of the action's repository.
- Effect: Runs code in the build pipeline. A pull request from anyone can steal the secrets and change the repository.
- Carried out in a live test: no
- Assumption: Outsiders may open pull requests or issues

### AP-05: Someone on the internet: reads or changes the database through SEC-003

```mermaid
flowchart LR
  N0["Someone on the internet"]
  N1["ANY /user"]
  N2["SEC-003 Outside input is part of the SQL text"]
  N3["Reads or changes the database"]
  N0 -->|unverified_assumption| N1
  N1 -->|static_proven| N2
  N2 -->|static_proven| N3
```

- Findings: SEC-003
- What the attacker needs: No login check was seen on ANY /user, so perhaps only network access.
- Effect: Reads or changes the database. The attacker reads or changes data across the database.
- Carried out in a live test: no
- Assumption: ANY /user can be reached from the internet

### AP-06: Someone on the internet: runs commands on the server through SEC-004

```mermaid
flowchart LR
  N0["Someone on the internet"]
  N1["ANY /ping"]
  N2["SEC-004 Outside input reaches a shell command"]
  N3["Runs commands on the server"]
  N0 -->|unverified_assumption| N1
  N1 -->|static_proven| N2
  N2 -->|static_proven| N3
```

- Findings: SEC-004
- What the attacker needs: No login check was seen on ANY /ping, so perhaps only network access.
- Effect: Runs commands on the server. The attacker runs commands on the server with the application's rights.
- Carried out in a live test: no
- Assumption: ANY /ping can be reached from the internet

### AP-07: Someone on the internet: runs commands on the server through SEC-005

```mermaid
flowchart LR
  N0["Someone on the internet"]
  N1["ANY /calc"]
  N2["SEC-005 Outside input is run as code"]
  N3["Runs commands on the server"]
  N0 -->|unverified_assumption| N1
  N1 -->|static_proven| N2
  N2 -->|static_proven| N3
```

- Findings: SEC-005
- What the attacker needs: No login check was seen on ANY /calc, so perhaps only network access.
- Effect: Runs commands on the server. The attacker runs code inside the application.
- Carried out in a live test: no
- Assumption: ANY /calc can be reached from the internet

### AP-08: Someone on the internet: runs commands on the server through SEC-006

```mermaid
flowchart LR
  N0["Someone on the internet"]
  N1["ANY /hello"]
  N2["SEC-006 Outside input is used as template source"]
  N3["Runs commands on the server"]
  N0 -->|unverified_assumption| N1
  N1 -->|static_proven| N2
  N2 -->|static_proven| N3
```

- Findings: SEC-006
- What the attacker needs: No login check was seen on ANY /hello, so perhaps only network access.
- Effect: Runs commands on the server. The attacker runs template expressions on the server, which often leads to code execution.
- Carried out in a live test: no
- Assumption: ANY /hello can be reached from the internet

### AP-09: Someone on the internet: runs commands on the server through SEC-007

```mermaid
flowchart LR
  N0["Someone on the internet"]
  N1["POST /load"]
  N2["SEC-007 Untrusted data is turned into live objects"]
  N3["Runs commands on the server"]
  N0 -->|unverified_assumption| N1
  N1 -->|static_proven| N2
  N2 -->|static_proven| N3
```

- Findings: SEC-007
- What the attacker needs: No login check was seen on POST /load, so perhaps only network access.
- Effect: Runs commands on the server. A crafted payload can run code while it is loaded.
- Carried out in a live test: no
- Assumption: POST /load can be reached from the internet

### AP-10: Someone on the internet: acts as another user through SEC-001

```mermaid
flowchart LR
  N0["Someone on the internet"]
  N1["ANY /token"]
  N2["SEC-001 Token signature is not checked"]
  N3["Acts as another user"]
  N0 -->|unverified_assumption| N1
  N1 -->|static_proven| N2
  N2 -->|static_proven| N3
```

- Findings: SEC-001
- What the attacker needs: No login check was seen on ANY /token, so perhaps only network access.
- Effect: Acts as another user. Anyone can write their own token and log in as any user.
- Carried out in a live test: no
- Assumption: ANY /token can be reached from the internet

### AP-11: Anyone who can open a pull request or issue: holds cloud credentials through SEC-011 and SEC-012

```mermaid
flowchart LR
  N0["Anyone who can open a pull request or issue"]
  N1["SEC-011 Text from outsiders is placed in a script"]
  N2["Runs code in the build pipeline"]
  N3["SEC-012 All secrets are handed to one step"]
  N4["Holds cloud credentials"]
  N0 -->|unverified_assumption| N1
  N1 -->|static_proven| N2
  N2 -->|config_inferred| N3
  N3 -->|config_inferred| N4
```

- Findings: SEC-011, SEC-012
- What the attacker needs: The ability to open a pull request or issue, or control of the action's repository.
- Effect: Holds cloud credentials. One hostile step or log line leaks every secret.
- Carried out in a live test: no
- Assumption: Outsiders may open pull requests or issues
- Assumption: The affected parts run together with .github/workflows/review.yml

### AP-12: Anyone who can open a pull request or issue: uses administrator functions through SEC-011 and SEC-025

```mermaid
flowchart LR
  N0["Anyone who can open a pull request or issue"]
  N1["SEC-011 Text from outsiders is placed in a script"]
  N2["Runs code in the build pipeline"]
  N3["SEC-025 Job token can write to everything"]
  N4["Uses administrator functions"]
  N0 -->|unverified_assumption| N1
  N1 -->|static_proven| N2
  N2 -->|config_inferred| N3
  N3 -->|config_inferred| N4
```

- Findings: SEC-011, SEC-025
- What the attacker needs: The ability to open a pull request or issue, or control of the action's repository.
- Effect: Uses administrator functions. Any compromised step can change code or releases.
- Carried out in a live test: no
- Assumption: Outsiders may open pull requests or issues
- Assumption: The affected parts run together with .github/workflows/review.yml

### AP-13: Someone on the internet: runs commands on the server through SEC-009

```mermaid
flowchart LR
  N0["Someone on the internet"]
  N1["SEC-009 Debug mode is on"]
  N2["Runs commands on the server"]
  N0 -->|unverified_assumption| N1
  N1 -->|static_proven| N2
```

- Findings: SEC-009
- What the attacker needs: Depends on where the code is reachable.
- Effect: Runs commands on the server. Error pages show source and settings, and may offer a console that runs code.
- Carried out in a live test: no
- Assumption: The code at api/app.py:156 can be reached from outside

### AP-14: Someone on the internet: acts as another user through SEC-014

```mermaid
flowchart LR
  N0["Someone on the internet"]
  N1["SEC-014 Security check allows access when it fails"]
  N2["Acts as another user"]
  N0 -->|unverified_assumption| N1
  N1 -->|static_proven| N2
```

- Findings: SEC-014
- What the attacker needs: Depends on where the code is reachable.
- Effect: Acts as another user. An attacker who can cause an error gets in.
- Carried out in a live test: no
- Assumption: The code at api/app.py:131 can be reached from outside

### AP-15: Anyone who can open a pull request or issue: runs code in the build pipeline through SEC-011

```mermaid
flowchart LR
  N0["Anyone who can open a pull request or issue"]
  N1["SEC-011 Text from outsiders is placed in a script"]
  N2["Runs code in the build pipeline"]
  N0 -->|unverified_assumption| N1
  N1 -->|static_proven| N2
```

- Findings: SEC-011
- What the attacker needs: The ability to open a pull request or issue, or control of the action's repository.
- Effect: Runs code in the build pipeline. A crafted title, branch name or comment runs commands in the job.
- Carried out in a live test: no
- Assumption: Outsiders may open pull requests or issues

### AP-16: Anyone who can read the repository: acts as another user through SEC-010

```mermaid
flowchart LR
  N0["Anyone who can read the repository"]
  N1["SEC-010 Key that signs logins is written in the code"]
  N2["Acts as another user"]
  N0 -->|unverified_assumption| N1
  N1 -->|static_proven| N2
```

- Findings: SEC-010
- What the attacker needs: Depends on where the code is reachable.
- Effect: Acts as another user. Anyone who reads the code can forge a login.
- Carried out in a live test: no
- Assumption: Someone unwanted can read the repository or a copy

### AP-17: Someone on the internet: reads or writes server files through SEC-016

```mermaid
flowchart LR
  N0["Someone on the internet"]
  N1["POST /xml"]
  N2["SEC-016 XML parser follows external entities"]
  N3["Reads or writes server files"]
  N0 -->|unverified_assumption| N1
  N1 -->|static_proven| N2
  N2 -->|static_proven| N3
```

- Findings: SEC-016
- What the attacker needs: No login check was seen on POST /xml, so perhaps only network access.
- Effect: Reads or writes server files. The attacker reads local files or makes the server call internal addresses.
- Carried out in a live test: no
- Assumption: POST /xml can be reached from the internet

### AP-18: Someone on the internet: reads or writes server files through SEC-015

```mermaid
flowchart LR
  N0["Someone on the internet"]
  N1["ANY /file"]
  N2["SEC-015 Outside input picks a file path"]
  N3["Reads or writes server files"]
  N0 -->|unverified_assumption| N1
  N1 -->|static_proven| N2
  N2 -->|static_proven| N3
```

- Findings: SEC-015
- What the attacker needs: No login check was seen on ANY /file, so perhaps only network access.
- Effect: Reads or writes server files. The attacker reads or writes files outside the intended folder.
- Carried out in a live test: no
- Assumption: ANY /file can be reached from the internet

### AP-19: Anyone who can open a pull request or issue: holds cloud credentials through SEC-021 and SEC-012

```mermaid
flowchart LR
  N0["Anyone who can open a pull request or issue"]
  N1["SEC-021 Privileged workflow uses files from an untrusted run"]
  N2["Runs code in the build pipeline"]
  N3["SEC-012 All secrets are handed to one step"]
  N4["Holds cloud credentials"]
  N0 -->|unverified_assumption| N1
  N1 -->|unverified_assumption| N2
  N2 -->|config_inferred| N3
  N3 -->|config_inferred| N4
```

- Findings: SEC-021, SEC-012
- What the attacker needs: The ability to open a pull request or issue, or control of the action's repository.
- Effect: Holds cloud credentials. One hostile step or log line leaks every secret.
- Carried out in a live test: no
- Assumption: Outsiders may open pull requests or issues
- Assumption: SEC-021 is real: potential vulnerability
- Assumption: The affected parts run together with .github/workflows/review.yml

### AP-20: Anyone who can open a pull request or issue: uses administrator functions through SEC-021 and SEC-025

```mermaid
flowchart LR
  N0["Anyone who can open a pull request or issue"]
  N1["SEC-021 Privileged workflow uses files from an untrusted run"]
  N2["Runs code in the build pipeline"]
  N3["SEC-025 Job token can write to everything"]
  N4["Uses administrator functions"]
  N0 -->|unverified_assumption| N1
  N1 -->|unverified_assumption| N2
  N2 -->|config_inferred| N3
  N3 -->|config_inferred| N4
```

- Findings: SEC-021, SEC-025
- What the attacker needs: The ability to open a pull request or issue, or control of the action's repository.
- Effect: Uses administrator functions. Any compromised step can change code or releases.
- Carried out in a live test: no
- Assumption: Outsiders may open pull requests or issues
- Assumption: SEC-021 is real: potential vulnerability
- Assumption: The affected parts run together with .github/workflows/review.yml

## 6. Master Finding Index

| Id | Severity | Confidence | Validation | Finding | Place | CWE | Standards |
|---|---|---|---|---|---|---|---|
| SEC-001 | critical | high | Supported by strong code evidence | Token signature is not checked | `api/app.py:95` | CWE-347 | A07:2025, ASVS 5.0.0: 9.1.1, 9.1.2 |
| SEC-002 | critical | high | Supported by strong code evidence | Privileged workflow runs a stranger's code | `.github/workflows/review.yml:10` | CWE-829 | A08:2025, CICD-SEC-4 |
| SEC-003 | critical | high | Supported by strong code evidence | Outside input is part of the SQL text | `api/app.py:26` | CWE-89 | A05:2025, ASVS 5.0.0: 1.2.4 |
| SEC-004 | critical | high | Supported by strong code evidence | Outside input reaches a shell command | `api/app.py:32` | CWE-78 | A05:2025, ASVS 5.0.0: 1.2.5 |
| SEC-005 | critical | high | Supported by strong code evidence | Outside input is run as code | `api/app.py:37` | CWE-94 | A05:2025, ASVS 5.0.0: 1.3.2 |
| SEC-006 | critical | high | Supported by strong code evidence | Outside input is used as template source | `api/app.py:42` | CWE-1336 | A05:2025, ASVS 5.0.0: 1.3.7 |
| SEC-007 | critical | high | Supported by strong code evidence | Untrusted data is turned into live objects | `api/app.py:47` | CWE-502 | A08:2025, ASVS 5.0.0: 1.5.2 |
| SEC-008 | high | high | Supported by strong code evidence | Outside input picks the address the server calls | `api/app.py:80` | CWE-918 | A01:2025, API7:2023, ASVS 5.0.0: 1.3.6, 13.2.4 |
| SEC-009 | high | high | Supported by strong code evidence | Debug mode is on | `api/app.py:156` | CWE-489 | A02:2025, ASVS 5.0.0: 13.4.2 |
| SEC-010 | high | high | Supported by strong code evidence | Key that signs logins is written in the code | `api/app.py:20` | CWE-321 | A07:2025, ASVS 5.0.0: 13.3.1, 9.1.3 |
| SEC-011 | high | high | Supported by strong code evidence | Text from outsiders is placed in a script | `.github/workflows/review.yml:12` | CWE-94 | A05:2025, CICD-SEC-4 |
| SEC-012 | high | high | Supported by strong code evidence | All secrets are handed to one step | `.github/workflows/review.yml:13` | CWE-200 | A02:2025, CICD-SEC-6 |
| SEC-013 | high | high | Supported by strong code evidence | TLS certificate check is off | `api/app.py:144` | CWE-295 | A04:2025, ASVS 5.0.0: 12.3.2 |
| SEC-014 | high | high | Supported by strong code evidence | Security check allows access when it fails | `api/app.py:131` | CWE-636 | A10:2025, ASVS 5.0.0: 16.5.3 |
| SEC-015 | high | high | Supported by strong code evidence | Outside input picks a file path | `api/app.py:75` | CWE-22 | A01:2025, ASVS 5.0.0: 5.3.2 |
| SEC-016 | high | high | Supported by strong code evidence | XML parser follows external entities | `api/app.py:53` | CWE-611 | A05:2025, ASVS 5.0.0: 1.5.1 |
| SEC-017 | high | high | Supported by strong code evidence | Outside input is part of an LDAP filter | `api/app.py:59` | CWE-90 | A05:2025, ASVS 5.0.0: 1.2.6 |
| SEC-018 | high | high | Supported by strong code evidence | Outside input is part of an XPath query | `api/app.py:65` | CWE-643 | A05:2025, ASVS 5.0.0: 1.2.7 |
| SEC-019 | high | medium | Potential vulnerability | Link in an email is built from the Host header | `api/app.py:106` | CWE-640 | A07:2025, ASVS 5.0.0: 4.1.3, 6.4.3 |
| SEC-020 | high | medium | Potential vulnerability | Password hashed with a fast function | `api/app.py:113` | CWE-328 | A04:2025, ASVS 5.0.0: 11.4.2 |
| SEC-021 | high | medium | Potential vulnerability | Privileged workflow uses files from an untrusted run | `.github/workflows/after.yml:11` | CWE-829 | A08:2025, CICD-SEC-9 |
| SEC-022 | high | medium | Potential vulnerability | Pull requests run on your own runner | `.github/workflows/review.yml:6` | CWE-829 | A08:2025, CICD-SEC-7 |
| SEC-023 | high | low | Potential vulnerability | Route changes data without a login check | `api/app.py:46` | CWE-306 | A07:2025, API2:2023, ASVS 5.0.0: 8.2.1, 8.3.1 |
| SEC-024 | medium | high | Supported by strong code evidence | Any website may call this API with cookies | `api/app.py:21` | CWE-942 | A02:2025, API8:2023, ASVS 5.0.0: 3.4.2 |
| SEC-025 | medium | high | Supported by strong code evidence | Job token can write to everything | `.github/workflows/review.yml:3` | CWE-250 | A01:2025, CICD-SEC-5 |
| SEC-026 | medium | high | Supported by strong code evidence | Third-party action isn't fixed to a commit | `.github/workflows/review.yml:11` | CWE-829 | A03:2025, CICD-SEC-3 |
| SEC-027 | medium | high | Supported by strong code evidence | Outside input is placed in a page unescaped | `api/app.py:85` | CWE-79 | A05:2025, ASVS 5.0.0: 1.2.1, 3.2.2 |
| SEC-028 | medium | high | Supported by strong code evidence | Outside input picks where the visitor is sent | `api/app.py:90` | CWE-601 | A01:2025, ASVS 5.0.0: 3.7.2 |
| SEC-029 | medium | high | Supported by strong code evidence | Outside input is compiled as a pattern | `api/app.py:70` | CWE-1333 | A05:2025, ASVS 5.0.0: 1.2.9, 1.3.12 |
| SEC-030 | medium | high | Supported by strong code evidence | No lockfile for this manifest | `package.json:1` | CWE-1357 | A03:2025, ASVS 5.0.0: 15.2.4 |
| SEC-031 | medium | medium | Potential vulnerability | Login token never expires | `api/app.py:100` | CWE-613 | A07:2025, ASVS 5.0.0: 9.2.1, 7.3.2 |
| SEC-032 | medium | medium | Potential vulnerability | Predictable random value used for security | `api/app.py:105` | CWE-330 | A04:2025, ASVS 5.0.0: 11.5.1 |
| SEC-033 | medium | medium | Potential vulnerability | Workflow runs with secrets when an outsider acts | `.github/workflows/after.yml:3` | CWE-829 | A08:2025, CICD-SEC-4 |
| SEC-034 | medium | medium | Potential vulnerability | Archive can write outside its folder | `api/app.py:123` | CWE-22 | A01:2025, ASVS 5.0.0: 5.3.3 |
| SEC-035 | medium | medium | Potential vulnerability | File made writable for everyone | `api/app.py:124` | CWE-732 | A01:2025, ASVS 5.0.0: 13.2.2 |
| SEC-036 | medium | low | Potential vulnerability | Workflow weakness found by zizmor | `.github/workflows/review.yml:8` | CWE-829 | A08:2025 |
| SEC-037 | medium | low | Potential vulnerability | Password or token is written to the log | `api/app.py:114` | CWE-532 | A09:2025, ASVS 5.0.0: 16.2.5 |
| SEC-038 | low | medium | Potential vulnerability | Internal error text is sent to the caller | `api/app.py:152` | CWE-209 | A10:2025, ASVS 5.0.0: 16.5.1 |
| SEC-039 | low | medium | Potential vulnerability | Login cookie readable by page scripts | `api/app.py:116` | CWE-1004 | A02:2025, ASVS 5.0.0: 3.3.4 |
| SEC-040 | low | medium | Potential vulnerability | Login cookie also sent over plain HTTP | `api/app.py:116` | CWE-614 | A02:2025, ASVS 5.0.0: 3.3.1 |
| SEC-041 | low | medium | Potential vulnerability | Race on a temporary file | `api/app.py:122` | CWE-377 | A01:2025, ASVS 5.0.0: 15.4.2 |
| SEC-042 | low | low | Potential vulnerability | Login route without a visible attempt limit | `api/app.py:94` | CWE-307 | A07:2025, API4:2023, ASVS 5.0.0: 6.3.1 |
| SEC-043 | low | low | Potential vulnerability | Error in a security function is ignored | `api/app.py:138` | CWE-390 | A10:2025, ASVS 5.0.0: 16.5.3, 16.3.4 |

## 7. Detailed Finding Records

### SEC-001: Token signature is not checked

| | |
|---|---|
| Severity | critical |
| Confidence | high |
| Validation | Supported by strong code evidence |
| Domain | authentication |
| CWE | CWE-347 (list version 5.1) |
| Standards | A07:2025, ASVS 5.0.0: 9.1.1, 9.1.2 |
| File | `api/app.py:95` |
| Symbol | `token` |
| Endpoint | `ANY /token` |
| Affected component | api/app.py |

**What was found**

The JWT is decoded with signature checking off (or with the 'none' algorithm allowed).

**Exact breakpoint** `api/app.py:95`

`return jwt.decode(request.args["t"], options={"verify_signature": False})`

The safe option is not used at this call.

**Attacker entry point and prerequisites**

The route ANY /token. No login check was seen on ANY /token, so perhaps only network access.

**How it could be exploited**

The attacker writes a token that names another user and sends it. The server reads it without checking who signed it, and treats the attacker as that user.

**How it was tested**

Syntax-tree check. The code was read and not run. Sources: python-patterns (py-jwt-unverified).

**Expected secure behavior**

The security-relevant option is set explicitly to its safe value.

**Observed behavior and evidence**

The JWT is decoded with signature checking off (or with the 'none' algorithm allowed).

- SEC-001-E1: code, api/app.py:95, SHA-256 `a4b752e105bae884`

**Potential impact**

Anyone can write their own token and log in as any user.

**Recommended engineering investigation**

Verify with a real key and one fixed algorithm.

**How to fix it**

1. Use the verifying function, with a fixed algorithm and your key.
2. Check expiry, issuer and audience.

**How to check the fix**

Change one letter in a token. The answer has to be 401.

**Limitations and next verification**

Judged from this call and the code around it. It may be development-only code, or the value may be harmless in this place. Next step: confirm it in a test system that you own.

### SEC-002: Privileged workflow runs a stranger's code

| | |
|---|---|
| Severity | critical |
| Confidence | high |
| Validation | Supported by strong code evidence |
| Domain | ci-cd |
| CWE | CWE-829 (list version 5.1) |
| Standards | A08:2025, CICD-SEC-4 |
| File | `.github/workflows/review.yml:10` |
| Symbol | not inside a named function |
| Endpoint | none known |
| Affected component | .github/workflows/review.yml |

**What was found**

Job 'build' runs on pull\_request\_target with the repository's secrets, and checks out the pull request's code.

**Exact breakpoint** `.github/workflows/review.yml:10`

`ref: ${{ github.event.pull_request.head.sha }}`

The pipeline trusts input or code that an outsider can influence.

**Attacker entry point and prerequisites**

A pull request, issue, comment or third-party action. The ability to open a pull request or issue, or control of the action's repository.

**How it could be exploited**

The attacker puts commands in the untrusted field or action, and the runner executes them with the job's token and secrets.

**How it was tested**

Workflow file analysis. Also reported by zizmor. The code was read and not run. Sources: OpenSecurityAudit rules (ci.untrusted-checkout), zizmor (dangerous-triggers).

**Expected secure behavior**

Untrusted input never reaches a shell, and jobs hold the smallest rights they need.

**Observed behavior and evidence**

Job 'build' runs on pull\_request\_target with the repository's secrets, and checks out the pull request's code.

- SEC-002-E1: code, .github/workflows/review.yml:10, SHA-256 `eef703a84bb9954e`
- SEC-002-E2: scanner, OpenSecurityAudit rules (ci.untrusted-checkout), zizmor (dangerous-triggers), SHA-256 `c9ef6e67f22dd25b`

**Potential impact**

A pull request from anyone can steal the secrets and change the repository.

**Recommended engineering investigation**

Check who can trigger this workflow and which secrets and permissions it holds.

**How to fix it**

1. Use the pull\_request trigger for everything that runs the change.
2. Split the job: build without secrets, then publish from the main branch.

**How to check the fix**

Open a test pull request from a fork that prints the names of its variables. No secret may be there.

**Limitations and next verification**

Only the workflow file was read. Organisation settings, environments and runner setup are not visible. Repository or organisation settings may restrict who can trigger it. Next step: confirm it in a test system that you own.

### SEC-003: Outside input is part of the SQL text

| | |
|---|---|
| Severity | critical |
| Confidence | high |
| Validation | Supported by strong code evidence |
| Domain | injection |
| CWE | CWE-89 (list version 5.1) |
| Standards | A05:2025, ASVS 5.0.0: 1.2.4 |
| File | `api/app.py:26` |
| Symbol | `user` |
| Endpoint | `ANY /user` |
| Affected component | api/app.py |

**What was found**

Outside input (web request (request.args)) reaches cursor.execute() and nothing on the way makes it safe.

**Exact breakpoint** `api/app.py:26`

`cursor.execute("SELECT * FROM users WHERE id = " + request.args["id"])`

No validation, encoding or parameter binding was seen between the input and the call.

**Attacker entry point and prerequisites**

web request (request.args) No login check was seen on ANY /user, so perhaps only network access.

**How it could be exploited**

An attacker sends a crafted value in this input. It arrives at the call unchanged and is read as part of the command, query, path or page.

1. `api/app.py:26` web request (request.args): `cursor.execute("SELECT * FROM users WHERE id = " + request.args["id"])`

**How it was tested**

Data-flow analysis on the syntax tree. Also reported by bandit. The code was read and not run. Sources: bandit (B608), python-flow (py-sql).

**Expected secure behavior**

Outside input is bound as data, or checked against a fixed list, before it reaches this call.

**Observed behavior and evidence**

Outside input (web request (request.args)) reaches cursor.execute() and nothing on the way makes it safe.

- SEC-003-E1: code, api/app.py:26, SHA-256 `4be38201537591a5`
- SEC-003-E2: trace, 1 steps from the input to the call, SHA-256 `420c2e21a8b3cb35`
- SEC-003-E3: scanner, bandit (B608), python-flow (py-sql), SHA-256 `f60c142bf394533e`

**Potential impact**

The attacker reads or changes data across the database.

**Recommended engineering investigation**

Bind the value as a query parameter. Names of tables and columns need a fixed list.

**How to fix it**

1. Pass the value as a parameter (\$1, ?, %s) and never join it into the text.
2. Pick column and table names from a fixed list, since they can't be parameters.

**How to check the fix**

Send a single quote. The answer has to be a normal result or a clean 400, not a database error.

**Limitations and next verification**

Read from the code, not run. Reflection, generated code and calls into unknown packages are not followed. A check in a gateway, a framework setting or a database constraint outside this repository may already stop it. Next step: confirm it in a test system that you own.

### SEC-004: Outside input reaches a shell command

| | |
|---|---|
| Severity | critical |
| Confidence | high |
| Validation | Supported by strong code evidence |
| Domain | injection |
| CWE | CWE-78 (list version 5.1) |
| Standards | A05:2025, ASVS 5.0.0: 1.2.5 |
| File | `api/app.py:32` |
| Symbol | `ping` |
| Endpoint | `ANY /ping` |
| Affected component | api/app.py |

**What was found**

Outside input (web request (request.args)) reaches subprocess.check\_output() and nothing on the way makes it safe.

**Exact breakpoint** `api/app.py:32`

`return subprocess.check_output("ping -c 1 " + request.args["host"], shell=True)`

No validation, encoding or parameter binding was seen between the input and the call.

**Attacker entry point and prerequisites**

web request (request.args) No login check was seen on ANY /ping, so perhaps only network access.

**How it could be exploited**

An attacker sends a crafted value in this input. It arrives at the call unchanged and is read as part of the command, query, path or page.

1. `api/app.py:32` web request (request.args): `return subprocess.check_output("ping -c 1 " + request.args["host"], shell=True)`

**How it was tested**

Data-flow analysis on the syntax tree. Also reported by bandit. The code was read and not run. Sources: bandit (B602), python-flow (py-cmd).

**Expected secure behavior**

Outside input is bound as data, or checked against a fixed list, before it reaches this call.

**Observed behavior and evidence**

Outside input (web request (request.args)) reaches subprocess.check\_output() and nothing on the way makes it safe.

- SEC-004-E1: code, api/app.py:32, SHA-256 `55d55059a6564f81`
- SEC-004-E2: trace, 1 steps from the input to the call, SHA-256 `fcc6fa1b8c757d26`
- SEC-004-E3: scanner, bandit (B602), python-flow (py-cmd), SHA-256 `3553f31440529bcc`

**Potential impact**

The attacker runs commands on the server with the application's rights.

**Recommended engineering investigation**

Pass a fixed program and an argument list without a shell.

**How to fix it**

1. Start the program directly with a list of arguments (execFile, subprocess.run(\[...\])), without a shell.
2. Allow only values from a fixed list or a strict pattern.
3. Refuse values that begin with a dash, because the program may read them as options.

**How to check the fix**

Send a value with a semicolon and a second command that only prints a word. The word must not appear.

**Limitations and next verification**

Read from the code, not run. Reflection, generated code and calls into unknown packages are not followed. A check in a gateway, a framework setting or a database constraint outside this repository may already stop it. Next step: confirm it in a test system that you own.

### SEC-005: Outside input is run as code

| | |
|---|---|
| Severity | critical |
| Confidence | high |
| Validation | Supported by strong code evidence |
| Domain | injection |
| CWE | CWE-94 (list version 5.1) |
| Standards | A05:2025, ASVS 5.0.0: 1.3.2 |
| File | `api/app.py:37` |
| Symbol | `calc` |
| Endpoint | `ANY /calc` |
| Affected component | api/app.py |

**What was found**

Outside input (web request (request.args)) reaches eval() and nothing on the way makes it safe.

**Exact breakpoint** `api/app.py:37`

`return str(eval(request.args["sum"]))`

No validation, encoding or parameter binding was seen between the input and the call.

**Attacker entry point and prerequisites**

web request (request.args) No login check was seen on ANY /calc, so perhaps only network access.

**How it could be exploited**

An attacker sends a crafted value in this input. It arrives at the call unchanged and is read as part of the command, query, path or page.

1. `api/app.py:37` web request (request.args): `return str(eval(request.args["sum"]))`

**How it was tested**

Data-flow analysis on the syntax tree. Also reported by bandit. The code was read and not run. Sources: bandit (B307), python-flow (py-code).

**Expected secure behavior**

Outside input is bound as data, or checked against a fixed list, before it reaches this call.

**Observed behavior and evidence**

Outside input (web request (request.args)) reaches eval() and nothing on the way makes it safe.

- SEC-005-E1: code, api/app.py:37, SHA-256 `85fd47c701d54ca9`
- SEC-005-E2: trace, 1 steps from the input to the call, SHA-256 `5af8fea5a6c16c09`
- SEC-005-E3: scanner, bandit (B307), python-flow (py-code), SHA-256 `77a0b759df9b2eaf`

**Potential impact**

The attacker runs code inside the application.

**Recommended engineering investigation**

Replace dynamic evaluation with a parser or a fixed table of actions.

**How to fix it**

1. Remove eval or exec. Use a parser, or a table that maps names to functions.
2. If users need formulas, use a small expression library that has no access to the system.

**How to check the fix**

Send a sum such as 7\*7. The answer must not be 49.

**Limitations and next verification**

Read from the code, not run. Reflection, generated code and calls into unknown packages are not followed. A check in a gateway, a framework setting or a database constraint outside this repository may already stop it. Next step: confirm it in a test system that you own.

### SEC-006: Outside input is used as template source

| | |
|---|---|
| Severity | critical |
| Confidence | high |
| Validation | Supported by strong code evidence |
| Domain | injection |
| CWE | CWE-1336 (list version 5.1) |
| Standards | A05:2025, ASVS 5.0.0: 1.3.7 |
| File | `api/app.py:42` |
| Symbol | `hello` |
| Endpoint | `ANY /hello` |
| Affected component | api/app.py |

**What was found**

Outside input (web request (request.args)) reaches flask.render\_template\_string() and nothing on the way makes it safe.

**Exact breakpoint** `api/app.py:42`

`return render_template_string("<h1>" + request.args["name"] + "</h1>")`

No validation, encoding or parameter binding was seen between the input and the call.

**Attacker entry point and prerequisites**

web request (request.args) No login check was seen on ANY /hello, so perhaps only network access.

**How it could be exploited**

An attacker sends a crafted value in this input. It arrives at the call unchanged and is read as part of the command, query, path or page.

1. `api/app.py:42` web request (request.args): `return render_template_string("<h1>" + request.args["name"] + "</h1>")`

**How it was tested**

Data-flow analysis on the syntax tree. The code was read and not run. Sources: python-flow (py-ssti).

**Expected secure behavior**

Outside input is bound as data, or checked against a fixed list, before it reaches this call.

**Observed behavior and evidence**

Outside input (web request (request.args)) reaches flask.render\_template\_string() and nothing on the way makes it safe.

- SEC-006-E1: code, api/app.py:42, SHA-256 `3eff1ad2311101dd`
- SEC-006-E2: trace, 1 steps from the input to the call, SHA-256 `4d71722033799c32`

**Potential impact**

The attacker runs template expressions on the server, which often leads to code execution.

**Recommended engineering investigation**

Keep the template fixed and pass the value as a variable.

**How to fix it**

1. Load templates from files only.
2. Hand the input to the template as a variable.

**How to check the fix**

Send the template syntax for 7\*7. The page has to show it as text.

**Limitations and next verification**

Read from the code, not run. Reflection, generated code and calls into unknown packages are not followed. A check in a gateway, a framework setting or a database constraint outside this repository may already stop it. Next step: confirm it in a test system that you own.

### SEC-007: Untrusted data is turned into live objects

| | |
|---|---|
| Severity | critical |
| Confidence | high |
| Validation | Supported by strong code evidence |
| Domain | injection |
| CWE | CWE-502 (list version 5.1) |
| Standards | A08:2025, ASVS 5.0.0: 1.5.2 |
| File | `api/app.py:47` |
| Symbol | `load` |
| Endpoint | `POST /load` |
| Affected component | api/app.py |

**What was found**

Outside input (web request (request.data)) reaches pickle.loads() and nothing on the way makes it safe.

**Exact breakpoint** `api/app.py:47`

`return str(pickle.loads(request.data))`

No validation, encoding or parameter binding was seen between the input and the call.

**Attacker entry point and prerequisites**

web request (request.data) No login check was seen on POST /load, so perhaps only network access.

**How it could be exploited**

An attacker sends a crafted value in this input. It arrives at the call unchanged and is read as part of the command, query, path or page.

1. `api/app.py:47` web request (request.data): `return str(pickle.loads(request.data))`

**How it was tested**

Data-flow analysis on the syntax tree. Also reported by bandit. The code was read and not run. Sources: bandit (B301), python-flow (py-deser).

**Expected secure behavior**

Outside input is bound as data, or checked against a fixed list, before it reaches this call.

**Observed behavior and evidence**

Outside input (web request (request.data)) reaches pickle.loads() and nothing on the way makes it safe.

- SEC-007-E1: code, api/app.py:47, SHA-256 `e4b165d4b6b6f6df`
- SEC-007-E2: trace, 1 steps from the input to the call, SHA-256 `154dd0cd0b57c69d`
- SEC-007-E3: scanner, bandit (B301), python-flow (py-deser), SHA-256 `87bc1eee33867d2d`

**Potential impact**

A crafted payload can run code while it is loaded.

**Recommended engineering investigation**

Use a plain data format such as JSON with a schema.

**How to fix it**

1. Read the data as JSON, or use the safe loader (yaml.safe\_load).
2. Check the shape with a schema.

**How to check the fix**

Send data in the old format. It has to be refused.

**Limitations and next verification**

Read from the code, not run. Reflection, generated code and calls into unknown packages are not followed. A check in a gateway, a framework setting or a database constraint outside this repository may already stop it. Next step: confirm it in a test system that you own.

### SEC-008: Outside input picks the address the server calls

| | |
|---|---|
| Severity | high |
| Confidence | high |
| Validation | Supported by strong code evidence |
| Domain | api |
| CWE | CWE-918 (list version 5.1) |
| Standards | A01:2025, API7:2023, ASVS 5.0.0: 1.3.6, 13.2.4 |
| File | `api/app.py:80` |
| Symbol | `fetch` |
| Endpoint | `ANY /fetch` |
| Affected component | api/app.py |

**What was found**

Outside input (web request (request.args)) reaches requests.get() and nothing on the way makes it safe.

**Exact breakpoint** `api/app.py:80`

`return requests.get(request.args["url"]).text`

No validation, encoding or parameter binding was seen between the input and the call.

**Attacker entry point and prerequisites**

web request (request.args) No login check was seen on ANY /fetch, so perhaps only network access.

**How it could be exploited**

An attacker sends a crafted value in this input. It arrives at the call unchanged and is read as part of the command, query, path or page.

1. `api/app.py:80` web request (request.args): `return requests.get(request.args["url"]).text`

**How it was tested**

Data-flow analysis on the syntax tree. The code was read and not run. Sources: python-flow (py-ssrf).

**Expected secure behavior**

Outside input is bound as data, or checked against a fixed list, before it reaches this call.

**Observed behavior and evidence**

Outside input (web request (request.args)) reaches requests.get() and nothing on the way makes it safe.

- SEC-008-E1: code, api/app.py:80, SHA-256 `bbdbbd1d93db501a`
- SEC-008-E2: trace, 1 steps from the input to the call, SHA-256 `021387653b55b755`

**Potential impact**

The attacker makes the server call internal services or cloud metadata.

**Recommended engineering investigation**

Allow only fixed hosts, check the resolved address, and don't follow redirects.

**How to fix it**

1. Allow only hosts from a fixed list.
2. Resolve the name, refuse private and link-local addresses, and connect to the address that you checked.
3. Switch redirects off, or check each new address the same way.

**How to check the fix**

Send http&#58;//127.0.0.1 and http&#58;//169.254.169.254. Both have to be refused before a request goes out.

**Limitations and next verification**

Read from the code, not run. Reflection, generated code and calls into unknown packages are not followed. A check in a gateway, a framework setting or a database constraint outside this repository may already stop it. Next step: confirm it in a test system that you own.

### SEC-009: Debug mode is on

| | |
|---|---|
| Severity | high |
| Confidence | high |
| Validation | Supported by strong code evidence |
| Domain | api |
| CWE | CWE-489 (list version 5.1) |
| Standards | A02:2025, ASVS 5.0.0: 13.4.2 |
| File | `api/app.py:156` |
| Symbol | not inside a named function |
| Endpoint | none known |
| Affected component | api/app.py |

**What was found**

The app starts with debug=True, which serves an interactive Python console on errors.

**Exact breakpoint** `api/app.py:156`

`app.run(host="0.0.0.0", debug=True)`

The safe option is not used at this call.

**Attacker entry point and prerequisites**

Any user of the affected feature. Depends on where the code is reachable.

**How it could be exploited**

The attacker causes an error and reads source, settings or keys from the page. Some debug consoles also accept code.

**How it was tested**

Syntax-tree check. The code was read and not run. Sources: python-patterns (py-debug-server).

**Expected secure behavior**

The security-relevant option is set explicitly to its safe value.

**Observed behavior and evidence**

The app starts with debug=True, which serves an interactive Python console on errors.

- SEC-009-E1: code, api/app.py:156, SHA-256 `52eed74836b1c573`

**Potential impact**

Error pages show source and settings, and may offer a console that runs code.

**Recommended engineering investigation**

Read the flag from the environment and default to off.

**How to fix it**

1. Switch debug off in production, and read it from the environment with off as the default.

**How to check the fix**

Open an address that doesn't exist. The page must not show code or settings.

**Limitations and next verification**

Judged from this call and the code around it. It may be development-only code, or the value may be harmless in this place. Next step: confirm it in a test system that you own.

### SEC-010: Key that signs logins is written in the code

| | |
|---|---|
| Severity | high |
| Confidence | high |
| Validation | Supported by strong code evidence |
| Domain | authentication |
| CWE | CWE-321 (list version 5.1) |
| Standards | A07:2025, ASVS 5.0.0: 13.3.1, 9.1.3 |
| File | `api/app.py:20` |
| Symbol | not inside a named function |
| Endpoint | none known |
| Affected component | api/app.py |

**What was found**

'secret\_key' is set to a fixed value.

**Exact breakpoint** `api/app.py:20`

`app.secret_key = "k3y***"`

The safe option is not used at this call.

**Attacker entry point and prerequisites**

Any user of the affected feature. Depends on where the code is reachable.

**How it could be exploited**

Someone who has seen the code signs their own login token or session with this key. The server can't tell it from a real one.

**How it was tested**

Syntax-tree check. The code was read and not run. Sources: python-patterns (py-hardcoded-secret).

**Expected secure behavior**

The security-relevant option is set explicitly to its safe value.

**Observed behavior and evidence**

'secret\_key' is set to a fixed value.

- SEC-010-E1: code, api/app.py:20, SHA-256 `bdf99babb24316d0`

**Potential impact**

Anyone who reads the code can forge a login.

**Recommended engineering investigation**

Load the key from a secret manager and replace the exposed one.

**How to fix it**

1. Make a new random key of at least 32 bytes and read it from the environment.
2. Refuse to start if it is missing. Don't fall back to a default.
3. Expect every current login to end.

**How to check the fix**

Start the application without the setting. It has to stop with a clear message.

**Limitations and next verification**

Judged from this call and the code around it. It may be development-only code, or the value may be harmless in this place. Next step: confirm it in a test system that you own.

### SEC-011: Text from outsiders is placed in a script

| | |
|---|---|
| Severity | high |
| Confidence | high |
| Validation | Supported by strong code evidence |
| Domain | ci-cd |
| CWE | CWE-94 (list version 5.1) |
| Standards | A05:2025, CICD-SEC-4 |
| File | `.github/workflows/review.yml:12` |
| Symbol | not inside a named function |
| Endpoint | none known |
| Affected component | .github/workflows/review.yml |

**What was found**

'github.event.pull\_request.title' is filled into the script before the shell reads it.

**Exact breakpoint** `.github/workflows/review.yml:12`

`- run: echo "${{ github.event.pull_request.title }}"`

The pipeline trusts input or code that an outsider can influence.

**Attacker entry point and prerequisites**

github.event.pull\_request.title The ability to open a pull request or issue, or control of the action's repository.

**How it could be exploited**

The attacker puts commands in the untrusted field or action, and the runner executes them with the job's token and secrets.

**How it was tested**

Workflow file analysis. Also reported by zizmor. The code was read and not run. Sources: OpenSecurityAudit rules (ci.injection), zizmor (template-injection).

**Expected secure behavior**

Untrusted input never reaches a shell, and jobs hold the smallest rights they need.

**Observed behavior and evidence**

'github.event.pull\_request.title' is filled into the script before the shell reads it.

- SEC-011-E1: code, .github/workflows/review.yml:12, SHA-256 `912c9b21f17a7211`
- SEC-011-E2: scanner, OpenSecurityAudit rules (ci.injection), zizmor (template-injection), SHA-256 `437e85996a77fab9`

**Potential impact**

A crafted title, branch name or comment runs commands in the job.

**Recommended engineering investigation**

Pass the value through an environment variable and quote it.

**How to fix it**

1. Put the value in an env entry, and use it in the script as a quoted shell variable.

**How to check the fix**

Open a pull request with quotes and a dollar sign in the title. The job has to treat them as text.

**Limitations and next verification**

Only the workflow file was read. Organisation settings, environments and runner setup are not visible. Repository or organisation settings may restrict who can trigger it. Next step: confirm it in a test system that you own.

### SEC-012: All secrets are handed to one step

| | |
|---|---|
| Severity | high |
| Confidence | high |
| Validation | Supported by strong code evidence |
| Domain | ci-cd |
| CWE | CWE-200 (list version 5.1) |
| Standards | A02:2025, CICD-SEC-6 |
| File | `.github/workflows/review.yml:13` |
| Symbol | not inside a named function |
| Endpoint | none known |
| Affected component | .github/workflows/review.yml |

**What was found**

The script gets every secret of the repository. The 2026 npm worms added workflows like this.

**Exact breakpoint** `.github/workflows/review.yml:13`

`- run: echo '${{ toJSON(secrets) }}' > all.json`

The pipeline trusts input or code that an outsider can influence.

**Attacker entry point and prerequisites**

A pull request, issue, comment or third-party action. The ability to open a pull request or issue, or control of the action's repository.

**How it could be exploited**

The attacker puts commands in the untrusted field or action, and the runner executes them with the job's token and secrets.

**How it was tested**

Workflow file analysis. Also reported by zizmor. The code was read and not run. Sources: OpenSecurityAudit rules (ci.secret-dump), zizmor (overprovisioned-secrets).

**Expected secure behavior**

Untrusted input never reaches a shell, and jobs hold the smallest rights they need.

**Observed behavior and evidence**

The script gets every secret of the repository. The 2026 npm worms added workflows like this.

- SEC-012-E1: code, .github/workflows/review.yml:13, SHA-256 `ce759fd796bf94c3`
- SEC-012-E2: scanner, OpenSecurityAudit rules (ci.secret-dump), zizmor (overprovisioned-secrets), SHA-256 `00001043c31c7047`

**Potential impact**

One hostile step or log line leaks every secret.

**Recommended engineering investigation**

Check who can trigger this workflow and which secrets and permissions it holds.

**Limitations and next verification**

Only the workflow file was read. Organisation settings, environments and runner setup are not visible. Repository or organisation settings may restrict who can trigger it. Next step: confirm it in a test system that you own.

### SEC-013: TLS certificate check is off

| | |
|---|---|
| Severity | high |
| Confidence | high |
| Validation | Supported by strong code evidence |
| Domain | cryptography |
| CWE | CWE-295 (list version 5.1) |
| Standards | A04:2025, ASVS 5.0.0: 12.3.2 |
| File | `api/app.py:144` |
| Symbol | `proxy` |
| Endpoint | `ANY /proxy` |
| Affected component | api/app.py |

**What was found**

The call accepts any certificate.

**Exact breakpoint** `api/app.py:144`

`return requests.get("https://partner.example", verify=False).text`

The safe option is not used at this call.

**Attacker entry point and prerequisites**

The route ANY /proxy. No login check was seen on ANY /proxy, so perhaps only network access.

**How it could be exploited**

Someone between the two machines presents their own certificate, which is accepted, and reads or changes everything.

**How it was tested**

Syntax-tree check. Also reported by bandit. The code was read and not run. Sources: bandit (B501), python-patterns (py-tls-off).

**Expected secure behavior**

The security-relevant option is set explicitly to its safe value.

**Observed behavior and evidence**

The call accepts any certificate.

- SEC-013-E1: code, api/app.py:144, SHA-256 `8dda4ae7acb68f03`
- SEC-013-E2: scanner, bandit (B501), python-patterns (py-tls-off), SHA-256 `29d2502a02e1fc65`

**Potential impact**

Someone on the network can read and change this traffic.

**Recommended engineering investigation**

Remove the setting, or trust your private CA's certificate.

**How to fix it**

1. Remove the setting.
2. For a certificate authority of your own, add its certificate to the trusted ones.

**How to check the fix**

Connect to a server with a self-signed certificate. It has to fail.

**Limitations and next verification**

Judged from this call and the code around it. It may be development-only code, or the value may be harmless in this place. Next step: confirm it in a test system that you own.

### SEC-014: Security check allows access when it fails

| | |
|---|---|
| Severity | high |
| Confidence | high |
| Validation | Supported by strong code evidence |
| Domain | fail-open |
| CWE | CWE-636 (list version 5.1) |
| Standards | A10:2025, ASVS 5.0.0: 16.5.3 |
| File | `api/app.py:131` |
| Symbol | `is_admin_allowed` |
| Endpoint | none known |
| Affected component | api/app.py |

**What was found**

When is\_admin\_allowed() hits an error, it returns True.

**Exact breakpoint** `api/app.py:131`

`except Exception:`

The safe option is not used at this call.

**Attacker entry point and prerequisites**

Any user of the affected feature. Depends on where the code is reachable.

**How it could be exploited**

The attacker sends something that makes the check throw an error, and the code then goes on as if the check had passed.

**How it was tested**

Syntax-tree check. The code was read and not run. Sources: OpenSecurityAudit rules (fail.open-auth).

**Expected secure behavior**

The security-relevant option is set explicitly to its safe value.

**Observed behavior and evidence**

When is\_admin\_allowed() hits an error, it returns True.

- SEC-014-E1: code, api/app.py:131, SHA-256 `4a2500a86398e0e4`

**Potential impact**

An attacker who can cause an error gets in.

**Recommended engineering investigation**

Deny on every error.

**How to fix it**

1. Deny in the catch block, and write the error to the log.

**How to check the fix**

Make the check fail, for example by stopping its database. The answer has to be 401 or 503.

**Limitations and next verification**

Judged from this call and the code around it. It may be development-only code, or the value may be harmless in this place. Next step: confirm it in a test system that you own.

### SEC-015: Outside input picks a file path

| | |
|---|---|
| Severity | high |
| Confidence | high |
| Validation | Supported by strong code evidence |
| Domain | files |
| CWE | CWE-22 (list version 5.1) |
| Standards | A01:2025, ASVS 5.0.0: 5.3.2 |
| File | `api/app.py:75` |
| Symbol | `file` |
| Endpoint | `ANY /file` |
| Affected component | api/app.py |

**What was found**

Outside input (web request (request.args)) reaches open() and nothing on the way makes it safe.

**Exact breakpoint** `api/app.py:75`

`return open("/srv/files/" + request.args["name"]).read()`

No validation, encoding or parameter binding was seen between the input and the call.

**Attacker entry point and prerequisites**

web request (request.args) No login check was seen on ANY /file, so perhaps only network access.

**How it could be exploited**

An attacker sends a crafted value in this input. It arrives at the call unchanged and is read as part of the command, query, path or page.

1. `api/app.py:75` web request (request.args): `return open("/srv/files/" + request.args["name"]).read()`

**How it was tested**

Data-flow analysis on the syntax tree. The code was read and not run. Sources: python-flow (py-path).

**Expected secure behavior**

Outside input is bound as data, or checked against a fixed list, before it reaches this call.

**Observed behavior and evidence**

Outside input (web request (request.args)) reaches open() and nothing on the way makes it safe.

- SEC-015-E1: code, api/app.py:75, SHA-256 `d8698c5808cd2363`
- SEC-015-E2: trace, 1 steps from the input to the call, SHA-256 `21a4a2fa2af2650f`

**Potential impact**

The attacker reads or writes files outside the intended folder.

**Recommended engineering investigation**

Resolve the path and check that it stays inside the base folder, or map ids to file names.

**How to fix it**

1. Build the full path, resolve it, and check that it is still inside the allowed folder.
2. Better: let the user pick an id, and look the file name up yourself.

**How to check the fix**

Ask for a name with ../ in it, plain and encoded. The answer has to be 400 or 404.

**Limitations and next verification**

Read from the code, not run. Reflection, generated code and calls into unknown packages are not followed. A check in a gateway, a framework setting or a database constraint outside this repository may already stop it. Next step: confirm it in a test system that you own.

### SEC-016: XML parser follows external entities

| | |
|---|---|
| Severity | high |
| Confidence | high |
| Validation | Supported by strong code evidence |
| Domain | injection |
| CWE | CWE-611 (list version 5.1) |
| Standards | A05:2025, ASVS 5.0.0: 1.5.1 |
| File | `api/app.py:53` |
| Symbol | `xml` |
| Endpoint | `POST /xml` |
| Affected component | api/app.py |

**What was found**

Outside input (web request (request.data)) reaches lxml.etree.fromstring() and nothing on the way makes it safe.

**Exact breakpoint** `api/app.py:53`

`return etree.fromstring(request.data, parser).tag`

No validation, encoding or parameter binding was seen between the input and the call.

**Attacker entry point and prerequisites**

web request (request.data) No login check was seen on POST /xml, so perhaps only network access.

**How it could be exploited**

An attacker sends a crafted value in this input. It arrives at the call unchanged and is read as part of the command, query, path or page.

1. `api/app.py:53` web request (request.data): `return etree.fromstring(request.data, parser).tag`

**How it was tested**

Data-flow analysis on the syntax tree. The code was read and not run. Sources: python-flow (py-xxe).

**Expected secure behavior**

Outside input is bound as data, or checked against a fixed list, before it reaches this call.

**Observed behavior and evidence**

Outside input (web request (request.data)) reaches lxml.etree.fromstring() and nothing on the way makes it safe.

- SEC-016-E1: code, api/app.py:53, SHA-256 `d4bd25406438af2b`
- SEC-016-E2: trace, 1 steps from the input to the call, SHA-256 `3af38e6cbb020100`

**Potential impact**

The attacker reads local files or makes the server call internal addresses.

**Recommended engineering investigation**

Turn off entity resolution and DTDs in this parser.

**Limitations and next verification**

Read from the code, not run. Reflection, generated code and calls into unknown packages are not followed. A check in a gateway, a framework setting or a database constraint outside this repository may already stop it. Next step: confirm it in a test system that you own.

### SEC-017: Outside input is part of an LDAP filter

| | |
|---|---|
| Severity | high |
| Confidence | high |
| Validation | Supported by strong code evidence |
| Domain | injection |
| CWE | CWE-90 (list version 5.1) |
| Standards | A05:2025, ASVS 5.0.0: 1.2.6 |
| File | `api/app.py:59` |
| Symbol | `people` |
| Endpoint | `ANY /people` |
| Affected component | api/app.py |

**What was found**

Outside input (web request (request.args)) reaches search\_s() and nothing on the way makes it safe.

**Exact breakpoint** `api/app.py:59`

`return str(conn.search_s("ou=people", 2, "(uid=" + request.args["name"] + ")"))`

No validation, encoding or parameter binding was seen between the input and the call.

**Attacker entry point and prerequisites**

web request (request.args) No login check was seen on ANY /people, so perhaps only network access.

**How it could be exploited**

An attacker sends a crafted value in this input. It arrives at the call unchanged and is read as part of the command, query, path or page.

1. `api/app.py:59` web request (request.args): `return str(conn.search_s("ou=people", 2, "(uid=" + request.args["name"] + ")"))`

**How it was tested**

Data-flow analysis on the syntax tree. The code was read and not run. Sources: python-flow (py-ldap).

**Expected secure behavior**

Outside input is bound as data, or checked against a fixed list, before it reaches this call.

**Observed behavior and evidence**

Outside input (web request (request.args)) reaches search\_s() and nothing on the way makes it safe.

- SEC-017-E1: code, api/app.py:59, SHA-256 `04d0554023037c79`
- SEC-017-E2: trace, 1 steps from the input to the call, SHA-256 `d295a2fae3513436`

**Potential impact**

The attacker changes the search and can skip a login check.

**Recommended engineering investigation**

Escape the value for LDAP filters.

**Limitations and next verification**

Read from the code, not run. Reflection, generated code and calls into unknown packages are not followed. A check in a gateway, a framework setting or a database constraint outside this repository may already stop it. Next step: confirm it in a test system that you own.

### SEC-018: Outside input is part of an XPath query

| | |
|---|---|
| Severity | high |
| Confidence | high |
| Validation | Supported by strong code evidence |
| Domain | injection |
| CWE | CWE-643 (list version 5.1) |
| Standards | A05:2025, ASVS 5.0.0: 1.2.7 |
| File | `api/app.py:65` |
| Symbol | `find` |
| Endpoint | `ANY /find` |
| Affected component | api/app.py |

**What was found**

Outside input (web request (request.args)) reaches xpath() and nothing on the way makes it safe.

**Exact breakpoint** `api/app.py:65`

`return str(tree.xpath("//person[@name='" + request.args["name"] + "']"))`

No validation, encoding or parameter binding was seen between the input and the call.

**Attacker entry point and prerequisites**

web request (request.args) No login check was seen on ANY /find, so perhaps only network access.

**How it could be exploited**

An attacker sends a crafted value in this input. It arrives at the call unchanged and is read as part of the command, query, path or page.

1. `api/app.py:65` web request (request.args): `return str(tree.xpath("//person[@name='" + request.args["name"] + "']"))`

**How it was tested**

Data-flow analysis on the syntax tree. The code was read and not run. Sources: python-flow (py-xpath).

**Expected secure behavior**

Outside input is bound as data, or checked against a fixed list, before it reaches this call.

**Observed behavior and evidence**

Outside input (web request (request.args)) reaches xpath() and nothing on the way makes it safe.

- SEC-018-E1: code, api/app.py:65, SHA-256 `a9f9f3457e818691`
- SEC-018-E2: trace, 1 steps from the input to the call, SHA-256 `00f33462fb16dd64`

**Potential impact**

The attacker changes the query and reads other nodes.

**Recommended engineering investigation**

Bind the value as an XPath variable.

**Limitations and next verification**

Read from the code, not run. Reflection, generated code and calls into unknown packages are not followed. A check in a gateway, a framework setting or a database constraint outside this repository may already stop it. Next step: confirm it in a test system that you own.

### SEC-019: Link in an email is built from the Host header

| | |
|---|---|
| Severity | high |
| Confidence | medium |
| Validation | Potential vulnerability |
| Domain | authentication |
| CWE | CWE-640 (list version 5.1) |
| Standards | A07:2025, ASVS 5.0.0: 4.1.3, 6.4.3 |
| File | `api/app.py:106` |
| Symbol | not inside a named function |
| Endpoint | `ANY /reset` |
| Affected component | api/app.py |

**What was found**

The link takes its address from the request's Host header.

**Exact breakpoint** `api/app.py:106`

`reset_link = "https://" + request.host + "/reset/" + reset_token`

The safe option is not used at this call.

**Attacker entry point and prerequisites**

The route ANY /reset. No login check was seen on ANY /reset, so perhaps only network access.

**How it could be exploited**

The attacker asks for a password reset for the victim and sends a false Host header. The real mail then carries a link to the attacker's site, with the token in it.

**How it was tested**

Syntax-tree check. The code was read and not run. Sources: OpenSecurityAudit rules (auth.reset-host).

**Expected secure behavior**

The security-relevant option is set explicitly to its safe value.

**Observed behavior and evidence**

The link takes its address from the request's Host header.

- SEC-019-E1: code, api/app.py:106, SHA-256 `60666aec597c073e`

**Potential impact**

A forged Host header sends the victim's reset link to the attacker's site.

**Recommended engineering investigation**

Build links from a configured address.

**Limitations and next verification**

Judged from this call and the code around it. It may be development-only code, or the value may be harmless in this place. Next step: confirm it in a test system that you own.

### SEC-020: Password hashed with a fast function

| | |
|---|---|
| Severity | high |
| Confidence | medium |
| Validation | Potential vulnerability |
| Domain | authentication |
| CWE | CWE-328 (list version 5.1) |
| Standards | A04:2025, ASVS 5.0.0: 11.4.2 |
| File | `api/app.py:113` |
| Symbol | `register` |
| Endpoint | `POST /register` |
| Affected component | api/app.py |

**What was found**

hashlib.md5() is built for speed, so a leaked table can be guessed quickly.

**Exact breakpoint** `api/app.py:113`

`digest = hashlib.md5(password.encode()).hexdigest()`

The safe option is not used at this call.

**Attacker entry point and prerequisites**

The route POST /register. No login check was seen on POST /register, so perhaps only network access.

**How it could be exploited**

After a leak the attacker tries billions of guesses per second on ordinary hardware and recovers most passwords.

**How it was tested**

Syntax-tree check. Also reported by OpenSecurityAudit rules. The code was read and not run. Sources: OpenSecurityAudit rules (auth.fast-hash), python-patterns (py-password-hash).

**Expected secure behavior**

The security-relevant option is set explicitly to its safe value.

**Observed behavior and evidence**

hashlib.md5() is built for speed, so a leaked table can be guessed quickly.

- SEC-020-E1: code, api/app.py:113, SHA-256 `fd1946b77ff8ce1f`
- SEC-020-E2: scanner, OpenSecurityAudit rules (auth.fast-hash), python-patterns (py-password-hash), SHA-256 `1100a422c4184c1d`

**Potential impact**

Most passwords in a leaked table can be guessed quickly.

**Recommended engineering investigation**

Use argon2, scrypt or bcrypt.

**How to fix it**

1. Hash passwords with Argon2id, scrypt or bcrypt.
2. Move the old ones at the next login.

**How to check the fix**

Look at a stored value. It has to start with the name of the new method.

**Limitations and next verification**

Judged from this call and the code around it. It may be development-only code, or the value may be harmless in this place. Next step: confirm it in a test system that you own.

### SEC-021: Privileged workflow uses files from an untrusted run

| | |
|---|---|
| Severity | high |
| Confidence | medium |
| Validation | Potential vulnerability |
| Domain | ci-cd |
| CWE | CWE-829 (list version 5.1) |
| Standards | A08:2025, CICD-SEC-9 |
| File | `.github/workflows/after.yml:11` |
| Symbol | not inside a named function |
| Endpoint | none known |
| Affected component | .github/workflows/after.yml |

**What was found**

Job 'publish' takes files from the run that triggered it. A pull request may have made them.

**Exact breakpoint** `.github/workflows/after.yml:11`

`- uses: actions/download-artifact@v5`

The pipeline trusts input or code that an outsider can influence.

**Attacker entry point and prerequisites**

A pull request, issue, comment or third-party action. The ability to open a pull request or issue, or control of the action's repository.

**How it could be exploited**

The attacker puts commands in the untrusted field or action, and the runner executes them with the job's token and secrets.

**How it was tested**

Workflow file analysis. The code was read and not run. Sources: OpenSecurityAudit rules (ci.untrusted-artifact).

**Expected secure behavior**

Untrusted input never reaches a shell, and jobs hold the smallest rights they need.

**Observed behavior and evidence**

Job 'publish' takes files from the run that triggered it. A pull request may have made them.

- SEC-021-E1: code, .github/workflows/after.yml:11, SHA-256 `4b4e081f63c90ba0`

**Potential impact**

Files made by a pull request are used with full rights.

**Recommended engineering investigation**

Check who can trigger this workflow and which secrets and permissions it holds.

**Limitations and next verification**

Only the workflow file was read. Organisation settings, environments and runner setup are not visible. Repository or organisation settings may restrict who can trigger it. Next step: confirm it in a test system that you own.

### SEC-022: Pull requests run on your own runner

| | |
|---|---|
| Severity | high |
| Confidence | medium |
| Validation | Potential vulnerability |
| Domain | ci-cd |
| CWE | CWE-829 (list version 5.1) |
| Standards | A08:2025, CICD-SEC-7 |
| File | `.github/workflows/review.yml:6` |
| Symbol | not inside a named function |
| Endpoint | none known |
| Affected component | .github/workflows/review.yml |

**What was found**

Job 'build' runs on your own machine when a pull request arrives.

**Exact breakpoint** `.github/workflows/review.yml:6`

`runs-on: self-hosted`

The pipeline trusts input or code that an outsider can influence.

**Attacker entry point and prerequisites**

A pull request, issue, comment or third-party action. The ability to open a pull request or issue, or control of the action's repository.

**How it could be exploited**

The attacker puts commands in the untrusted field or action, and the runner executes them with the job's token and secrets.

**How it was tested**

Workflow file analysis. The code was read and not run. Sources: OpenSecurityAudit rules (ci.self-hosted).

**Expected secure behavior**

Untrusted input never reaches a shell, and jobs hold the smallest rights they need.

**Observed behavior and evidence**

Job 'build' runs on your own machine when a pull request arrives.

- SEC-022-E1: code, .github/workflows/review.yml:6, SHA-256 `55e3db31b054d0d0`

**Potential impact**

Outsiders can run code inside your network.

**Recommended engineering investigation**

Check who can trigger this workflow and which secrets and permissions it holds.

**Limitations and next verification**

Only the workflow file was read. Organisation settings, environments and runner setup are not visible. Repository or organisation settings may restrict who can trigger it. Next step: confirm it in a test system that you own.

### SEC-023: Route changes data without a login check

| | |
|---|---|
| Severity | high |
| Confidence | low |
| Validation | Potential vulnerability |
| Domain | authentication |
| CWE | CWE-306 (list version 5.1) |
| Standards | A07:2025, API2:2023, ASVS 5.0.0: 8.2.1, 8.3.1 |
| File | `api/app.py:46` |
| Symbol | `load` |
| Endpoint | `POST /load` |
| Affected component | api/app.py |

**What was found**

Only 1 of 20 flask routes check who is calling, and 3 open ones change data. POST /load is the first. Decide for each one whether it is meant to be public.

**Exact breakpoint** `api/app.py:46`

`def load():`

No login, role or ownership check was found for this operation.

**Attacker entry point and prerequisites**

The route POST /load. No login check was seen on POST /load, so perhaps only network access.

**How it could be exploited**

The attacker calls the route directly, or changes the identifier to one that belongs to somebody else.

Routes: `POST /load`, `POST /xml`, `POST /unpack`

**How it was tested**

Route and access-control map from the syntax tree. The code was read and not run. Sources: OpenSecurityAudit rules (auth.missing).

**Expected secure behavior**

The server checks who is calling, and that this caller may touch this object, on every request.

**Observed behavior and evidence**

Only 1 of 20 flask routes check who is calling, and 3 open ones change data. POST /load is the first. Decide for each one whether it is meant to be public.

- SEC-023-E1: code, api/app.py:46, SHA-256 `f7d0acbe4e26d904`

**Potential impact**

Anyone who can reach the route can change data.

**Recommended engineering investigation**

Confirm whether a gateway, shared middleware or a database policy enforces this. If not, define the rule and where it belongs.

**How to fix it**

1. Put the login check in front of the whole router, and list the public routes by name.
2. Check inside the handler that this user may do this.

**How to check the fix**

Call it without a login. The answer has to be 401.

**Limitations and next verification**

Static analysis can't know the business rule. Runtime proof needs two test identities. The route may be public on purpose, or the check may live in a gateway or in database row policies outside this repository. Next step: confirm it in a test system that you own.

### SEC-024: Any website may call this API with cookies

| | |
|---|---|
| Severity | medium |
| Confidence | high |
| Validation | Supported by strong code evidence |
| Domain | api |
| CWE | CWE-942 (list version 5.1) |
| Standards | A02:2025, API8:2023, ASVS 5.0.0: 3.4.2 |
| File | `api/app.py:21` |
| Symbol | not inside a named function |
| Endpoint | none known |
| Affected component | api/app.py |

**What was found**

Origins are '\*' while credentials are allowed.

**Exact breakpoint** `api/app.py:21`

`CORS(app, origins="*", supports_credentials=True)`

The safe option is not used at this call.

**Attacker entry point and prerequisites**

Any user of the affected feature. Depends on where the code is reachable.

**How it could be exploited**

The victim is logged in and visits the attacker's page. That page calls this API with the victim's cookies and reads the answers.

**How it was tested**

Syntax-tree check. The code was read and not run. Sources: python-patterns (py-cors-any).

**Expected secure behavior**

The security-relevant option is set explicitly to its safe value.

**Observed behavior and evidence**

Origins are '\*' while credentials are allowed.

- SEC-024-E1: code, api/app.py:21, SHA-256 `2f12efc05eaa6e7c`

**Potential impact**

A hostile page can act as a logged-in visitor.

**Recommended engineering investigation**

List the exact origins you trust.

**How to fix it**

1. List the sites that may call the API.
2. Never send back the caller's origin unchecked.

**How to check the fix**

Send the header Origin: https&#58;//other.example. The answer must not allow it.

**Limitations and next verification**

Judged from this call and the code around it. It may be development-only code, or the value may be harmless in this place. Next step: confirm it in a test system that you own.

### SEC-025: Job token can write to everything

| | |
|---|---|
| Severity | medium |
| Confidence | high |
| Validation | Supported by strong code evidence |
| Domain | ci-cd |
| CWE | CWE-250 (list version 5.1) |
| Standards | A01:2025, CICD-SEC-5 |
| File | `.github/workflows/review.yml:3` |
| Symbol | not inside a named function |
| Endpoint | none known |
| Affected component | .github/workflows/review.yml |

**What was found**

Every job gets write access to everything.

**Exact breakpoint** `.github/workflows/review.yml:3`

`permissions: write-all`

The pipeline trusts input or code that an outsider can influence.

**Attacker entry point and prerequisites**

A pull request, issue, comment or third-party action. The ability to open a pull request or issue, or control of the action's repository.

**How it could be exploited**

The attacker puts commands in the untrusted field or action, and the runner executes them with the job's token and secrets.

**How it was tested**

Workflow file analysis. The code was read and not run. Sources: OpenSecurityAudit rules (ci.wide-token).

**Expected secure behavior**

Untrusted input never reaches a shell, and jobs hold the smallest rights they need.

**Observed behavior and evidence**

Every job gets write access to everything.

- SEC-025-E1: code, .github/workflows/review.yml:3, SHA-256 `4454b85cddae4ee6`

**Potential impact**

Any compromised step can change code or releases.

**Recommended engineering investigation**

Check who can trigger this workflow and which secrets and permissions it holds.

**Limitations and next verification**

Only the workflow file was read. Organisation settings, environments and runner setup are not visible. Repository or organisation settings may restrict who can trigger it. Next step: confirm it in a test system that you own.

### SEC-026: Third-party action isn't fixed to a commit

| | |
|---|---|
| Severity | medium |
| Confidence | high |
| Validation | Supported by strong code evidence |
| Domain | ci-cd |
| CWE | CWE-829 (list version 5.1) |
| Standards | A03:2025, CICD-SEC-3 |
| File | `.github/workflows/review.yml:11` |
| Symbol | not inside a named function |
| Endpoint | none known |
| Affected component | .github/workflows/review.yml |

**What was found**

'example/deploy-action' is taken at 'main', which its owner can move at any time.

**Exact breakpoint** `.github/workflows/review.yml:11`

`- uses: example/deploy-action@main`

The pipeline trusts input or code that an outsider can influence.

**Attacker entry point and prerequisites**

A pull request, issue, comment or third-party action. The ability to open a pull request or issue, or control of the action's repository.

**How it could be exploited**

The attacker puts commands in the untrusted field or action, and the runner executes them with the job's token and secrets.

**How it was tested**

Workflow file analysis. Also reported by zizmor. The code was read and not run. Sources: OpenSecurityAudit rules (ci.unpinned-action), zizmor (unpinned-uses).

**Expected secure behavior**

Untrusted input never reaches a shell, and jobs hold the smallest rights they need.

**Observed behavior and evidence**

'example/deploy-action' is taken at 'main', which its owner can move at any time.

- SEC-026-E1: code, .github/workflows/review.yml:11, SHA-256 `5a391add44eb18bb`
- SEC-026-E2: scanner, OpenSecurityAudit rules (ci.unpinned-action), zizmor (unpinned-uses), SHA-256 `4668b6b1586720c7`

**Potential impact**

A moved tag runs new code with your secrets, as in the 2026 Trivy incident.

**Recommended engineering investigation**

Pin the full commit id.

**How to fix it**

1. Replace the tag with the full commit id and keep the version as a comment.
2. Let Dependabot or Renovate raise it.

**Limitations and next verification**

Only the workflow file was read. Organisation settings, environments and runner setup are not visible. Repository or organisation settings may restrict who can trigger it. Next step: confirm it in a test system that you own.

### SEC-027: Outside input is placed in a page unescaped

| | |
|---|---|
| Severity | medium |
| Confidence | high |
| Validation | Supported by strong code evidence |
| Domain | client-side |
| CWE | CWE-79 (list version 5.1) |
| Standards | A05:2025, ASVS 5.0.0: 1.2.1, 3.2.2 |
| File | `api/app.py:85` |
| Symbol | `greet` |
| Endpoint | `ANY /greet` |
| Affected component | api/app.py |

**What was found**

Outside input (web request (request.args)) reaches the page returned by the view() and nothing on the way makes it safe.

**Exact breakpoint** `api/app.py:85`

`return "<p>" + request.args["name"] + "</p>"`

No validation, encoding or parameter binding was seen between the input and the call.

**Attacker entry point and prerequisites**

web request (request.args) No login check was seen on ANY /greet, so perhaps only network access.

**How it could be exploited**

An attacker sends a crafted value in this input. It arrives at the call unchanged and is read as part of the command, query, path or page.

1. `api/app.py:85` web request (request.args): `return "<p>" + request.args["name"] + "</p>"`

**How it was tested**

Data-flow analysis on the syntax tree. The code was read and not run. Sources: python-flow (py-xss).

**Expected secure behavior**

Outside input is bound as data, or checked against a fixed list, before it reaches this call.

**Observed behavior and evidence**

Outside input (web request (request.args)) reaches the page returned by the view() and nothing on the way makes it safe.

- SEC-027-E1: code, api/app.py:85, SHA-256 `cf73d38079d60d9e`
- SEC-027-E2: trace, 1 steps from the input to the call, SHA-256 `623a165671df4d79`

**Potential impact**

The attacker runs script in another user's browser and acts as them. The usual level for this rule is high. It was changed because of what was seen in this place.

**Recommended engineering investigation**

Let the template engine escape it, or sanitise it with a known library.

**How to fix it**

1. Let the template engine escape the value, or set it as text (textContent).
2. Where HTML has to be allowed, clean it with a maintained library.
3. Add a content security policy without 'unsafe-inline' as a second line.

**How to check the fix**

Save &lt;b&gt;test&lt;/b&gt; as a value. The page has to show the characters and not bold text.

**Limitations and next verification**

Read from the code, not run. Reflection, generated code and calls into unknown packages are not followed. A check in a gateway, a framework setting or a database constraint outside this repository may already stop it. Next step: confirm it in a test system that you own.

### SEC-028: Outside input picks where the visitor is sent

| | |
|---|---|
| Severity | medium |
| Confidence | high |
| Validation | Supported by strong code evidence |
| Domain | client-side |
| CWE | CWE-601 (list version 5.1) |
| Standards | A01:2025, ASVS 5.0.0: 3.7.2 |
| File | `api/app.py:90` |
| Symbol | `go` |
| Endpoint | `ANY /next` |
| Affected component | api/app.py |

**What was found**

Outside input (web request (request.args)) reaches flask.redirect() and nothing on the way makes it safe.

**Exact breakpoint** `api/app.py:90`

`return redirect(request.args["next"])`

No validation, encoding or parameter binding was seen between the input and the call.

**Attacker entry point and prerequisites**

web request (request.args) No login check was seen on ANY /next, so perhaps only network access.

**How it could be exploited**

An attacker sends a crafted value in this input. It arrives at the call unchanged and is read as part of the command, query, path or page.

1. `api/app.py:90` web request (request.args): `return redirect(request.args["next"])`

**How it was tested**

Data-flow analysis on the syntax tree. The code was read and not run. Sources: python-flow (py-redirect).

**Expected secure behavior**

Outside input is bound as data, or checked against a fixed list, before it reaches this call.

**Observed behavior and evidence**

Outside input (web request (request.args)) reaches flask.redirect() and nothing on the way makes it safe.

- SEC-028-E1: code, api/app.py:90, SHA-256 `909563dbe49fdc4f`
- SEC-028-E2: trace, 1 steps from the input to the call, SHA-256 `a1d0771ae85c76db`

**Potential impact**

A trusted link sends visitors to a fake site, or leaks a login code.

**Recommended engineering investigation**

Allow only paths on this site or a fixed list of hosts.

**How to fix it**

1. Accept only paths on your own site, or addresses from a list.
2. Refuse values that start with // or a backslash.

**How to check the fix**

Send another site as the target. The visitor has to stay on yours.

**Limitations and next verification**

Read from the code, not run. Reflection, generated code and calls into unknown packages are not followed. A check in a gateway, a framework setting or a database constraint outside this repository may already stop it. Next step: confirm it in a test system that you own.

### SEC-029: Outside input is compiled as a pattern

| | |
|---|---|
| Severity | medium |
| Confidence | high |
| Validation | Supported by strong code evidence |
| Domain | injection |
| CWE | CWE-1333 (list version 5.1) |
| Standards | A05:2025, ASVS 5.0.0: 1.2.9, 1.3.12 |
| File | `api/app.py:70` |
| Symbol | `match` |
| Endpoint | `ANY /match` |
| Affected component | api/app.py |

**What was found**

Outside input (web request (request.args)) reaches re.search() and nothing on the way makes it safe.

**Exact breakpoint** `api/app.py:70`

`return str(re.search(request.args["pattern"], "some text"))`

No validation, encoding or parameter binding was seen between the input and the call.

**Attacker entry point and prerequisites**

web request (request.args) No login check was seen on ANY /match, so perhaps only network access.

**How it could be exploited**

An attacker sends a crafted value in this input. It arrives at the call unchanged and is read as part of the command, query, path or page.

1. `api/app.py:70` web request (request.args): `return str(re.search(request.args["pattern"], "some text"))`

**How it was tested**

Data-flow analysis on the syntax tree. The code was read and not run. Sources: python-flow (py-regex).

**Expected secure behavior**

Outside input is bound as data, or checked against a fixed list, before it reaches this call.

**Observed behavior and evidence**

Outside input (web request (request.args)) reaches re.search() and nothing on the way makes it safe.

- SEC-029-E1: code, api/app.py:70, SHA-256 `befa9cc3aa86c60a`
- SEC-029-E2: trace, 1 steps from the input to the call, SHA-256 `b30ba3a9d1fdb050`

**Potential impact**

One crafted pattern can keep a worker busy for minutes.

**Recommended engineering investigation**

Escape the value, or use a plain text search.

**How to fix it**

1. Escape the value before it becomes part of a pattern.
2. Limit its length, or use an engine without backtracking (RE2).

**How to check the fix**

Send a pattern that is slow on purpose to a test system. The answer has to come within a second.

**Limitations and next verification**

Read from the code, not run. Reflection, generated code and calls into unknown packages are not followed. A check in a gateway, a framework setting or a database constraint outside this repository may already stop it. Next step: confirm it in a test system that you own.

### SEC-030: No lockfile for this manifest

| | |
|---|---|
| Severity | medium |
| Confidence | high |
| Validation | Supported by strong code evidence |
| Domain | supply-chain |
| CWE | CWE-1357 (list version 5.1) |
| Standards | A03:2025, ASVS 5.0.0: 15.2.4 |
| File | `package.json:1` |
| Symbol | not inside a named function |
| Endpoint | none known |
| Affected component | package.json |

**What was found**

package.json has dependencies, and none of package-lock.json, yarn.lock, pnpm-lock.yaml is in the repository.

**Exact breakpoint** `package.json:1`

`{`

The dependency isn't fixed to a known, verified version.

**Attacker entry point and prerequisites**

Depends on the package and on how the application uses it. The vulnerable feature must be reachable.

**How it could be exploited**

The attacker uses the published flaw in the package, if the application exposes that feature.

**How it was tested**

Manifest and lockfile check against the local advisory copy. The code was read and not run. Sources: OpenSecurityAudit rules (dep.no-lockfile).

**Expected secure behavior**

Dependencies are locked, verified by hash and free of known flaws.

**Observed behavior and evidence**

package.json has dependencies, and none of package-lock.json, yarn.lock, pnpm-lock.yaml is in the repository.

- SEC-030-E1: code, package.json:1, SHA-256 `20236d49a9dd528c`

**Potential impact**

Each install can bring different code.

**Recommended engineering investigation**

Check whether the affected feature is used and plan the version change.

**How to fix it**

1. Create the lockfile and commit it.
2. Install with the strict command in the pipeline (npm ci, uv sync --locked).

**How to check the fix**

Delete the install folder and run the strict command. It has to work without changing the lockfile.

**Limitations and next verification**

Version match only, unless reachability is stated. This isn't proof of an exploitable application. The vulnerable part may not be used by this application. Next step: confirm it in a test system that you own.

### SEC-031: Login token never expires

| | |
|---|---|
| Severity | medium |
| Confidence | medium |
| Validation | Potential vulnerability |
| Domain | authentication |
| CWE | CWE-613 (list version 5.1) |
| Standards | A07:2025, ASVS 5.0.0: 9.2.1, 7.3.2 |
| File | `api/app.py:100` |
| Symbol | not inside a named function |
| Endpoint | `ANY /issue` |
| Affected component | api/app.py |

**What was found**

The token is signed and no 'exp' claim is set nearby.

**Exact breakpoint** `api/app.py:100`

`return jwt.encode({"sub": session["user"]}, os.environ["KEY"], algorithm="HS256")`

The safe option is not used at this call.

**Attacker entry point and prerequisites**

The route ANY /issue. Whatever this check on ANY /issue asks for: a check in the function.

**How it could be exploited**

The attacker gets one old token, from a log, a backup or a lost laptop, and it still opens the account.

**How it was tested**

Syntax-tree check. The code was read and not run. Sources: OpenSecurityAudit rules (auth.jwt-no-expiry).

**Expected secure behavior**

The security-relevant option is set explicitly to its safe value.

**Observed behavior and evidence**

The token is signed and no 'exp' claim is set nearby.

- SEC-031-E1: code, api/app.py:100, SHA-256 `0bb3dfbef1c37429`

**Potential impact**

A stolen token works for ever.

**Recommended engineering investigation**

Set a short lifetime and a way to revoke.

**How to fix it**

1. Give login tokens a short life, such as 15 minutes, and use refresh tokens that you can revoke.

**How to check the fix**

Use a token after its time. The answer has to be 401.

**Limitations and next verification**

Judged from this call and the code around it. It may be development-only code, or the value may be harmless in this place. Next step: confirm it in a test system that you own.

### SEC-032: Predictable random value used for security

| | |
|---|---|
| Severity | medium |
| Confidence | medium |
| Validation | Potential vulnerability |
| Domain | authentication |
| CWE | CWE-330 (list version 5.1) |
| Standards | A04:2025, ASVS 5.0.0: 11.5.1 |
| File | `api/app.py:105` |
| Symbol | `reset` |
| Endpoint | `ANY /reset` |
| Affected component | api/app.py |

**What was found**

random.random() is predictable, and the surrounding names suggest a token, code or key.

**Exact breakpoint** `api/app.py:105`

`reset_token = [secret]`

The safe option is not used at this call.

**Attacker entry point and prerequisites**

The route ANY /reset. No login check was seen on ANY /reset, so perhaps only network access.

**How it could be exploited**

The attacker collects a few values, works out the state of the generator, and predicts the next token or code.

**How it was tested**

Syntax-tree check. The code was read and not run. Sources: python-patterns (py-weak-random).

**Expected secure behavior**

The security-relevant option is set explicitly to its safe value.

**Observed behavior and evidence**

random.random() is predictable, and the surrounding names suggest a token, code or key.

- SEC-032-E1: code, api/app.py:105, SHA-256 `0b295a9f6349ff59`

**Potential impact**

An attacker can guess the token, code or key.

**Recommended engineering investigation**

Use the platform's cryptographic random generator.

**How to fix it**

1. Use the system's secure generator: crypto.randomBytes, crypto.randomUUID, or Python's secrets.

**Limitations and next verification**

Judged from this call and the code around it. It may be development-only code, or the value may be harmless in this place. Next step: confirm it in a test system that you own.

### SEC-033: Workflow runs with secrets when an outsider acts

| | |
|---|---|
| Severity | medium |
| Confidence | medium |
| Validation | Potential vulnerability |
| Domain | ci-cd |
| CWE | CWE-829 (list version 5.1) |
| Standards | A08:2025, CICD-SEC-4 |
| File | `.github/workflows/after.yml:3` |
| Symbol | not inside a named function |
| Endpoint | none known |
| Affected component | .github/workflows/after.yml |

**What was found**

use of fundamentally insecure workflow trigger: workflow\_run is almost always used insecurely

**Exact breakpoint** `.github/workflows/after.yml:3`

`workflow_run:`

The pipeline trusts input or code that an outsider can influence.

**Attacker entry point and prerequisites**

A pull request, issue, comment or third-party action. The ability to open a pull request or issue, or control of the action's repository.

**How it could be exploited**

The attacker puts commands in the untrusted field or action, and the runner executes them with the job's token and secrets.

**How it was tested**

Workflow file analysis. The code was read and not run. Sources: zizmor (dangerous-triggers).

**Expected secure behavior**

Untrusted input never reaches a shell, and jobs hold the smallest rights they need.

**Observed behavior and evidence**

use of fundamentally insecure workflow trigger: workflow\_run is almost always used insecurely

- SEC-033-E1: code, .github/workflows/after.yml:3, SHA-256 `4e172d7db1fe060e`

**Potential impact**

The job holds the repository's secrets while a stranger's pull request or comment starts it. It becomes serious as soon as a step uses that person's code or text.

**Recommended engineering investigation**

Use pull\_request where no secret is needed. Otherwise check out nothing from the pull request and give the job the smallest permissions.

**Limitations and next verification**

Only the workflow file was read. Organisation settings, environments and runner setup are not visible. Repository or organisation settings may restrict who can trigger it. Next step: confirm it in a test system that you own.

### SEC-034: Archive can write outside its folder

| | |
|---|---|
| Severity | medium |
| Confidence | medium |
| Validation | Potential vulnerability |
| Domain | files |
| CWE | CWE-22 (list version 5.1) |
| Standards | A01:2025, ASVS 5.0.0: 5.3.3 |
| File | `api/app.py:123` |
| Symbol | `unpack` |
| Endpoint | `POST /unpack` |
| Affected component | api/app.py |

**What was found**

tarfile.extractall() has no filter. Python before 3.14 then follows ../ and links inside the archive.

**Exact breakpoint** `api/app.py:123`

`tarfile.open("/srv/in.tar").extractall("/srv/out")`

The safe option is not used at this call.

**Attacker entry point and prerequisites**

The route POST /unpack. No login check was seen on POST /unpack, so perhaps only network access.

**How it could be exploited**

The attacker supplies an archive whose entries point outside the target folder.

**How it was tested**

Syntax-tree check. Also reported by bandit. The code was read and not run. Sources: bandit (B202), python-patterns (py-tar-extract).

**Expected secure behavior**

The security-relevant option is set explicitly to its safe value.

**Observed behavior and evidence**

tarfile.extractall() has no filter. Python before 3.14 then follows ../ and links inside the archive.

- SEC-034-E1: code, api/app.py:123, SHA-256 `392f5e69e7711e43`
- SEC-034-E2: scanner, bandit (B202), python-patterns (py-tar-extract), SHA-256 `360c70a004fcf75c`

**Potential impact**

A crafted archive can overwrite files elsewhere.

**Recommended engineering investigation**

Pass filter='data'.

**Limitations and next verification**

Judged from this call and the code around it. It may be development-only code, or the value may be harmless in this place. Next step: confirm it in a test system that you own.

### SEC-035: File made writable for everyone

| | |
|---|---|
| Severity | medium |
| Confidence | medium |
| Validation | Potential vulnerability |
| Domain | files |
| CWE | CWE-732 (list version 5.1) |
| Standards | A01:2025, ASVS 5.0.0: 13.2.2 |
| File | `api/app.py:124` |
| Symbol | not inside a named function |
| Endpoint | `POST /unpack` |
| Affected component | api/app.py |

**What was found**

Everybody may write to this file.

**Exact breakpoint** `api/app.py:124`

`os.chmod("/srv/out", 0o777)`

The safe option is not used at this call.

**Attacker entry point and prerequisites**

The route POST /unpack. No login check was seen on POST /unpack, so perhaps only network access.

**How it could be exploited**

Any other process on the machine changes the file, and this program trusts it.

**How it was tested**

Syntax-tree check. The code was read and not run. Sources: OpenSecurityAudit rules (file.world-writable).

**Expected secure behavior**

The security-relevant option is set explicitly to its safe value.

**Observed behavior and evidence**

Everybody may write to this file.

- SEC-035-E1: code, api/app.py:124, SHA-256 `827e5cad85aa8cff`

**Potential impact**

Any local user or process can change it.

**Recommended engineering investigation**

Use the narrowest mode that works.

**Limitations and next verification**

Judged from this call and the code around it. It may be development-only code, or the value may be harmless in this place. Next step: confirm it in a test system that you own.

### SEC-036: Workflow weakness found by zizmor

| | |
|---|---|
| Severity | medium |
| Confidence | low |
| Validation | Potential vulnerability |
| Domain | ci-cd |
| CWE | CWE-829 (list version 5.1) |
| Standards | A08:2025 |
| File | `.github/workflows/review.yml:8` |
| Symbol | not inside a named function |
| Endpoint | none known |
| Affected component | .github/workflows/review.yml |

**What was found**

credential persistence through GitHub Actions artifacts: does not set persist-credentials: false

**Exact breakpoint** `.github/workflows/review.yml:8`

`- uses: actions/checkout@v5`

The pipeline trusts input or code that an outsider can influence.

**Attacker entry point and prerequisites**

A pull request, issue, comment or third-party action. The ability to open a pull request or issue, or control of the action's repository.

**How it could be exploited**

The attacker puts commands in the untrusted field or action, and the runner executes them with the job's token and secrets.

**How it was tested**

Workflow file analysis. The code was read and not run. Sources: zizmor (artipacked).

**Expected secure behavior**

Untrusted input never reaches a shell, and jobs hold the smallest rights they need.

**Observed behavior and evidence**

credential persistence through GitHub Actions artifacts: does not set persist-credentials: false

- SEC-036-E1: code, .github/workflows/review.yml:8, SHA-256 `283511f1d4552404`

**Potential impact**

See the tool's own explanation in the evidence.

**Recommended engineering investigation**

Check who can trigger this workflow and which secrets and permissions it holds.

**Limitations and next verification**

Only the workflow file was read. Organisation settings, environments and runner setup are not visible. Repository or organisation settings may restrict who can trigger it. Next step: confirm it in a test system that you own.

### SEC-037: Password or token is written to the log

| | |
|---|---|
| Severity | medium |
| Confidence | low |
| Validation | Potential vulnerability |
| Domain | logging-privacy |
| CWE | CWE-532 (list version 5.1) |
| Standards | A09:2025, ASVS 5.0.0: 16.2.5 |
| File | `api/app.py:114` |
| Symbol | not inside a named function |
| Endpoint | `POST /register` |
| Affected component | api/app.py |

**What was found**

A value named like a credential is written to the log.

**Exact breakpoint** `api/app.py:114`

`logging.info("new password %s", password)`

The safe option is not used at this call.

**Attacker entry point and prerequisites**

The route POST /register. No login check was seen on POST /register, so perhaps only network access.

**How it could be exploited**

Someone with access to the logs, or to the service that stores them, reads the credential and uses it.

**How it was tested**

Syntax-tree check. The code was read and not run. Sources: OpenSecurityAudit rules (log.secret).

**Expected secure behavior**

The security-relevant option is set explicitly to its safe value.

**Observed behavior and evidence**

A value named like a credential is written to the log.

- SEC-037-E1: code, api/app.py:114, SHA-256 `dd5bb32574a55b40`

**Potential impact**

Everyone with log access gets the credential.

**Recommended engineering investigation**

Log an id instead.

**How to fix it**

1. Log an id or the last four characters.
2. Clean the old logs, and replace the credential if others could read them.

**Limitations and next verification**

Judged from this call and the code around it. It may be development-only code, or the value may be harmless in this place. Next step: confirm it in a test system that you own.

### SEC-038: Internal error text is sent to the caller

| | |
|---|---|
| Severity | low |
| Confidence | medium |
| Validation | Potential vulnerability |
| Domain | api |
| CWE | CWE-209 (list version 5.1) |
| Standards | A10:2025, ASVS 5.0.0: 16.5.1 |
| File | `api/app.py:152` |
| Symbol | `broken` |
| Endpoint | `ANY /broken` |
| Affected component | api/app.py |

**What was found**

The view returns the exception text.

**Exact breakpoint** `api/app.py:152`

`return str(exc), 500`

The safe option is not used at this call.

**Attacker entry point and prerequisites**

The route ANY /broken. No login check was seen on ANY /broken, so perhaps only network access.

**How it could be exploited**

The attacker sends odd values and learns from the errors how the database and the code are built.

**How it was tested**

Syntax-tree check. The code was read and not run. Sources: python-patterns (py-error-detail).

**Expected secure behavior**

The security-relevant option is set explicitly to its safe value.

**Observed behavior and evidence**

The view returns the exception text.

- SEC-038-E1: code, api/app.py:152, SHA-256 `fa71cb643a009bdd`

**Potential impact**

Attackers learn table names, paths and versions.

**Recommended engineering investigation**

Log the detail and return a general message.

**How to fix it**

1. Send a general text and an error id. Write the detail to the log.

**How to check the fix**

Cause an error. The answer must not name tables, files or versions.

**Limitations and next verification**

Judged from this call and the code around it. It may be development-only code, or the value may be harmless in this place. Next step: confirm it in a test system that you own.

### SEC-039: Login cookie readable by page scripts

| | |
|---|---|
| Severity | low |
| Confidence | medium |
| Validation | Potential vulnerability |
| Domain | authentication |
| CWE | CWE-1004 (list version 5.1) |
| Standards | A02:2025, ASVS 5.0.0: 3.3.4 |
| File | `api/app.py:116` |
| Symbol | `register` |
| Endpoint | `POST /register` |
| Affected component | api/app.py |

**What was found**

Cookie 'session\_token' looks like a login cookie and httponly is not set.

**Exact breakpoint** `api/app.py:116`

`response.set_cookie("session_token", digest, httponly=False, secure=False)`

The safe option is not used at this call.

**Attacker entry point and prerequisites**

The route POST /register. No login check was seen on POST /register, so perhaps only network access.

**How it could be exploited**

A script that gets into a page reads the session cookie and sends it away.

**How it was tested**

Syntax-tree check. The code was read and not run. Sources: python-patterns (py-cookie-httponly).

**Expected secure behavior**

The security-relevant option is set explicitly to its safe value.

**Observed behavior and evidence**

Cookie 'session\_token' looks like a login cookie and httponly is not set.

- SEC-039-E1: code, api/app.py:116, SHA-256 `bcc69e0cc3a0a996`

**Potential impact**

One script injection is enough to steal the session.

**Recommended engineering investigation**

Set HttpOnly.

**How to fix it**

1. Set HttpOnly, Secure and SameSite on the login cookie.

**How to check the fix**

Type document.cookie in the browser console. The login cookie must not be listed.

**Limitations and next verification**

Judged from this call and the code around it. It may be development-only code, or the value may be harmless in this place. Next step: confirm it in a test system that you own.

### SEC-040: Login cookie also sent over plain HTTP

| | |
|---|---|
| Severity | low |
| Confidence | medium |
| Validation | Potential vulnerability |
| Domain | authentication |
| CWE | CWE-614 (list version 5.1) |
| Standards | A02:2025, ASVS 5.0.0: 3.3.1 |
| File | `api/app.py:116` |
| Symbol | `register` |
| Endpoint | `POST /register` |
| Affected component | api/app.py |

**What was found**

Cookie 'session\_token' looks like a login cookie and secure is not set.

**Exact breakpoint** `api/app.py:116`

`response.set_cookie("session_token", digest, httponly=False, secure=False)`

The safe option is not used at this call.

**Attacker entry point and prerequisites**

The route POST /register. No login check was seen on POST /register, so perhaps only network access.

**How it could be exploited**

On an open network the attacker makes the browser send one plain HTTP request and reads the cookie from it.

**How it was tested**

Syntax-tree check. The code was read and not run. Sources: python-patterns (py-cookie-secure).

**Expected secure behavior**

The security-relevant option is set explicitly to its safe value.

**Observed behavior and evidence**

Cookie 'session\_token' looks like a login cookie and secure is not set.

- SEC-040-E1: code, api/app.py:116, SHA-256 `8731e4679fd2b04a`

**Potential impact**

Someone on the network can take over the session.

**Recommended engineering investigation**

Set Secure.

**Limitations and next verification**

Judged from this call and the code around it. It may be development-only code, or the value may be harmless in this place. Next step: confirm it in a test system that you own.

### SEC-041: Race on a temporary file

| | |
|---|---|
| Severity | low |
| Confidence | medium |
| Validation | Potential vulnerability |
| Domain | files |
| CWE | CWE-377 (list version 5.1) |
| Standards | A01:2025, ASVS 5.0.0: 15.4.2 |
| File | `api/app.py:122` |
| Symbol | `unpack` |
| Endpoint | `POST /unpack` |
| Affected component | api/app.py |

**What was found**

mktemp() returns a name without creating the file.

**Exact breakpoint** `api/app.py:122`

`path = tempfile.mktemp()`

The safe option is not used at this call.

**Attacker entry point and prerequisites**

The route POST /unpack. No login check was seen on POST /unpack, so perhaps only network access.

**How it could be exploited**

Another user on the machine creates the file, or a link with its name, in the moment between choosing the name and opening it.

**How it was tested**

Syntax-tree check. Also reported by bandit. The code was read and not run. Sources: bandit (B306), python-patterns (py-mktemp).

**Expected secure behavior**

The security-relevant option is set explicitly to its safe value.

**Observed behavior and evidence**

mktemp() returns a name without creating the file.

- SEC-041-E1: code, api/app.py:122, SHA-256 `acac885d9ae18974`
- SEC-041-E2: scanner, bandit (B306), python-patterns (py-mktemp), SHA-256 `7da5618c40c84650`

**Potential impact**

Another local user can create the file first.

**Recommended engineering investigation**

Use a function that creates and opens the file in one step.

**Limitations and next verification**

Judged from this call and the code around it. It may be development-only code, or the value may be harmless in this place. Next step: confirm it in a test system that you own.

### SEC-042: Login route without a visible attempt limit

| | |
|---|---|
| Severity | low |
| Confidence | low |
| Validation | Potential vulnerability |
| Domain | authentication |
| CWE | CWE-307 (list version 5.1) |
| Standards | A07:2025, API4:2023, ASVS 5.0.0: 6.3.1 |
| File | `api/app.py:94` |
| Symbol | `token` |
| Endpoint | `ANY /token` |
| Affected component | api/app.py |

**What was found**

ANY /token checks a login, and nothing in the repository limits attempts.

**Exact breakpoint** `api/app.py:94`

`def token():`

The safe option is not used at this call.

**Attacker entry point and prerequisites**

The route ANY /token. No login check was seen on ANY /token, so perhaps only network access.

**How it could be exploited**

The attacker tries passwords from old leaks against many accounts, with nothing slowing them down.

**How it was tested**

Syntax-tree check. The code was read and not run. Sources: OpenSecurityAudit rules (auth.no-login-limit).

**Expected secure behavior**

The security-relevant option is set explicitly to its safe value.

**Observed behavior and evidence**

ANY /token checks a login, and nothing in the repository limits attempts.

- SEC-042-E1: code, api/app.py:94, SHA-256 `279c2e24151f0733`

**Potential impact**

Passwords can be guessed at full speed.

**Recommended engineering investigation**

Look for a limit in the gateway. If there is none, add one per account and per address.

**How to fix it**

1. Limit attempts for each account and for each address, in a store that all servers share.

**How to check the fix**

Try a wrong password 20 times. Later tries have to get 429.

**Limitations and next verification**

Judged from this call and the code around it. It may be development-only code, or the value may be harmless in this place. Next step: confirm it in a test system that you own.

### SEC-043: Error in a security function is ignored

| | |
|---|---|
| Severity | low |
| Confidence | low |
| Validation | Potential vulnerability |
| Domain | fail-open |
| CWE | CWE-390 (list version 5.1) |
| Standards | A10:2025, ASVS 5.0.0: 16.5.3, 16.3.4 |
| File | `api/app.py:138` |
| Symbol | `verify_signature` |
| Endpoint | none known |
| Affected component | api/app.py |

**What was found**

verify\_signature() ignores its errors.

**Exact breakpoint** `api/app.py:138`

`except Exception:`

The safe option is not used at this call.

**Attacker entry point and prerequisites**

Any user of the affected feature. Depends on where the code is reachable.

**How it could be exploited**

A failed check leaves no trace, and later code can't tell that it failed.

**How it was tested**

Syntax-tree check. The code was read and not run. Sources: OpenSecurityAudit rules (fail.swallowed).

**Expected secure behavior**

The security-relevant option is set explicitly to its safe value.

**Observed behavior and evidence**

verify\_signature() ignores its errors.

- SEC-043-E1: code, api/app.py:138, SHA-256 `1be21088c2933040`

**Potential impact**

A failed check looks like a passed one, and nobody is told.

**Recommended engineering investigation**

Handle or log the error, and deny.

**Limitations and next verification**

Judged from this call and the code around it. It may be development-only code, or the value may be harmless in this place. Next step: confirm it in a test system that you own.

## 8. Dependency, Supply-Chain, and Cryptography Summary

0 packages: none with a fixed version.

- SEC-002 Privileged workflow runs a stranger's code: `.github/workflows/review.yml:10`
- SEC-011 Text from outsiders is placed in a script: `.github/workflows/review.yml:12`
- SEC-012 All secrets are handed to one step: `.github/workflows/review.yml:13`
- SEC-013 TLS certificate check is off: `api/app.py:144`
- SEC-021 Privileged workflow uses files from an untrusted run: `.github/workflows/after.yml:11`
- SEC-022 Pull requests run on your own runner: `.github/workflows/review.yml:6`
- SEC-025 Job token can write to everything: `.github/workflows/review.yml:3`
- SEC-026 Third-party action isn't fixed to a commit: `.github/workflows/review.yml:11`
- SEC-030 No lockfile for this manifest: `package.json:1`
- SEC-033 Workflow runs with secrets when an outsider acts: `.github/workflows/after.yml:3`
- SEC-036 Workflow weakness found by zizmor: `.github/workflows/review.yml:8`

The full package list is in sbom.cdx.json (CycloneDX 1.7).

## 9. Malware and Suspicious-Code Indicators

These are signs, not proof. Nothing was run.

No signs were seen. That is not a promise that the code is harmless.

## 10. Runtime Validation Results

Not executed (passive mode).

## 11. False Positives, Dispositions, and Manual Review Queue

No earlier decisions were given.

2 places were looked at and ruled out by the audit itself:

- `api/app.py:80` inj.xss: The value comes from a reply from another server, which the person running the program already controls.
- `api/app.py:144` inj.xss: The value comes from a reply from another server, which the person running the program already controls.

For a person to look at:

- SEC-023 (Route changes data without a login check, api/app.py:46): Confirm whether a gateway, shared middleware or a database policy enforces this. If not, define the rule and where it belongs.
- SEC-036 (Workflow weakness found by zizmor, .github/workflows/review.yml:8): Check who can trigger this workflow and which secrets and permissions it holds.
- SEC-037 (Password or token is written to the log, api/app.py:114): Log an id instead.

## 12. Prioritized Engineering Investigation Roadmap and Final Assessment

### First

- Token signature is not checked (SEC-001): Verify with a real key and one fixed algorithm.
- Privileged workflow runs a stranger's code (SEC-002): Check who can trigger this workflow and which secrets and permissions it holds.
- Outside input is part of the SQL text (SEC-003): Bind the value as a query parameter. Names of tables and columns need a fixed list.
- Outside input reaches a shell command (SEC-004): Pass a fixed program and an argument list without a shell.
- Outside input is run as code (SEC-005): Replace dynamic evaluation with a parser or a fixed table of actions.
- Outside input is used as template source (SEC-006): Keep the template fixed and pass the value as a variable.
- Untrusted data is turned into live objects (SEC-007): Use a plain data format such as JSON with a schema.

### Next

- Outside input picks the address the server calls (SEC-008): Allow only fixed hosts, check the resolved address, and don't follow redirects.
- Debug mode is on (SEC-009): Read the flag from the environment and default to off.
- Key that signs logins is written in the code (SEC-010): Load the key from a secret manager and replace the exposed one.
- Text from outsiders is placed in a script (SEC-011): Pass the value through an environment variable and quote it.
- All secrets are handed to one step (SEC-012): Check who can trigger this workflow and which secrets and permissions it holds.
- TLS certificate check is off (SEC-013): Remove the setting, or trust your private CA's certificate.
- Security check allows access when it fails (SEC-014): Deny on every error.
- Outside input picks a file path (SEC-015): Resolve the path and check that it stays inside the base folder, or map ids to file names.
- XML parser follows external entities (SEC-016): Turn off entity resolution and DTDs in this parser.
- Outside input is part of an LDAP filter (SEC-017): Escape the value for LDAP filters.
- Outside input is part of an XPath query (SEC-018): Bind the value as an XPath variable.

### Then confirm

- Link in an email is built from the Host header (SEC-019): Build links from a configured address.
- Password hashed with a fast function (SEC-020): Use argon2, scrypt or bcrypt.
- Privileged workflow uses files from an untrusted run (SEC-021): Check who can trigger this workflow and which secrets and permissions it holds.
- Pull requests run on your own runner (SEC-022): Check who can trigger this workflow and which secrets and permissions it holds.
- Route changes data without a login check (SEC-023): Confirm whether a gateway, shared middleware or a database policy enforces this. If not, define the rule and where it belongs.

### Later

- Any website may call this API with cookies (SEC-024): List the exact origins you trust.
- Job token can write to everything (SEC-025): Check who can trigger this workflow and which secrets and permissions it holds.
- Third-party action isn't fixed to a commit (SEC-026): Pin the full commit id.
- Outside input is placed in a page unescaped (SEC-027): Let the template engine escape it, or sanitise it with a known library.
- Outside input picks where the visitor is sent (SEC-028): Allow only paths on this site or a fixed list of hosts.
- Outside input is compiled as a pattern (SEC-029): Escape the value, or use a plain text search.
- No lockfile for this manifest (SEC-030): Check whether the affected feature is used and plan the version change.
- Login token never expires (SEC-031): Set a short lifetime and a way to revoke.
- Predictable random value used for security (SEC-032): Use the platform's cryptographic random generator.
- Workflow runs with secrets when an outsider acts (SEC-033): Use pull\_request where no secret is needed. Otherwise check out nothing from the pull request and give the job the smallest permissions.
- Archive can write outside its folder (SEC-034): Pass filter='data'.
- File made writable for everyone (SEC-035): Use the narrowest mode that works.
- Workflow weakness found by zizmor (SEC-036): Check who can trigger this workflow and which secrets and permissions it holds.
- Password or token is written to the log (SEC-037): Log an id instead.
- Internal error text is sent to the caller (SEC-038): Log the detail and return a general message.
- Login cookie readable by page scripts (SEC-039): Set HttpOnly.
- Login cookie also sent over plain HTTP (SEC-040): Set Secure.
- Race on a temporary file (SEC-041): Use a function that creates and opens the file in one step.
- Login route without a visible attempt limit (SEC-042): Look for a limit in the gateway. If there is none, add one per account and per address.
- Error in a security function is ignored (SEC-043): Handle or log the error, and deny.

### Final assessment

Act now: at least one critical weakness has strong evidence.

Not fully covered: native-code (NotRun).

This audit suggests where to look. It proposes no patches, and a person has to decide about each finding.
