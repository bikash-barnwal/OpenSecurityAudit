# Changelog

## Unreleased

## 1.2.2

- Security fix in the npm package: while the scanner was installed on first use, Python started in the project folder. A project with its own `venv.py` could run code outside the sandbox. All set-up steps now start in a neutral folder and ignore the project. With `npx`, programs from the project's `node_modules/.bin` could be used too, and on Windows a `wsl.exe` in the project. Both are no longer looked at. Versions 1.2.0 and 1.2.1 are affected.
- Fixed: on Windows, the first use ended without a report when the output went to another program or a build log.
- The docs say how to start `npx` safely for code from strangers.

## 1.2.1

- Fixed: on Windows, `npx opensecurityaudit scan .` in a folder below `\\wsl.localhost` scanned the Windows folder instead of the project. When the folder isn't known, the command stops and asks for the full path.
- Fixed: on Windows, Linux paths such as `/home/me/app` were refused. A path that starts with `/` now always means the Linux folder.
- The code is public. Every change needs an issue with documentation that the owner approved, and a pull request that the owner reviewed.
- npm package: `npx opensecurityaudit scan .` installs the scanner on first use, with a fixed hash for every download. It has no install scripts and no npm dependencies.

## 1.2.0

- Faster: a pattern only runs on files that hold a word it needs, and the outside scanners work next to the own checks. On a large TypeScript project a full scan takes about 14 seconds instead of 19, and Juice Shop 6 instead of 10.
- Smaller: the advisory database shrank from 39.6 MB to 22.3 MB with the same content. Older copies still work. The download is 7.1 MB instead of 14.3 MB.
- Routes of Express, Hono, Fastify, Koa and Elysia are now followed through mounted routers, builder functions, spread handlers and `*` checks. Routes that couldn't be read are counted in the coverage.
- Data flow now follows Hono's `createHandlers` and `c.req.valid()`.
- Fixed: a function that the JavaScript engine failed on was only listed as a gap. The step now counts as partial.
- AWS: Terraform, CloudFormation, SAM, Serverless Framework and CDK are read into one model. New checks cover rights that grow into administrator rights, roles and resources open to every account, functions and APIs without a login, services that act for strangers, guest credentials, open EKS control addresses, plain HTTP, old TLS, missing backups and weak audit logs.
- Fixed: a KMS key policy for the own account was reported as a policy that allows everything.
- Supabase: policies are judged by operation and by private columns. New rules for policies that trust `user_metadata` and for views that skip row policies.
- Instruction files for AI agents (`SKILL.md` and others) are reported when two or more signs of a harmful skill come together. More MCP settings files are read.
- New rules `ci.long-lived-key` (permanent cloud key in a pipeline) and `api.unused-guard` (protection that is installed and never imported).
- New rule `dep.end-of-life`: runtimes, base images, databases and frameworks that get no security fixes any more.
- New rule `ci.risky-trigger`: a workflow with secrets that an outsider can start. This was reported as a critical checkout flaw even when nothing was checked out.
- Fewer false alarms: `workspace:*` versions, settings named after themselves, direction characters inside a pattern that removes them, branch names that only maintainers control, and addresses checked by an assert function.
- New file `FIX-FIRST.md` in every report: one page with the most urgent findings, the steps to fix each, and a check that shows the fix works.
- Python routes: login checks are followed through FastAPI dependencies, routers and `Annotated` types, and through Django's `urls.py`, class views and REST framework settings.
- New login checks: fallback keys in code such as `process.env.KEY || 'text'`, codes from `Math.random()`, tokens that are read without a check, and cheap password hashing. New rules `auth.weak-cost` and `log.whole-request`.
- New rules `crypto.plain-http` (a key in an address without encryption) and `crypto.no-integrity` (encrypted data that can be changed unnoticed). Login cookies are also checked when they are written as text or set in Spring's settings.
- MongoDB queries that a sender can change are found in Python too. In JavaScript, a part of a request that is copied into a record field by field is found (`{ ...req.body.changes }`).
- Fewer false alarms: an import alone is no longer reported as a switched-off certificate check, and `panel.location = x` is no longer a redirect.
- Safer with hostile projects: an empty 1 GB file, a zero byte in a file, a very long line or a broken lockfile entry could hide code from the scan. All are read now, or named in the coverage. A time limit that was reached is always reported.
- Secrets in the start arguments of MCP servers, second secrets on one line and cut-off tokens are masked in reports.
- The sandbox blocks local sockets, such as Docker's, and new namespaces. It tests that before each scan.
- Releases are built and tested in a job without access to the repository. Another job only publishes the result.
- Measured on 203 apps instead of 91. The apps were split in two halves, and one half was never looked at during the work.
- Corrected: we said that about half of the "possible" findings are wrong. On the larger set it is 6 to 7 of 10.
- New docs page on ten common attacks: how each works, how to test for it with permission, and how to prevent it.
- The README explains why the tool can be trusted, how good it is and how it works.
- The website has the install and scan commands with copy buttons.
- The website has docs on the report, finding format, commands, size and security, with search, a light and a dark theme, and keyboard control.

## 1.1.0

- Added the Apache License 2.0, notices for third-party data, and a security contact.
- Added a dependency lockfile and checks on every push.
- Fixed: on systems with a stack size of 16 MB, such as GitHub's machines, Semgrep was killed inside the sandbox. Go, Java, PHP, Ruby and C# then had no data-flow findings.
- Fixed: a scan in which Semgrep's engine stopped was reported as finished. It now counts as incomplete and ends with code 2.
- Fixed: of two scans started in the same second, the older one could count as the latest.
- An auditor that is installed inside the audited folder now gives a clear message.
- Added a website, and releases that are built from this file.
- Added a reference test that shows any change in the findings on the samples.

## 1.0.0

First version.
