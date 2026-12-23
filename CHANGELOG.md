# Changelog

## Unreleased

- Faster: a pattern only runs on files that hold a word it needs, and the outside scanners work next to the own checks. On a large TypeScript project a full scan took 10 to 12 seconds instead of 18 to 21.
- Smaller: the advisory database shrank from 39.6 MB to 22.3 MB with the same content. Older copies still work.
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
