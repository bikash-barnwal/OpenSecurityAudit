# Review of the design

The plan is sound: audit only, no network by default, hostile code assumed, evidence before claims. Checked on December 22, 2026. These points were changed in the build.

## Facts that are out of date

| In the plan | Now |
|---|---|
| OWASP LLM Top 10, 2025 edition | The 2026 edition came out in August 2026, with a new order and "Hidden Context Exposure". The rules use its numbers |
| OWASP Top 10 for Agentic Applications as a draft | Published in December 2025 (ASI01 to ASI10) |
| Nuclei advisory GHSA-jpf4-98qj-qr67 | Has a number now, CVE-2026-76802, fixed in 3.10.0 |
| Checkov runs repository code (CVE-2026-0303) | Fixed in 3.2.532 |
| Git | CVE-2026-111760, November 2026: long paths and submodules can corrupt the index. Fixed in 2.56.1. One more reason not to start `git` on a target |
| Trivy | v0.69.4 to v0.69.6 were compromised in March 2026. Pin by digest, not by tag |

OWASP Top 10 2025, CWE Top 25 2026, ASVS 5.0.0, SARIF 2.1.0 and CycloneDX 1.7 are right as written.

## Contradictions

1. **A key per scan against stable fingerprints.** With a new HMAC key for each scan, the same secret looks new every time and `compare` breaks. Now: one key per installation, readable only by you.
2. **Local targets by default against loopback blocked.** Both can't hold. Now: private addresses need `--allow-local-target`.
3. **Plain SHA-256 of files with secrets.** Anyone with the report could test guesses for a short password. Now: such files get a keyed digest.
4. **"Six stages"** lists seven, 0 to 6. `--offline` changes nothing, since the code audit is always offline. It stays as an accepted option.

## Critical breaks the plan missed

| Break | Why it matters | Rules |
|---|---|---|
| Files that run when a folder is opened: AI agent hooks, editor tasks, dev containers, MCP servers | The August 2026 npm worm spread this way. No install is needed | `ws.*` |
| Invisible characters, reversed text and look-alike letters | A reviewer sees other code than the compiler | `mal.hidden-text` |
| Supabase and Firebase with open row rules | The most common hole in AI-built apps (CVE-2025-48757) | `baas.*` |
| Secrets behind `NEXT_PUBLIC_`, `VITE_` and similar | The build copies them into the browser | `client.public-secret` |
| Next.js login check only in middleware, server actions without one | CVE-2025-29927 showed that middleware can be skipped | `auth.middleware-only`, `auth.server-action` |
| Lockfiles that point to another server or have no digest | The review shows a safe name, the install fetches something else | `dep.lock-*` |
| Cloud roles that trust any GitHub repository | A stranger's workflow can take the role | `infra.oidc-trust` |
| State files, database dumps and key stores in the repository | Whole credential sets at once | `secret.data-file` |
| The target changes during the audit | The report would describe code that nobody has | Digest before and after |

## Breaks found in this build while testing it

| Found | Fixed |
|---|---|
| Code below folders named `example`, `demo` or `docs` was taken for samples and skipped without a word. A normal Spring project lives in `com/example/demo` | Only top folders count, and every report states how many files were left out |
| `python -m opensecurityaudit`, started inside a hostile project, loaded that project's modules | The current folder is removed from the search path first |
| The live-test gate checked excluded paths but had no list of allowed ones | Only listed addresses are asked for |
| An IPv6 address can carry a metadata address inside | It is unpacked before the check |
| `compare` said "not detected" when a scanner simply hadn't run | Such findings are listed as not comparable |
| `db-update` with an empty folder replaced the good copy | It refuses, and the old copy stays |
