---
layout: ../../layouts/Docs.astro
description: What a scan answers in the terminal, and the files that it writes.
---

> **See one first:** The [sample report](/sample/) shows a real result, with every finding and what to do about it.

## The answer in the terminal

This is the real answer for a small Python app with flaws on purpose:

```text
Act now: at least one critical weakness has strong evidence.

              strong evidence   possible
critical                    6          0
high                        9          2
medium                      4          5
low                         0          6
informational               0          0

Most urgent:
  SEC-001  critical Token signature is not checked             app.py:95
  SEC-002  critical Outside input is part of the SQL text      app.py:26
  SEC-003  critical Outside input reaches a shell command      app.py:32

Attack paths: 13   Packages: 0   Suppressions found and not obeyed: 0
Coverage: 22 of 23 domains checked, see section 4 for the limits
Advisories: 0 days old
Sandbox: enforced   Folder unchanged: yes   Time: 1.2 s

Report: ~/opensecurityaudit-reports/20261222T183220Z_20261222183220-9c0ff379/OpenSecurityAudit.md
```

The real list has eight rows and full paths. They are shortened here.

## The report folder

Each scan makes a new folder. Only you can open it. The sizes are from that same scan with 32 findings:

| File | Size | What it is for |
|---|---|---|
| `OpenSecurityAudit.md` | 88 KB | The report for people |
| `FIX-FIRST.md` | 8 KB | One page: what to fix first, how, and how to check the fix |
| `findings.json` | 98 KB | All findings with every detail, see [Finding format](/docs/findings/) |
| `findings.sarif` | 78 KB | SARIF 2.1.0, for editors and code platforms |
| `security-graph.json` | 38 KB | Routes, connections and attack paths |
| `coverage.json` | 9 KB | What was checked and what wasn't |
| `scan-metadata.json` | 4 KB | Version, settings, sandbox state and digests |
| `sbom.cdx.json` | 1 KB | CycloneDX 1.7 list of packages. This app has none |
| `suppression-inventory.json` | 3 bytes | "Ignore this" comments that were found |
| `evidence/` | one folder for each finding | The proof, as small JSON files |

By default the folder goes to `./reports`. When that lies inside the scanned project, it goes to `opensecurityaudit-reports` in your home folder. Choose another place with `--output`.

> **Keep it private:** A report names your weak spots and shows lines of your code. Secrets are masked, the rest isn't.

## Sections of the report

`OpenSecurityAudit.md` always has the same twelve sections:

1. Details of the scan, permission and how to repeat it
2. Summary and most urgent findings
3. What is in the project
4. What was checked, and what wasn't
5. Attack paths: how findings can work together
6. List of all findings
7. Each finding in detail
8. Packages and encryption
9. Signs of malware
10. Results of live tests, if you allowed any
11. Your decisions, and what a person should look at
12. What to look into first

## Coverage

A scan that skipped something says so. Each domain, language and step has one of these states in `coverage.json`:

| State | Meaning |
|---|---|
| `CompletedWithFindings` | Checked, and something was found |
| `CompletedNoFindings` | Checked, and nothing was found |
| `Partial` | Only a part could be checked |
| `Unsupported` | The scanner can't check this |
| `SkippedByPolicy`, `Excluded` | Left out by a setting or a rule |
| `Failed`, `TimedOut`, `NotRun` | It should have run, but didn't finish |

## Open an earlier report

List your scans:

```bash
opensecurityaudit report
```

Show the newest one again, as `summary`, `markdown` or `json`:

```bash
opensecurityaudit report --latest --format json
```
