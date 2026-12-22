---
layout: ../../layouts/Docs.astro
description: Every command, its main options, and what the exit codes mean.
---

## Commands

| Command | What it does |
|---|---|
| `doctor` | Checks the sandbox, the flaw lists and the extra scanners |
| `scan` | Scans a folder and writes a report |
| `report` | Lists earlier scans, or shows one again |
| `compare` | Shows what is new and what is gone between two scans |
| `tools` | Lists every scanner and its state |
| `db-update` | Fetches new flaw lists. The only command that goes online by itself |
| `benchmark` | Runs the rules on samples with known answers. The install has no samples, so give the folder `tests/fixtures` of the source code with `--suite` |

Each command explains itself with `--help`:

```bash
opensecurityaudit scan --help
```

## Options of scan

| Option | Meaning |
|---|---|
| `--path DIR` | Folder to scan. Required |
| `--output DIR` | Where report folders go |
| `--profile NAME` | `fast`, `standard` or `deep`. Live tests use `active-safe` or `active-staging` |
| `--severity LEVEL` | Lowest severity to show. The rest is counted |
| `--category NAME` | Show only one domain. Can be repeated |
| `--fail-on LEVEL` | Exit code 1 when a finding is this severe or worse |
| `--include-git-history` | Also look for secrets in old commits |
| `--dispositions FILE` | Your decisions on earlier findings |
| `--timeout SECONDS` | Longest run, 1200 by default |

## Compare two scans

Take the ids from `opensecurityaudit report`. For the newer scan you can write `latest`:

```bash
opensecurityaudit compare --base 20261222183220-9c0ff379 --head latest
```

## Exit codes

| Code | Meaning |
|---|---|
| 0 | The scan finished |
| 1 | Findings at or above `--fail-on`. Wins over 2 |
| 2 | The scan is incomplete: a step failed or ran out of time |
| 3 | Wrong usage, or no sandbox |
| 4 | Internal error |

> **In a build:** Treat every code except 0 as a stop. Code 2 means that something wasn't checked.
