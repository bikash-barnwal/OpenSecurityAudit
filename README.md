<div align="center">

```
  ___                   ____                       _ _            _             _ _ _   
 / _ \ _ __   ___ _ __ / ___|  ___  ___ _   _ _ __(_) |_ _   _   / \  _   _  __| (_) |_ 
| | | | '_ \ / _ \ '_ \\___ \ / _ \/ __| | | | '__| | __| | | | / _ \| | | |/ _` | | __|
| |_| | |_) |  __/ | | |___) |  __/ (__| |_| | |  | | |_| |_| |/ ___ \ |_| | (_| | | |_ 
 \___/| .__/ \___|_| |_|____/ \___|\___|\__,_|_|  |_|\__|\__, /_/   \_\__,_|\__,_|_|\__|
      |_|                                                |___/                          
```

**Find the security flaws in your code, on your own machine.**<br/>
It never uploads your code, never changes it and never runs it.

[![CI](https://github.com/bikash-barnwal/OpenSecurityAudit/actions/workflows/ci.yml/badge.svg)](https://github.com/bikash-barnwal/OpenSecurityAudit/actions/workflows/ci.yml)
[![License: Apache 2.0](https://img.shields.io/badge/License-Apache_2.0-0b4a5c.svg)](LICENSE)
[![Python 3.12+](https://img.shields.io/badge/Python-3.12+-0b4a5c.svg)](pyproject.toml)

[Website](https://opensecurityaudit.vercel.app) · [Docs](https://opensecurityaudit.vercel.app/docs/) · [Example report](examples/report/OpenSecurityAudit.md) · [Measured results](docs/RESULTS.md) · [Releases](https://github.com/bikash-barnwal/OpenSecurityAudit/releases)

</div>

## What is OpenSecurityAudit?

One command reads a project and writes one report. It covers your own code, packages, secrets, build pipelines, cloud and container settings, and AI tools: 158 rules in 23 domains.

Each finding shows the place, the reason and the fix. It also says how sure the tool is, so "strong evidence" never gets mixed up with "possible, needs a look".

## Why you can trust it with your code

You don't have to take our word for it. Each promise has something you can check.

| Promise | How it is kept | Check it yourself |
|---|---|---|
| Your code stays with you | The analysis runs in a sandbox without a network. It first tries to break out, and the scan stops if it can reach the network or write to your code | [Security model](docs/SECURITY-MODEL.md) |
| Your code isn't changed | It is mounted read-only. A digest is taken before and after | Section 1 of every report |
| Your code isn't run | Files are only read. Git hooks and project settings are never started | [Tests with hostile projects](tests/test_hostile.py) |
| Your secrets stay secret | They are masked inside the sandbox, before any report is written | [Tests for secrets](tests/test_secrets.py) |
| Scanners aren't swapped | Semgrep, Bandit and zizmor run only if their files match a stored digest | `opensecurityaudit tools` |
| Gaps aren't hidden | Every report lists what was checked, partly checked and not checked | Section 4 of every report |

No account, no API key, no tracking.

## How good is it?

Measured on December 22, 2026, on 91 apps with known flaws from the public [Real-Vuln-Benchmark](https://github.com/kolega-ai/Real-Vuln-Benchmark). These numbers are for findings with strong evidence.

| Apps | Findings that were right | Known flaws it found |
|---|---|---|
| Python, 13 classic | 85% | 24% |
| Python, 40 AI-written | 88% | 26% |
| JavaScript, 12 classic | 52% | 11% |
| JavaScript, 26 AI-written | 58% | 17% |

Parts of the Python engine had seen the Python apps before, so read those numbers as kind. [Results](docs/RESULTS.md) has the method, the comparison with Semgrep and the weak spots.

**What it can't do:**

- It misses most flaws in a real application, and so did the other scanner we compared. Use it next to a review by a person.
- About half of the findings marked "possible" are wrong.
- It can't know your business rules, such as who may see which invoice.
- It still misses routes and login checks in some web projects, and can raise false alarms there. This is the next work on [the plan](prompts/README.md).

A report with no findings doesn't prove that software is safe.

## Install

You need Linux, or Windows with WSL 2, and Python 3.12 or newer. macOS has code for it but was never tested.

```bash
python3 -m venv ~/osa && . ~/osa/bin/activate
```

```bash
pip install "opensecurityaudit[scanners] @ git+https://github.com/bikash-barnwal/OpenSecurityAudit"
```

```bash
opensecurityaudit doctor
```

The last command must end with "Ready." A copy of the flaw lists from December 22, 2026 comes with it, so a scan downloads nothing.

While the repository is private, Git asks for an account that has access. To install a certain version, see [versions and releases](docs/RELEASING.md).

## Scan your project

Go to your project folder, then:

```bash
opensecurityaudit scan --path .
```

Open `OpenSecurityAudit.md` in the report folder that it prints. With this command that is in `opensecurityaudit-reports` in your home folder, so nothing is written to your project.

## How it works

```
┌──────────────────────────────────────────────────────────┐
│                        Your code                         │
│                   read-only, never run                   │
└────────────────────────────┬─────────────────────────────┘
                             ▼
┌──────────────────────────────────────────────────────────┐
│       Sandbox: no network, no home folder, no keys       │
│                                                          │
│    Own engines: Python · JavaScript · TypeScript         │
│    Pinned scanners: Semgrep · Bandit · zizmor            │
│    Local flaw lists: 8 package systems                   │
│    Last step: secrets are masked                         │
└────────────────────────────┬─────────────────────────────┘
                             ▼
┌──────────────────────────────────────────────────────────┐
│       Join equal results, rate them, find paths          │
└────────────────────────────┬─────────────────────────────┘
                             ▼
┌──────────────────────────────────────────────────────────┐
│    Report on your disk: Markdown · JSON · SARIF · SBOM   │
└──────────────────────────────────────────────────────────┘
```

More in [Architecture](docs/ARCHITECTURE.md).

## Commands

| Command | What it does |
|---|---|
| `doctor` | Checks the sandbox, the flaw lists and the optional scanners |
| `scan --path DIR` | Audits a folder |
| `scan --profile fast` or `deep` | Patterns only, or more time plus the Git history |
| `scan --include-git-history` | Also looks for secrets in old commits |
| `scan --severity high --category injection` | Shows less. The rest is counted, not hidden silently |
| `scan --fail-on high` | Exit code 1 for CI |
| `scan --dispositions FILE` | Your own decisions on earlier findings, see `examples/dispositions.yaml` |
| `scan --profile active-safe --scope FILE` | Also asks a running system that you may test, see `examples/scope.yaml` |
| `report --latest` | Shows an earlier scan again |
| `compare --base ID --head latest` | What is new, and what is no longer detected |
| `db-update` | Fetches new flaw lists. The only command that uses the internet by itself. Needs `git` and about 3 GB of free space for a while |
| `tools` | Every scanner from the plan and its true state. `--pin NAME` trusts your installed copy |
| `benchmark` | Runs the rules on the samples with known answers. Outside this repository, give their folder with `--suite` |

## Exit codes

| Code | Meaning |
|---|---|
| 0 | The audit finished |
| 1 | Findings at or above `--fail-on`. Wins over 2 |
| 2 | The audit is incomplete: a step failed or ran out of time |
| 3 | Wrong usage, scope file, settings, or no sandbox |
| 4 | Internal error |

## What a report folder holds

`OpenSecurityAudit.md` for people, `findings.json`, `findings.sarif` (SARIF 2.1.0), `sbom.cdx.json` (CycloneDX 1.7), `coverage.json`, `scan-metadata.json`, `suppression-inventory.json`, `security-graph.json` and `evidence/`. The folder is readable only by you. Secrets are masked in all of them.

## When something is off

- **"This machine can't enforce the sandbox"**: run `opensecurityaudit doctor`. On Ubuntu 24.04 and newer, AppArmor can block user namespaces. `--allow-weak-sandbox` goes on without the full sandbox. Don't use it on code that you don't trust.
- **A scanner is "not pinned"**: the shipped pins fit Linux on x86-64. Elsewhere run `opensecurityaudit tools --pin semgrep`, after you made sure that your copy is genuine.
- **"Not checked for code flaws: N files"**: they look like tests, samples or copied libraries. Section 3 of the report names the folders. Scan such a folder by itself to have it checked.

## What is in this repository

```
OpenSecurityAudit/
├── src/opensecurityaudit/   # the scanner
│   ├── engines/             # follow values through Python│
│   ├── analyzers/           # checks for secrets, settings│
│   ├── adapters/            # run Semgrep, Bandit and zizm│
│   ├── sandbox/             # lock the analysis i         │
│   └── report/              # write the report file       │
├── tests/                   # tests, with flawed and safe samples
├── apps/site/               # the website
├── docs/                    # design, security model, results, releases
├── examples/                # an example report and settings
└── prompts/                 # the plan, one folder for each step
```

## Work on it

Every commit runs all tests on Python 3.12 and 3.13, and the rules against samples with known answers. [Contributing](CONTRIBUTING.md) has the commands and the rules for changes.

Found a weakness in the tool itself? Please report it in private, see [Security](SECURITY.md).

## Read more

[Coverage and limits](docs/COVERAGE.md) · [Design review](docs/DESIGN-REVIEW.md) · [Decisions and references](docs/DECISIONS.md) · [Status of every requirement](docs/REQUIREMENTS.md) · [Changes](CHANGELOG.md)

## Licence and contact

Copyright 2026 Bikash Prasad Barnwal. [Apache License 2.0](LICENSE): you may use, change and share it, also in commercial products, if you keep the notices. Shipped data from others keeps its own terms, see [third-party material](THIRD_PARTY_NOTICES.md).

Questions: [bikashprasadbarnwal@gmail.com](mailto:bikashprasadbarnwal@gmail.com)
