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

[Website](https://opensecurityaudit.vercel.app) · [Docs](https://opensecurityaudit.vercel.app/docs/) · [Sample report](https://opensecurityaudit.vercel.app/sample/) · [Measured results](docs/RESULTS.md) · [Releases](https://github.com/bikash-barnwal/OpenSecurityAudit/releases)

<a href="https://opensecurityaudit.vercel.app/#video"><img src="https://opensecurityaudit.vercel.app/video/readme.jpg" width="720" alt="Play the video: how a scan finds an SQL injection and how one changed line fixes it" /></a>

**[Watch how it works](https://opensecurityaudit.vercel.app/#video)** (1:49, with sound and captions)

</div>

## What is OpenSecurityAudit?

One command reads a project and writes one report. It covers your own code, packages, secrets, build pipelines, cloud and container settings, and AI tools: 180 rules in 23 domains.

Start with `FIX-FIRST.md`, one page with the most urgent findings and the steps to fix them. Each finding shows the place, the reason, the fix and how to check it. It also says how sure the tool is, so "strong evidence" never gets mixed up with "possible, needs a look".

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

Measured on December 23, 2026, on 203 apps with known flaws from the public [Real-Vuln-Benchmark](https://github.com/kolega-ai/Real-Vuln-Benchmark). These numbers are for findings with strong evidence.

| Apps | Findings that were right | Known flaws it found |
|---|---|---|
| Python, 26 classic | 86% | 19% |
| Python, 40 AI-written | 89% | 29% |
| JavaScript, 17 classic | 63% | 13% |
| JavaScript, 57 AI-written | 64% | 16% |
| Java, 63 apps | too few to say | under 1% |

With the "possible" findings included, it found 34% in Python, 33% in JavaScript and 8% in Java. Parts of the Python engine had seen some Python apps before, so read those numbers as kind. [Results](docs/RESULTS.md) has the method and the weak spots.

**What it can't do:**

- It misses most flaws in a real application. Use it next to a review by a person.
- Most findings marked "possible" didn't match a known flaw: 6 of 10 in Python and 7 of 10 in JavaScript. Treat them as questions.
- It can't know your business rules, such as who may see which invoice.
- It reads AWS files such as Terraform, and not your live cloud account.

A report with no findings doesn't prove that software is safe.

## Install

You need Linux, or Windows with WSL 2, and Python 3.12 or newer. macOS has code for it but was never tested.

**With npm.** This also needs Node.js 20 or newer, and on Ubuntu the package `python3-venv`. The first use needs the internet: it downloads about 100 MB and takes about 460 MB of space. Go to your project folder, then:

```bash
npx opensecurityaudit scan .
```

That installs the scanner and scans the folder. Put `npx` in front of the other commands on this page too.

**With pip.** This also needs Git.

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

To install a certain version, see [versions and releases](docs/RELEASING.md).

## Scan your project

Go to your project folder, then:

```bash
opensecurityaudit scan --path .
```

Open `FIX-FIRST.md` in the report folder that it prints. With this command that is in `opensecurityaudit-reports` in your home folder, so nothing is written to your project.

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

`FIX-FIRST.md` for a quick start, `OpenSecurityAudit.md` with everything, `findings.json`, `findings.sarif` (SARIF 2.1.0), `sbom.cdx.json` (CycloneDX 1.7), `coverage.json`, `scan-metadata.json`, `suppression-inventory.json`, `security-graph.json` and `evidence/`. The folder is readable only by you. Secrets are masked in all of them.

## When something is off

- **"This machine can't enforce the sandbox"**: run `opensecurityaudit doctor`. On Ubuntu 24.04 and newer, AppArmor can block user namespaces. `--allow-weak-sandbox` goes on without the full sandbox. Don't use it on code that you don't trust.
- **A scanner is "not pinned"**: the shipped pins fit Linux on x86-64. Elsewhere run `opensecurityaudit tools --pin semgrep`, after you made sure that your copy is genuine.
- **"Not checked for code flaws: N files"**: they look like tests, samples or copied libraries. Section 3 of the report names the folders. Scan such a folder by itself to have it checked.

## What is in this repository

```
OpenSecurityAudit/
├── src/opensecurityaudit/   # the scanner
│   ├── engines/             # follow values through Python, JavaScript and TypeScript
│   ├── analyzers/           # checks for secrets, cloud files, containers and pipelines
│   ├── adapters/            # run Semgrep, Bandit and zizmor
│   ├── sandbox/             # lock the analysis in: no network, no home folder
│   └── report/              # write the report files
├── tests/                   # tests, with flawed and safe samples
├── apps/site/               # the website
├── docs/                    # design, security model, results, releases
├── packages/npm/            # the npm starter
└── examples/                # an example report and settings
```

## Work on it

Every commit runs all tests on Python 3.12 and 3.13, and the rules against samples with known answers. [Contributing](CONTRIBUTING.md) has the commands and the rules for changes.

Found a weakness in the tool itself? Please report it in private, see [Security](SECURITY.md).

## Read more

[Coverage and limits](docs/COVERAGE.md) · [Design review](docs/DESIGN-REVIEW.md) · [Decisions and references](docs/DECISIONS.md) · [Status of every requirement](docs/REQUIREMENTS.md) · [Changes](CHANGELOG.md)

## Licence and contact

Copyright 2026 Bikash Prasad Barnwal. [Apache License 2.0](LICENSE): you may use, change and share it, also in commercial products, if you keep the notices. Shipped data from others keeps its own terms, see [third-party material](THIRD_PARTY_NOTICES.md).

Questions: [bikashprasadbarnwal@gmail.com](mailto:bikashprasadbarnwal@gmail.com)
