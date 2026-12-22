# OpenSecurityAudit

Audits the security of a codebase and writes a report. It reads the code and never changes it, never runs it and never sends it anywhere.

Tested on Linux with Python 3.13 only. macOS has code for it but was never run. Windows needs WSL 2.

## Install

```bash
git clone https://github.com/bikash-barnwal/OpenSecurityAudit.git && cd OpenSecurityAudit
python3 -m venv .venv && . .venv/bin/activate      # Python 3.12 or newer
pip install -e ".[scanners,test]"
opensecurityaudit doctor                           # must end with "Ready."
```

No account, no API key and no download of flaw lists is needed: a copy from December 22, 2026 ships with it.

## Try it

```bash
opensecurityaudit scan --path tests/fixtures/python/vulnerable    # a small app with known flaws
opensecurityaudit scan --path /path/to/your/project               # your own code
```

Open `opensecurityaudit.md` in the report folder that it prints. Reports go to `./reports`, or to your home folder when that would be inside the audited project.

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
| `benchmark` | Runs the rules on the samples with known answers |

## Exit codes

| Code | Meaning |
|---|---|
| 0 | The audit finished |
| 1 | Findings at or above `--fail-on`. Wins over 2 |
| 2 | The audit is incomplete: a step failed or ran out of time |
| 3 | Wrong usage, scope file, settings, or no sandbox |
| 4 | Internal error |

## What a report folder holds

`opensecurityaudit.md` for people, `findings.json`, `findings.sarif` (SARIF 2.1.0), `sbom.cdx.json` (CycloneDX 1.7), `coverage.json`, `scan-metadata.json`, `suppression-inventory.json`, `security-graph.json` and `evidence/`. The folder is readable only by you. Secrets are masked in all of them.

## Run the tests

```bash
pytest                     # about two minutes
opensecurityaudit benchmark
```

## When something is off

- **"This machine can't enforce the sandbox"**: run `opensecurityaudit doctor`. On Ubuntu 24.04 and newer, AppArmor can block user namespaces. `--allow-weak-sandbox` goes on without the full sandbox. Don't use it on code that you don't trust.
- **A scanner is "not pinned"**: the shipped pins fit Linux on x86-64. Elsewhere run `opensecurityaudit tools --pin semgrep`, after you made sure that your copy is genuine.
- **"Not checked for code flaws: N files"**: they look like tests, samples or copied libraries. Section 3 of the report names the folders. Scan such a folder by itself to have it checked.

## Read more

[Design review](docs/DESIGN-REVIEW.md) · [Architecture](docs/ARCHITECTURE.md) · [Security model](docs/SECURITY-MODEL.md) · [Coverage and limits](docs/COVERAGE.md) · [Results](docs/RESULTS.md) · [Decisions and references](docs/DECISIONS.md) · [Status of every requirement](docs/REQUIREMENTS.md) · [Example report](examples/report/opensecurityaudit.md)

A report with no findings doesn't prove that software is safe.

## Licence

Copyright 2026 Bikash Prasad Barnwal. [Apache License 2.0](LICENSE). Shipped data from others keeps its own terms, see [third-party material](THIRD_PARTY_NOTICES.md).
