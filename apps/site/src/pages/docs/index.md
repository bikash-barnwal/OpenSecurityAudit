---
layout: ../../layouts/Docs.astro
description: Install the scanner, run it on a project, and read what it found.
---

> **Early access:** The code is still private. The install works only for people who have access to the repository. Write to [bikashprasadbarnwal@gmail.com](mailto:bikashprasadbarnwal@gmail.com) to get it.

## What you need

- Linux, or Windows with WSL 2. Tested on Ubuntu. macOS hasn't been tested.
- Python 3.12 or newer, and Git for the install.
- About 500 MB of free space with the extra scanners, see [Size and speed](/docs/size-and-speed/).

You don't need an account or an API key.

## Install

Make a separate place for it:

```bash
python3 -m venv ~/osa && . ~/osa/bin/activate
```

Install the scanner together with Semgrep, Bandit and zizmor:

```bash
pip install "opensecurityaudit[scanners] @ git+https://github.com/bikash-barnwal/OpenSecurityAudit"
```

Check that your machine can lock the analysis in. The answer must end with `Ready.`

```bash
opensecurityaudit doctor
```

## Scan a project

Go to the project folder. With WSL 2, keep the project on the Linux disk and not under `/mnt/c`, or the scan gets [very slow](/docs/size-and-speed/#scan-time). Then run:

```bash
opensecurityaudit scan --path .
```

You see the summary in the terminal. The last line names the folder with [the full report](/docs/report/).

## Use it in a build

`--fail-on` ends with exit code 1 when a finding is as severe as you say, or worse:

```bash
opensecurityaudit scan --path . --fail-on high
```

All codes are in [Commands and exit codes](/docs/commands/#exit-codes).

## What to do with a finding

1. Open `FIX-FIRST.md` and start with the ones marked "strong evidence". In our tests on Python apps, 86 to 89% of them were real. On JavaScript apps it was 63 to 64%.
2. Read the place in the code, then the suggested fix.
3. Treat "possible" findings as questions. Most of them didn't match a known flaw in our tests.
4. Compare the number of routes in section 3 of the report with your project. The scanner misses routes in some frameworks, and it can't check what it doesn't see.

> **Note:** The scanner misses most flaws in a real application. Use it next to a review by a person. A report with no findings doesn't prove that software is safe.
