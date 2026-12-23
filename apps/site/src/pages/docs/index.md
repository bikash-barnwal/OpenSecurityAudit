---
layout: ../../layouts/Docs.astro
description: Install the scanner, run it on a project, and read what it found.
---

## What you need

- Linux, or Windows with WSL 2. Tested on Ubuntu. macOS hasn't been tested.
- Python 3.12 or newer.
- For the way with npm: Node.js 20 or newer, and on Ubuntu the package `python3-venv`. For the way with pip: Git.
- The internet for the install. A scan itself downloads nothing.
- About 500 MB of free space with the extra scanners, see [Size and speed](/docs/size-and-speed/).

You don't need an account or an API key.

## Install with npm

Go to your project folder and run:

```bash
npx opensecurityaudit scan .
```

The first use installs the scanner together with Semgrep, Bandit and zizmor, then scans the folder. Every downloaded file must match a fixed SHA-256 hash. The next scans start right away. To scan without the internet later, write `npx --offline opensecurityaudit scan .`

With this way, put `npx` in front of the commands below.

## Install with pip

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
