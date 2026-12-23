# OpenSecurityAudit

Finds security flaws in your code, on your own machine. It never uploads your code, never changes it and never runs it.

```bash
npx opensecurityaudit scan .
```

Then open `FIX-FIRST.md` in the report folder that it prints: one page with what to fix first, how, and how to check the fix.

## Code from strangers

`npx` obeys the folder it is started in. A project can bring its own program with this name, or its own download address in `.npmrc`. For code that you don't trust, start in your home folder and give the path:

```bash
cd ~ && npx opensecurityaudit@latest scan /path/to/project
```

## What you need

- Linux, or Windows with WSL 2. macOS has code for it but was never tested.
- Node.js 20 or newer, and Python 3.12 or newer. On Ubuntu also `python3-venv`.
- About 460 MB of free space.

## What happens on first use

This package holds the scanner. On first use it is installed to `~/.local/share/opensecurityaudit-npm`, and its Python packages, Semgrep among them, are downloaded from pypi.org. Each one must match a fixed hash. After that, scans work without the internet.

There are no install scripts and no npm dependencies. To remove everything, delete that folder.

## Commands

| Command | What it does |
|---|---|
| `npx opensecurityaudit doctor` | Checks whether your machine can lock the analysis in |
| `npx opensecurityaudit scan .` | Audits this folder |
| `npx opensecurityaudit scan . --fail-on high` | Exit code 1 for builds |
| `npx opensecurityaudit report --latest` | Shows the last scan again |

On Windows, keep the project on the Linux disk of WSL. Under `C:` a scan can be very slow.

## What it can't do

It misses most flaws in a real application, and a report without findings doesn't prove that software is safe. Use it next to a review by a person. [Measured results and docs](https://opensecurityaudit.vercel.app/docs/)

Apache License 2.0. Copyright 2026 Bikash Prasad Barnwal.
