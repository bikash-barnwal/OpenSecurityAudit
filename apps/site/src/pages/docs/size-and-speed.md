---
layout: ../../layouts/Docs.astro
description: How big the download is, how much space it takes, and how long a scan runs.
---

All numbers on this page were measured with version 1.1.0 on December 22, 2026.

## Download size

These are the files of the release on GitHub:

| File | Size |
|---|---|
| `opensecurityaudit-1.1.0-py3-none-any.whl` | 14.3 MB |
| `opensecurityaudit-1.1.0.tar.gz` | 14.3 MB |

Most of it is a packed copy of the public flaw lists. That is why a scan works without the internet. Other Python packages that it needs are downloaded during the install and aren't counted here.

## Size after the install

| What | Space |
|---|---|
| The scanner itself | 41 MB, of which 38 MB are flaw lists |
| With all packages that it needs | 91 MB |
| With Semgrep, Bandit and zizmor too | 475 MB, of which 278 MB are Semgrep |

The last two include 16 MB for an empty Python environment.

> **Smaller install:** Leave out `[scanners]` to save about 380 MB. Python, JavaScript and TypeScript keep their own engines. Go, Java, PHP, Ruby and C# then lose the checks that follow values.

## The npm package

It isn't published, so it has no size yet. It is planned as a small starter that fetches the scanner on first use.

## Scan time

Complete scans with all scanners, on Linux:

| Project | Time |
|---|---|
| Small Python app, one file | 1.2 s |
| govwa (Go) | 4 s |
| DVWA (PHP) | 5 s |
| RailsGoat (Ruby) | 5 s |
| OpenSecurityAudit itself, 396 files | 8 s |
| WebGoat (Java) | 11 s |
| OWASP Benchmark for Java, 2,740 test cases | 62 s |

Your times depend on the machine and the project. A scan stops after 20 minutes unless you set `--timeout`.

## Profiles

The small app again, with each profile:

| Profile | Time | What it does |
|---|---|---|
| `fast` | 1.0 s | Patterns only |
| `standard` | 1.3 s | Also follows values through the code |
| `deep` | 1.4 s | Takes more time, and also reads the Git history |

This app is too small to show a big difference. On a large project the gap is wider, but we haven't measured it.

## Memory

The small app needed about 300 MB at its highest point. The sandbox limits the analysis to about 6 GB.
