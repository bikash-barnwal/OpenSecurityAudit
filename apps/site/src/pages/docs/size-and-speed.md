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
| Web platform in TypeScript, 2,348 files and 1,052 packages | 27 s |
| OWASP Benchmark for Java, 2,740 test cases | 62 s |

Your times depend on the machine and the project. The analysis stops after 20 minutes unless you set `--timeout`. Taking the digest of the folder before and after doesn't count towards that limit.

> **On Windows, scan from the Linux disk:** Under `/mnt/c` or `/mnt/d` a scan can be very slow. The same web platform with its `node_modules`, 58,092 files in all, was still on the first step after more than 12 minutes. Clone the project into your WSL home folder and scan it there.

## Profiles

The small app again, with each profile:

| Profile | Time | What it does |
|---|---|---|
| `fast` | 1.0 s | Patterns only |
| `standard` | 1.3 s | Also follows values through the code |
| `deep` | 1.4 s | Takes more time, and also reads the Git history |

On the TypeScript platform, `fast` saved almost nothing. Scanners for other languages, which `fast` leaves out, had little to do there.

## Memory

The small app needed about 300 MB at its highest point, the TypeScript platform about 390 MB. The sandbox limits the analysis to about 6 GB.
