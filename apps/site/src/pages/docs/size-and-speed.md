---
layout: ../../layouts/Docs.astro
description: How big the download is, how much space it takes, and how long a scan runs.
---

Measured with version 1.2.0 on December 23, 2026, unless a line says something else.

## Download size

These are the files of the release on GitHub:

| File | Size |
|---|---|
| `opensecurityaudit-1.2.0-py3-none-any.whl` | 7.1 MB |

Version 1.1.0 had 14.3 MB. The flaw lists are stored in a tighter form now, with the same content.

Most of it is a packed copy of the public flaw lists. That is why a scan works without the internet. Other Python packages that it needs are downloaded during the install and aren't counted here.

## Size after the install

| What | Space |
|---|---|
| The scanner itself | 25 MB, of which 22 MB are data such as the flaw lists |
| With all packages that it needs | 76 MB |
| With Semgrep, Bandit and zizmor too | 459 MB, most of it Semgrep |

The last two include 16 MB for an empty Python environment.

> **Smaller install:** Leave out `[scanners]` to save about 380 MB. Python, JavaScript and TypeScript keep their own engines. Go, Java, PHP, Ruby and C# then lose the checks that follow values.

## The npm package

The download from npm is 7.2 MB and holds the scanner itself. The first use downloads about 100 MB more from PyPI, Semgrep among it, and needs about 460 MB of space in `~/.local/share/opensecurityaudit-npm`. To remove it, delete that folder.

## Scan time

Complete scans with all scanners, on Linux. Versions 1.1 and 1.2 took turns, and this is the middle value of three runs:

| Project | 1.1 | 1.2 |
|---|---|---|
| Web platform in TypeScript, 2,348 files | 19.4 s | 13.6 s |
| Juice Shop | 10.5 s | 5.7 s |
| A small chat app in TypeScript | 2.6 s | 1.9 s |

Other projects, measured with version 1.1:

| Project | Time |
|---|---|
| Small Python app, one file | 1.2 s |
| govwa (Go) | 4 s |
| DVWA (PHP) | 5 s |
| RailsGoat (Ruby) | 5 s |
| OpenSecurityAudit itself, 396 files | 8 s |
| WebGoat (Java) | 11 s |
| OWASP Benchmark for Java, 2,740 test cases | 62 s |

Your times depend on the machine and the project. The analysis stops after 20 minutes unless you set `--timeout`. Taking the digest of the folder before and after doesn't count towards that limit.

> **On Windows, scan from the Linux disk:** Under `/mnt/c` or `/mnt/d` a scan can be very slow. The same web platform with its `node_modules`, 58,092 files in all, was still on the first step after more than 12 minutes. Clone the project into your WSL home folder and scan it there.

## Profiles

The small app again, with each profile:

| Profile | Time | What it does |
|---|---|---|
| `fast` | 1.4 s | Patterns only |
| `standard` | 1.7 s | Also follows values through the code |
| `deep` | 1.8 s | Takes more time, and also reads the Git history |

For a small project the difference is tiny.

## Memory

The small app needed about 300 MB at its highest point, the TypeScript platform about 460 MB. The sandbox limits the analysis to about 6 GB.
