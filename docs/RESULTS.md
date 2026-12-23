# Results

Measured on December 23, 2026, with 180 rules, bandit 1.9.4, semgrep 1.190.0 and zizmor 1.33.1 on Linux. "Precision" is the share of alerts that are right. "Found" is the share of labelled flaws that were caught.

## Own samples

`opensecurityaudit benchmark` finds every marked flaw in the flawed samples and reports nothing on the safe ones. That only proves that the rules do what they were written for. It says nothing about other code.

## Vulnerable applications with labels

[Real-Vuln-Benchmark](https://github.com/kolega-ai/Real-Vuln-Benchmark), commit d376b96, 203 applications, scored with its own scorer. Findings about packages, cloud files and pipelines are left out, since the labels don't cover them. Each cell shows precision / found.

| Set | Strong evidence, 1.1 | Strong evidence, 1.2 | All findings, 1.1 | All findings, 1.2 |
|---|---|---|---|---|
| Python, 26 classic apps | 86% / 19% | 86% / 19% | 62% / 30% | 61% / 30% |
| Python, 40 AI-written apps | 88% / 26% | 89% / 29% | 60% / 34% | 70% / 36% |
| JavaScript, 17 classic apps | 64% / 12% | 63% / 13% | 38% / 26% | 39% / 29% |
| JavaScript, 57 AI-written apps | 60% / 16% | 64% / 16% | 36% / 24% | 38% / 34% |
| Java, 24 classic apps | 8% / 0% | 9% / 0% | 17% / 6% | 16% / 6% |
| Java, 39 AI-written apps | 71% / 0% | 91% / 0% | 42% / 8% | 35% / 9% |

**How we kept it fair.** The apps were split into two halves by a hash of their names. Only half A was read while the rules were improved. Half B was scored and never looked at:

| Half B, all findings | 1.1 | 1.2 |
|---|---|---|
| Python, 30 apps | 58% / 33% | 63% / 35% |
| JavaScript, 44 apps | 34% / 23% | 35% / 31% |
| Java, 37 apps | 27% / 8% | 24% / 8% |

**What the numbers don't show.**

- Parts of the Python engine come from an earlier project that had already seen some of the Python apps, so read those numbers as kind.
- Some alerts that count as wrong are real flaws that the labels don't list, or list under another number. For example, `crypto.no-integrity` got no point for 35 alerts. All 18 in JavaScript were read: each is CBC decryption without a check for changes. We didn't change our numbering to fit the labels.
- Java is weak. It is read inside one function only. Strong evidence means 33 alerts in 63 apps, too few to say how good it is.

**Missed most often:** access to other people's records, error details that reach the caller, missing login checks, and rules that depend on the business.

## OWASP Benchmark for Java

Version 1.2, commit 86d670f, 2,740 test cases, all included. Java runs on our own rules inside one function.

| | Precision | Found | False alarm rate | F1 |
|---|---|---|---|---|
| First run | – | 0% | 0% | – |
| After folders called `benchmark` were no longer skipped | 68% | 29% | 15% | 0.41 |
| Version 1.1, not repeated since | 71% | 81% | 35% | 0.76 |

| Kind | Found | False alarm rate |
|---|---|---|
| Weak cipher, weak random, insecure cookie | 100% | 0% |
| XPath | 93% | 75% |
| LDAP | 89% | 56% |
| Cross-site scripting | 89% | 63% |
| SQL | 88% | 65% |
| Paths | 82% | 69% |
| Weak hash | 69% | 0% |
| Commands | 60% | 47% |
| Trust boundary (CWE-501) | 0%, no rule | 0% |

The last run came after general fixes that this benchmark showed the need for: class names written in full, and values that pass through lists and maps. So it isn't an unseen test. The false alarm rate for injections is high because the test cases hide safe values behind fixed conditions, which an engine inside one function doesn't work out. Java findings are therefore always "possible" and never "strong evidence".

PHP, Go, Ruby and C# have no labelled test here. They were run on DVWA, govwa and RailsGoat, and only spot-checked.

## Well-kept packages

Measured with version 1.1.

| Set | Lines | Severe alerts with strong evidence |
|---|---|---|
| 27 Python packages | 1.0 million | 4 |
| 16 JavaScript packages | 227,000 | 0 |

## Complete runs

Measured with version 1.1.

| Project | Commit | Time | Folder unchanged |
|---|---|---|---|
| WebGoat | 06a8609 | 11 s | yes |
| DVWA | 5c41a21 | 5 s | yes |
| RailsGoat | f5951f1 | 5 s | yes |
| govwa | 4058f79 | 4 s | yes |
| CI/CD Goat | 0ed1092 | 45 s | yes |
| TerraGoat | 729f8da | 5 s | yes |
| Kubernetes Goat | 723a0db | 5 s | yes |
| OWASP Benchmark for Java | 86d670f | 62 s | yes |

## Speed

Complete scans, version 1.1 and 1.2 taking turns on the same machine, middle value of three runs:

| Project | 1.1 | 1.2 |
|---|---|---|
| Web platform in TypeScript, 2,348 files | 19.4 s | 13.6 s |
| Juice Shop | 10.5 s | 5.7 s |
| Goof version of Juice Shop | 7.0 s | 5.4 s |
| A small chat app in TypeScript | 2.6 s | 1.9 s |

Memory at the highest point went up on the largest project, from 391 to 462 MB. On the others it stayed at about 300 MB.

## Tests of the auditor itself

254 tests: hostile Git settings, scanner settings that run code, suppressions, links out of the project, archive and parser bombs, terminal codes and markup in names, changed scanner files, stolen credentials, network attempts, writes to the target, secrets in reports, permission files, moved DNS names, limits, and exit codes. All pass on Linux.

## Not tested

macOS, WSL 2 with anything but Ubuntu, Docker, ARM computers, Opengrep, repositories above 40,000 files, and live tests against anything but a small local app.
