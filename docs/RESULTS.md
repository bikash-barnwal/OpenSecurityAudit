# Results

Measured on December 22, 2026, with 158 rules, bandit 1.9.4, semgrep 1.190.0 and zizmor 1.33.1 on Linux. "Precision" is the share of alerts that are right. "Found" is the share of labelled flaws that were caught.

## Own samples

`opensecurityaudit benchmark` finds every marked flaw in the flawed samples and reports nothing on the safe ones. That only proves that the rules do what they were written for. It says nothing about other code.

## Vulnerable applications with labels

[Real-Vuln-Benchmark](https://github.com/kolega-ai/Real-Vuln-Benchmark), commit d376b96, 91 applications, scored with its own scorer. Findings about packages, cloud files and pipelines are left out, since the labels don't cover them.

| Set | Strong evidence: precision / found | All findings: precision / found |
|---|---|---|
| Python, 13 classic apps | 85% / 24% | 59% / 36% |
| Python, 40 AI-written apps | 88% / 26% | 60% / 34% |
| JavaScript, 12 classic apps | 52% / 11% | 34% / 26% |
| JavaScript, 26 AI-written apps | 58% / 17% | 38% / 23% |

For comparison, Semgrep's published results on the same JavaScript apps: 12% / 16% (classic) and 13% / 11% (50 AI-written apps, of which our 26 are a part). On the Python apps: 19% / 23% and 34% / 12%.

**How fair is this?** The JavaScript sets were not used for tuning. Parts of the Python engine come from an earlier project that had already seen the Python sets, so read those numbers as kind. I read 16 random "wrong" JavaScript alerts: about 14 were real flaws that the labels list on another line or in another class, so the true precision is higher.

## OWASP Benchmark for Java

Version 1.2, commit 86d670f, 2,740 test cases, all included. Java runs on our own rules inside one function.

| | Precision | Found | False alarm rate | F1 |
|---|---|---|---|---|
| First run | – | 0% | 0% | – |
| After folders called `benchmark` were no longer skipped | 68% | 29% | 15% | 0.41 |
| Now | 71% | 81% | 35% | 0.76 |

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

| Set | Lines | Severe alerts with strong evidence |
|---|---|---|
| 27 Python packages | 1.0 million | 4 |
| 16 JavaScript packages | 227,000 | 0 |

## Complete runs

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

## Tests of the auditor itself

167 tests: hostile Git settings, scanner settings that run code, suppressions, links out of the project, archive and parser bombs, terminal codes and markup in names, changed scanner files, stolen credentials, network attempts, writes to the target, secrets in reports, permission files, moved DNS names, limits, and exit codes. All pass on Linux.

## Not tested

macOS, WSL 2 with anything but Ubuntu, Docker, ARM computers, Opengrep, repositories above 40,000 files, and live tests against anything but a small local app.
