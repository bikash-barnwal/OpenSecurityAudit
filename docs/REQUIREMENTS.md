# Status of every requirement

Complete, partial, unsupported or deferred, as the plan asks. "Tested" means that a test in `tests/` or a run in [RESULTS](RESULTS.md) shows it.

| Part of the plan | Status | Note |
|---|---|---|
| 1–4 Audit only, no fixes, success criteria | Complete, tested | There is no command that changes code |
| 5 Three zones | Complete, tested | Zone B is the sample suite in `tests/fixtures` |
| 6 No network in the code audit | Complete, tested | Proven on every start |
| 7.1 Operating-system isolation | Complete on Linux, tested | macOS: written, never run. Windows: unsupported, use WSL 2 |
| 7.2 Git safety | Complete, tested | A library reads the objects |
| 7.3 Scanner settings safety | Complete, tested | |
| 7.4 Scanner supply chain | Partial | Digests are pinned and checked for bandit, semgrep and zizmor. Release signatures are not verified |
| 7.5 Output safety | Complete, tested | |
| 8 Pipeline, stages 0 to 6 | Complete, tested | |
| 9.1–9.6 Login, rights, injection, API, browser, proxy | Partial | Request smuggling and cache tests on live systems: not implemented. Proxy: nginx only |
| 9.7–9.11 Input, secrets, database, files, crypto | Partial | Secrets are never tried out. Live databases aren't looked at |
| 9.12 Supply chain | Partial | Eight package systems. Container images and signatures: not implemented |
| 9.13 Malware signs | Partial | Signs and the OpenSSF list. No YARA rules, nothing is run |
| 9.14 Infrastructure | Partial | Docker, Compose, Kubernetes, Terraform, nginx. Helm templates and modules aren't expanded. CloudFormation, Ansible and Bicep: unsupported |
| 9.15 CI/CD | Partial | GitHub Actions and GitLab. Jenkins, Azure and CircleCI: unsupported |
| 9.16–9.17 Business logic, fail-open | Partial | Leads that a person has to judge |
| 9.18 AI, RAG, agents, MCP | Partial | Code only. No prompts are sent to a model |
| 9.19 Native code | Partial | Risky calls only |
| 9.20 Mobile, desktop | Partial | Android and iOS settings, Electron. App packages: unsupported |
| 9.21–9.22 Logging, suppressions | Complete, tested | |
| 10–11 Analysis depth and languages | Partial | See [COVERAGE](COVERAGE.md) |
| 12 Scanner adapters | Partial | bandit, semgrep, zizmor tested. opengrep: written, not tested. All others: not implemented, `opensecurityaudit tools` says why |
| 13–15 Rating, finding record, card | Complete, tested | |
| 16 Attack paths | Complete, tested | Built from code only, so they are always "potential" |
| 17 Controlled validation | Partial | Reading requests only. Requests that change data: deferred on purpose, the scope file refuses them |
| 18–20 Report files | Complete, tested | SARIF and CycloneDX are checked against the official schemas on every run |
| 21 Comparison | Complete, tested | |
| 22–24 Commands, profiles, exit codes | Complete, tested | |
| 27 Test corpus and benchmarks | Partial | OWASP Benchmark, RealVuln and seven training apps were run. Juice Shop, crAPI and Juliet: not run |
| 28 Self-security tests | Complete, tested | Archives are never opened, so nested archives have no effect |
| 29 Speed and reliability | Partial | Time and memory limits, visible skips. There is no cache and no incremental scan, so every run starts fresh |
| 30 Deliverables 1–22 | Complete | Item 11 without external runtime tools, item 6 for Python and JavaScript |

## Deferred, in the order I would build them

1. An owner check across files for Java and PHP, since that is where most missed flaws are.
2. Container images, through Trivy with a pinned digest.
3. A cache by file digest for large repositories.
