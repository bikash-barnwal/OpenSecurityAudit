# Third-party material

The Apache-2.0 licence of this project doesn't cover the files below. They keep their own terms. Checked on December 22, 2026.

| File in `src/opensecurityaudit/data/` | Source | Terms |
|---|---|---|
| `advisories.db` | [GitHub Advisory Database](https://github.com/github/advisory-database), © GitHub, changed into a local index | CC-BY 4.0 |
| `advisories.db` | [OpenSSF Malicious Packages](https://github.com/ossf/malicious-packages), changed into a local index | Apache-2.0 |
| `advisories.db` | [CISA Known Exploited Vulnerabilities](https://github.com/cisagov/kev-data). No endorsement by CISA or DHS | CC0 1.0 |
| `end-of-life.json` | Dates from [endoflife.date](https://github.com/endoflife-date/endoflife.date) | MIT, © endoflife.date contributors |
| `asvs-5.0.0-ids.json` | Requirement numbers from [OWASP ASVS 5.0.0](https://github.com/OWASP/ASVS) | CC-BY-SA 4.0 |
| `bom-1.7`, `cryptography-defs`, `jsf-0.82` and `spdx` schemas | [CycloneDX specification](https://github.com/CycloneDX/specification). JSF by Anders Rundgren | Apache-2.0 |
| `sarif-schema-2.1.0.json` | [OASIS SARIF](https://github.com/oasis-tcs/sarif-spec) | [OASIS IPR policy](https://www.oasis-open.org/policies-guidelines/ipr) |

The website in `apps/site/` ships two fonts, [Schibsted Grotesk](https://github.com/schibsted/schibsted-grotesk) and [JetBrains Mono](https://github.com/JetBrains/JetBrainsMono), both under the SIL Open Font License 1.1. The licence text is in `apps/site/public/licenses.txt`. The logo is original work of this project.

Python packages are installed from PyPI and aren't part of this repository. `uv.lock` lists them. Semgrep (LGPL-2.1), Bandit (Apache-2.0) and zizmor (MIT) run as separate programs.
