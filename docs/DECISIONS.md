# Decisions

| Decision | Why | What it costs |
|---|---|---|
| Python for the whole tool | Best parsers for Python code, quick to extend | Slower than Go or Rust. Large projects take a minute |
| The whole analysis runs in one sandbox, and not only the scanners | A parser bug in our own code is as dangerous as one in a scanner | Needs Linux features, so Windows only through WSL 2 |
| Self-built sandbox with kernel features instead of Docker | Works without a service that runs as root, and can prove itself on every start | Weaker than a virtual machine |
| Own data-flow engines for Python and JavaScript | They know routes, login checks and frameworks across files. The free Semgrep engine stays inside one function | More code to maintain |
| Semgrep or Opengrep for five more languages, with our own rules | Good parsers. LGPL-2.1, used as a separate program. The Semgrep rule packs aren't used, since their licence limits services | Inside one function only |
| No CodeQL | Private code needs a paid licence, and it builds the project | Less depth for Java and C# |
| No Trivy, Checkov or Gitleaks | Built-in checks cover the main cases with less to trust. Two of the three had a serious incident this year | Fewer cloud rules than Checkov |
| Flaw lists from GitHub, OpenSSF and CISA in a local file | No package names leave the machine | A copy that gets old. After 7 days the report warns |
| No external tool for live tests | Every request passes one small gate that can be read in ten minutes | Few checks. No crawling and no attacks |
| One key per installation for secret fingerprints | Results stay comparable, and nobody else can test guesses | Fingerprints differ between two computers |
| Results are never sent anywhere | Audit data shows where you are weak | No shared dashboard |

## Licences of what is shipped or used

- GitHub Advisory Database: CC-BY 4.0, © GitHub, changed into a local index. OpenSSF Malicious Packages: Apache-2.0. CISA list of exploited flaws: public domain (CC0).
- Schemas of SARIF (OASIS) and CycloneDX (Apache-2.0), requirement ids of OWASP ASVS 5.0.0 (CC-BY-SA 4.0).
- Installed separately: Bandit (Apache-2.0), Semgrep (LGPL-2.1), zizmor (MIT), tree-sitter (MIT), dulwich (Apache-2.0 or GPL-2.0+).

# References

Standards: [OWASP Top 10 2025](https://top10.owasp.org/2025/) · [OWASP LLM Top 10 2026](https://genai.owasp.org/resource/owasp-genai-llm-top-10-2026/) · [OWASP Agentic Top 10](https://genai.owasp.org) · [OWASP API Security Top 10](https://owasp.org/API-Security/) · [OWASP ASVS](https://github.com/OWASP/ASVS) · [CWE Top 25](https://cwe.mitre.org/top25/) · [CVSS](https://www.first.org/cvss/) · [SARIF 2.1.0](https://docs.oasis-open.org/sarif/sarif/v2.1.0/sarif-v2.1.0.html) · [CycloneDX](https://cyclonedx.org/specification/overview/) · [OSV format](https://ossf.github.io/osv-schema/)

Data: [GitHub Advisory Database](https://github.com/github/advisory-database) · [OpenSSF Malicious Packages](https://github.com/ossf/malicious-packages) · [CISA exploited flaws](https://github.com/cisagov/kev-data) · [EPSS](https://www.first.org/epss/)

Tools: [Semgrep](https://github.com/semgrep/semgrep) · [Opengrep](https://github.com/opengrep/opengrep) · [Bandit](https://github.com/PyCQA/bandit) · [zizmor](https://github.com/zizmorcore/zizmor) · [tree-sitter](https://github.com/tree-sitter/tree-sitter) · [dulwich](https://github.com/jelmer/dulwich) · [Landlock](https://landlock.io)

Incidents: [Git, November 2026](https://www.helpnetsecurity.com/2026/11/11/git-project-security-updates) · [Checkov CVE-2026-0303](https://security.paloaltonetworks.com/CVE-2026-0303) · [Nuclei advisories](https://github.com/projectdiscovery/nuclei/security/advisories) · [Trivy advisories](https://github.com/aquasecurity/trivy/security/advisories) · [npm worm of August 2026](https://safedep.io/keyv-npm-supply-chain-compromise/)

Test material: [RealVuln](RESULTS.md) labels · [OWASP Benchmark for Java](https://github.com/OWASP-Benchmark/BenchmarkJava) · [DVWA](https://github.com/digininja/DVWA) · [WebGoat](https://github.com/WebGoat/WebGoat) · [RailsGoat](https://github.com/OWASP/railsgoat) · [TerraGoat](https://github.com/bridgecrewio/terragoat) · [Kubernetes Goat](https://github.com/madhuakula/kubernetes-goat) · [CI/CD Goat](https://github.com/cider-security-research/cicd-goat)
