# Changelog

## Unreleased

- The README explains why the tool can be trusted, how good it is and how it works.
- The website has the install and scan commands with copy buttons.
- The website has docs on the report, finding format, commands, size and security, with search, a light and a dark theme, and keyboard control.

## 1.1.0

- Added the Apache License 2.0, notices for third-party data, and a security contact.
- Added a dependency lockfile and checks on every push.
- Fixed: on systems with a stack size of 16 MB, such as GitHub's machines, Semgrep was killed inside the sandbox. Go, Java, PHP, Ruby and C# then had no data-flow findings.
- Fixed: a scan in which Semgrep's engine stopped was reported as finished. It now counts as incomplete and ends with code 2.
- Fixed: of two scans started in the same second, the older one could count as the latest.
- An auditor that is installed inside the audited folder now gives a clear message.
- Added a website, and releases that are built from this file.
- Added a reference test that shows any change in the findings on the samples.

## 1.0.0

First version.
