---
layout: ../../layouts/Docs.astro
description: How one finding looks in JSON and in SARIF, field by field.
---

## A finding in JSON

`findings.json` holds the list `findings`. This is one entry from our example report, with the main fields:

```json
{
  "id": "SEC-003",
  "fingerprint": "27bcc0cec5f211474d395a9ee592c2f3",
  "rule": "inj.sql",
  "title": "Outside input is part of the SQL text",
  "severity": "critical",
  "confidence": "high",
  "validation": "Supported by strong code evidence",
  "cwe": "CWE-89",
  "owasp": ["A05:2025"],
  "asvs": ["1.2.4"],
  "file": "api/app.py",
  "line": 26,
  "symbol": "user",
  "route": "ANY /user",
  "impact": "The attacker reads or changes data across the database.",
  "investigate": "Bind the value as a query parameter. Names of tables and columns need a fixed list.",
  "benign": "A check in a gateway, a framework setting or a database constraint outside this repository may already stop it.",
  "sources": [
    { "engine": "bandit", "rule": "B608", "version": "1.9.4" },
    { "engine": "python-flow", "rule": "py-sql", "version": "1.0.0" }
  ]
}
```

## Fields

| Field | Meaning |
|---|---|
| `id` | Number in this report. It can differ in the next scan |
| `fingerprint` | Name of the finding across scans. Use this one to track it |
| `rule` | The rule that found it |
| `severity` | How bad it would be: `critical`, `high`, `medium`, `low` or `informational` |
| `confidence` | How sure the scan is: `high`, `medium` or `low` |
| `validation` | The proof in words, such as "Supported by strong code evidence" or "Potential vulnerability" |
| `cwe`, `owasp`, `asvs` | Place in the public standards |
| `file`, `line`, `symbol`, `route` | Where it is |
| `trace` | The way from the input to the dangerous call |
| `impact`, `exploitation` | What an attacker could do, and how |
| `investigate` | What to change |
| `benign` | Why it may be harmless after all |
| `limitations` | What the scan couldn't see |
| `evidence` | Files with the proof, each with its SHA-256 |

> **Severity and confidence are two things:** A finding can be very bad and still be unsure. Sort by both.

## Findings that were ruled out

The list `ruled_out` in the same file holds places that looked bad at first, with the reason why they aren't reported.

## The same finding in SARIF

`findings.sarif` follows SARIF 2.1.0. One result, shortened:

```json
{
  "ruleId": "inj.sql",
  "level": "error",
  "message": { "text": "Outside input (web request (request.args)) reaches cursor.execute() and nothing on the way makes it safe." },
  "locations": [
    {
      "physicalLocation": {
        "artifactLocation": { "uri": "api/app.py", "uriBaseId": "SRCROOT" },
        "region": { "startLine": 26 }
      }
    }
  ],
  "partialFingerprints": { "openSecurityAudit/v1": "27bcc0cec5f211474d395a9ee592c2f3" },
  "properties": { "id": "SEC-003", "confidence": "high", "severity": "critical", "security-severity": "9.5" }
}
```

## Mark a finding as decided

Write your decision in a file outside the project. The finding stays in the report and is marked. After the last day it counts again.

```yaml
version: 1
findings:
  - fingerprint: 27bcc0cec5f211474d395a9ee592c2f3
    status: false-positive
    reason: The value comes from a fixed list two calls earlier.
    owner: your name
    expires: 2027-06-30
```

The status can be `false-positive`, `accepted-risk`, `not-applicable` or `confirmed`. Then scan with the file:

```bash
opensecurityaudit scan --path . --dispositions ~/decisions.yaml
```
