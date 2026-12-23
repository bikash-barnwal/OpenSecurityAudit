# Coverage and limits

180 rules in 23 domains. Every report has the state of each domain, language and step in section 4 and in `coverage.json`.

## Languages

| Depth | Languages | What is followed |
|---|---|---|
| Full | Python, JavaScript, TypeScript | Values across files, routes and login checks |
| Partial | Go, Java, PHP, Ruby, C# | Values inside one function. No route map. Needs semgrep or opengrep |
| Patterns | Kotlin, Rust, Swift, Scala, C, C++, Vue, Svelte, HTML | Single lines and short blocks |
| Settings only | Shell, SQL, Terraform, PowerShell, Firebase rules | Settings, secrets, malware signs |
| Unsupported | All others | Secrets, malware signs and packages |

## AWS

Read from Terraform, CloudFormation, SAM, Serverless Framework and CDK code:

- rights that can grow into administrator rights, and roles that anyone may take
- storage, queues, snapshots, functions and other resources that are open to every account
- APIs and functions without a login, open network ports, public databases and EKS control addresses
- missing encryption and backups, old TLS, and weak audit logs

It reads the code, not your live account. Changes made by hand in the console are not seen. Google Cloud and Azure files get general checks only.

## What it can't see

- **Business rules.** It can't know who may see which record. It lists places without an owner check, and `active-staging` tests the ones you name.
- **What happens outside the code.** Gateways, cloud settings, database rules made by hand, organisation settings.
- **Memory safety.** Risky C calls are listed. There is no fuzzing and no sanitizer.
- **Binary files and app packages.** They are listed and not opened.
- **Container images.** Dockerfiles are read, images are not pulled.
- **Reachability of package flaws.** The report says "reachability unknown", since the call path into the package isn't followed.
- **Reflection, generated code, and calls through unknown packages.**

## Wrong alarms

"Strong evidence" findings were right in 86 to 89% of the cases in Python and 63 to 64% in JavaScript, see [RESULTS](RESULTS.md). Findings under "possible" need a look by a person: 6 of 10 in Python and 7 of 10 in JavaScript didn't match a known flaw.

## Missed flaws

On test applications it finds about a third of the labelled flaws in Python and JavaScript, and 8% in Java. **Most flaws in a real application are not found by this tool.** Use it next to a review by a person and tests with two accounts.

## Files that are left out

Tests, samples and copied libraries are checked for secrets and malware signs only. The summary says how many code files that were, and section 3 names the folders. `node_modules`, virtual environments and caches are not read at all, and are listed.
