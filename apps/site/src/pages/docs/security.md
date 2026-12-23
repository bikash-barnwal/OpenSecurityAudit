---
layout: ../../layouts/Docs.astro
description: What happens to your code during a scan, and which walls stand around it.
---

## Our promises

- **Your code stays on your machine.** The analysis has no network.
- **Your code isn't changed.** It is mounted read-only, and a digest before and after proves it.
- **Your code isn't run.** It is only read. Git hooks and project settings are never started.
- **Your secrets are masked** before any report is written.

## The sandbox tests itself

Before it reads your code, the locked process tries to go online, to reach a local service, to write to your project and to read a file in your home folder. If it can reach the network or write to your project, the scan stops with exit code 3.

You can see the result in section 1 of each report, and with:

```bash
opensecurityaudit doctor
```

## Walls around the analysis

| Wall | What it stops |
|---|---|
| Own network space | There is no network inside |
| Read-only mount | Any write to your code |
| Landlock | Reading anything but the project, the program and the flaw lists |
| seccomp | Network calls, local services such as Docker, tracing, kernel modules and new mounts |
| Limits | Endless use of memory, time, processes and disk |
| Clean environment | Your tokens and cloud keys aren't passed on |

> **Never on strange code:** `--allow-weak-sandbox` goes on without the full sandbox. Don't use it on code that you don't trust.

## What goes online

Only two things, and only when you start them: installing the scanner, and `opensecurityaudit db-update`, which fetches new flaw lists.

There is one exception that needs your written permission: the live test profiles ask a running system that you name in a scope file.

## Limits

- A flaw in the Linux kernel could break the sandbox. Use a throwaway machine for code that you believe is hostile.
- The report shows file names and lines of code. Treat it as confidential.

## Report a weakness

Write to [bikashprasadbarnwal@gmail.com](mailto:bikashprasadbarnwal@gmail.com). Don't send real secrets or other people's code.
