# Security policy

## Reporting a vulnerability

If you find a problem, for example an instruction in the skill that could make an agent install or run something,
or a way to make a script execute, write or send anything, report it privately through GitHub's
[private vulnerability reporting](https://github.com/maumoya/skill-search/security/advisories/new).
You will get an answer within 7 days.

A risk pattern that `skill_check.py` misses is expected to happen and can be a normal issue, as long as it does
not include a working attack against someone.

## What the tool does and does not do

- It reads skill folders and prints a report. It starts no process, opens no socket and writes no file.
- It sends nothing to the author or to any third party: no usage data, no update check, no account.
- It edits no agent or editor configuration and starts no background service.
- It has no dependencies beyond the Python standard library.
- It cannot enforce what an agent does with its other tools, and a clean report is not proof of safety.

## Supported versions

Only the latest version on `main` is supported.
