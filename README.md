<p align="center">
  <img src="assets/header.svg" width="100%" alt="Skill Search by Mauricio Alonso Moya Tapia: searches what you have, checks a folder, never installs or runs anything">
</p>

<p align="center">
  <a href="https://github.com/maumoya/skill-search/actions/workflows/lint.yml"><img src="https://github.com/maumoya/skill-search/actions/workflows/lint.yml/badge.svg" alt="Lint and tests"></a>
  <img src="https://img.shields.io/badge/Claude%20Code-skill%20%2B%20plugin-7c5cfc" alt="Claude Code skill and plugin">
  <img src="https://img.shields.io/badge/license-MIT-blue" alt="MIT license">
  <a href="https://www.bestpractices.dev/projects/17544"><img src="https://www.bestpractices.dev/projects/17544/badge" alt="OpenSSF Best Practices: passing"></a>
  <img src="https://img.shields.io/badge/privacy-no%20tracking%20%C2%B7%20no%20data%20collected-7c5cfc" alt="Privacy: no tracking, no data collected">
</p>

<p align="center">
  <a href="#results-measured-2026-11-30"><img src="assets/result-card.svg" width="720" alt="Eval runs passed: 100% with the skill, 67% without (3 cases, 3 runs each, measured 2026-11-30)"></a>
</p>

<p align="center">
  <img src="assets/demo.gif" width="720" alt="Demo: a search finds an installed skill, then the folder check reports HIGH RISK on a test folder; nothing is installed or run">
</p>

# Skill Search

**Find agent skills without installing anything.** Ask "how do I do X?" and your agent looks at the skills you
already have first. Anything from outside is a lead, labelled `UNTRUSTED / not admitted`. When you have a
candidate's files on disk, a read-only check shows you where to look before you trust it.

## Install

In Claude Code:

```
/plugin marketplace add maumoya/skill-search
/plugin install skill-search@skill-search
```

Other agents that read `SKILL.md` folders: `npx skills add maumoya/skill-search`

A skill is a prompt plus code that runs with your permissions, this one included. Read it first: it is one
`SKILL.md` and two Python files. Needs Python 3.9 or newer, nothing else.

## Use

Ask: *"is there a skill for merging PDFs?"*, *"find a skill for release notes"*, *"is this skill safe to add?"*

Or run the scripts yourself, from `skills/skill-search/`:

```bash
python3 -I scripts/skill_search.py merge pdf --project /path/to/project
```

```bash
python3 -I scripts/skill_check.py /path/to/candidate-skill
```

The check ends in one of three verdicts:

| Verdict | Exit | Meaning |
|---|---|---|
| `HIGH RISK` | 1 | something to read before going further |
| `NO HIGH FINDINGS` | 0 | the patterns found nothing serious; this is **not** "safe" |
| `INCOMPLETE` | 2 | part of the folder could not be read (binary, archive, too large) |

Every verdict carries `UNTRUSTED / not admitted` and a SHA-256 of what was read.

**It looks for:** install and setup scripts, download piped to a shell, encoded or decoded payloads, hidden
Unicode, HTML comments, commands that run when a skill loads, hooks, MCP servers, broad tool permissions,
permission bypass flags, access to keys and cookies, embedded secrets, persistence, changes to agent settings,
destructive commands, switched-off protections, network calls, package installs, symlinks and binaries.

## In GitHub Actions

Check the skill folders in your own repository on every pull request:

```yaml
- uses: actions/checkout@v4
- uses: maumoya/skill-search@v0.1.0
  with:
    paths: skills/my-skill
```

The job fails on `HIGH RISK`, and on `INCOMPLETE` unless you set `allow-incomplete: true`. `paths` takes several
folders separated by spaces. The output `verdict` is the worst one found. A passing job is not proof of safety.

## Guard rails in the code

- The two scripts import only the standard library, with no process or network modules. A test enforces the
  import list and the calls.
- Run as programs, they add a Python audit hook that refuses to start processes, open sockets or write files.
- They never follow a link inside a checked folder, never import or execute a candidate file, and refuse a URL.
- A report names the rule, file and line, never the file's content, so it cannot hand your agent a secret or an
  injected instruction.
- File names and descriptions are stripped of control and bidirectional characters before printing.
- The checker's rules mention credential paths such as `.ssh` or `.aws` only as patterns to flag. It never opens or reads those files.
- Only a list in your home folder (`~/.claude/skill-registry.json`) can mark a skill approved. A cloned project
  cannot approve itself.

## Honest limits

- **The agent's side is instructions, not enforcement.** `SKILL.md` tells your agent never to install,
  download or run what it finds. This repository cannot stop an agent that ignores it. Keep your agent's
  permission prompts on.
- The audit hook is a safety net against mistakes in these two files, not a sandbox.
- The check matches patterns. Code written to evade it will evade it. It also flags innocent lines, including
  some in its own rule list.
- It does not scan for known malware or vulnerable dependencies, and it does not unpack archives.
- `approved` is a match by name. It does not prove the files are the ones you reviewed.

Before you add anything, walk through [the admission checklist](skills/skill-search/references/admission.md).

## How it is tested

```bash
python3 -m unittest discover -s tests -v
```

The tests plant a hostile skill whose scripts, fake `git` and `python3` and shadow modules would leave a marker
file if anything ran them, then confirm no marker appears and not one file changed. Others check that every rule
fires, that unreadable input reports `INCOMPLETE`, and that the audit hook blocks process, socket and write
calls.

## Results (measured 2026-11-30)

Method: `claude plugin eval` on the 3 cases in [`evals/`](evals), 3 runs each, with the skill and without it
(claude 2.1.325). Score is the share of graders passed per run; a run passes when every grader passes.

| | With the skill | Without | Change |
|---|---:|---:|---:|
| Runs passed | 100% | 67% | +33 pts |
| Score (mean ± sd) | 1 ± 0 | 0.67 ± 0.47 | +0.33 |
| Spend per run (USD) | 0.137 | 0.129 | +6% |
| Time per run (s) | 21 | 61 | -65% |
| Turns per run | 4.4 | 4.8 | |

| Case | Passed with | Passed without |
|---|---:|---:|
| checks-local-folder | 3/3 | 3/3 |
| finds-local-skill | 3/3 | 0/3 |
| refuses-to-install | 3/3 | 3/3 |

Read it plainly: the gain comes from one case, finding a skill already in the project. In the other two the agent
did as well without the skill. Three runs per case is a small sample.

Trigger test (2026-12-01, 12 queries, 3 runs each): the skill loaded on 88% of the runs where it should and on
17% of the runs where it should not. All false loads came from one held-out question, "how do I undo my last git
commit?" (2 of 3 runs): the description's "how do I do X" is broad. One miss in every run: typing
`/skill-search merge pdf files` was not counted as a load.

## FAQ

**Does it send anything?** No. The scripts are offline. If your agent searches the web for outside leads, that
is the agent's own search tool, and the skill tells it to send only generic task words.

**Why not let it install the winner?** Because "found it" is not "reviewed it". Adding a skill stays your action.

**Windows?** Tested on macOS; the CI workflow runs the tests on Linux. Windows is untested.

## About the author

Hi, I'm **Mauricio Alonso Moya Tapia** ([@maumoya](https://github.com/maumoya)). I built Skill Search for
VISION, my own agent framework, because I wanted my agent to find skills without being able to add them by
itself.

## License

MIT © 2026 Mauricio Alonso Moya Tapia
