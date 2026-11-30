# Contributing

Issues and pull requests are welcome.

- Keep it search and report only. A change that installs, downloads, runs or writes anything will be declined.
- Standard library only.
- A new check rule needs a test case that triggers it.
- Run before sending:

```bash
bash scripts/lint_skill.sh .
```

```bash
python3 -m unittest discover -s tests -v
```

Commits name only their human authors.
