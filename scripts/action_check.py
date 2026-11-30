#!/usr/bin/env python3
"""GitHub Action gate: run the read-only check on local skill folders and fail on a bad verdict."""
import os
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent.parent / "skills" / "skill-search" / "scripts"
sys.path.insert(0, str(HERE))
import skill_check  # noqa: E402

RANK = {"NO HIGH FINDINGS": 0, "INCOMPLETE": 1, "HIGH RISK": 2}


def one_line(text: str) -> str:
    return "".join(c if c.isprintable() else "?" for c in str(text))


def main() -> int:
    folders = os.environ.get("SS_PATHS", "").split()
    allow_incomplete = os.environ.get("SS_ALLOW_INCOMPLETE", "").lower() == "true"
    if not folders:
        print("skill-search: no folder given", file=sys.stderr)
        return 2
    worst = "NO HIGH FINDINGS"
    for folder in folders:
        if not os.path.isdir(folder):
            print(f"skill-search: not a folder: {one_line(folder)}", file=sys.stderr)
            return 2
        result = skill_check.check(Path(folder))
        print(f"{one_line(folder)}: {result['verdict']}  sha256={result['sha256']}")
        for finding in result["findings"]:
            print(f"  {finding['severity'].upper():6} {finding['rule']}  "
                  f"{one_line(finding['file'])}:{finding['line']}")
        for skipped in result["not_inspected"]:
            print(f"  NOT INSPECTED {one_line(skipped['file'])}")
        if RANK[result["verdict"]] > RANK[worst]:
            worst = result["verdict"]
    output = os.environ.get("GITHUB_OUTPUT")
    if output:
        with open(output, "a", encoding="utf-8") as handle:
            handle.write(f"verdict={worst}\n")
    if worst == "HIGH RISK" or (worst == "INCOMPLETE" and not allow_incomplete):
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
