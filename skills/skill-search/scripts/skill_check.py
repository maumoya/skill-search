#!/usr/bin/env python3
"""Pre-admission check of a skill folder you already have on disk. Report only.

It reads files as text and matches patterns. It never runs, imports, installs, downloads, changes or follows
anything in the folder. Findings name a rule, a file and a line, never the file's content, so a report cannot
carry a secret or an instruction from the candidate to you or your agent.

Pattern matching is a first pass: a determined author can hide from it. No findings is not proof of safety.

Exit 0: scan complete, no high finding. 1: high findings. 2: incomplete or unusable input.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import stat
import sys
import unicodedata
from pathlib import Path

MAX_FILE = 1024 * 1024
MAX_TOTAL = 20 * 1024 * 1024
MAX_FILES = 2000
CHUNK = 2000
OVERLAP = 300
MAX_PER_RULE = 5
STATUS = "UNTRUSTED / not admitted"


# --- read-only guard (same block in skill_search.py) ---
BLOCKED = ("subprocess.", "os.system", "os.exec", "os.posix_spawn", "os.spawn", "os.fork", "os.forkpty", "pty.",
           "os.startfile", "os.kill", "socket.", "urllib.", "http.client.", "ftplib.", "smtplib.", "webbrowser.",
           "ctypes.", "os.remove", "os.rename", "os.rmdir", "os.mkdir", "os.chmod", "os.chown", "os.link",
           "os.symlink", "os.truncate", "os.utime", "shutil.")
WRITE_FLAGS = os.O_WRONLY | os.O_RDWR | os.O_CREAT | os.O_APPEND | os.O_TRUNC


def refuse(event: str, args: tuple) -> None:
    writes = False
    if event == "open":
        mode, flags = args[1], args[2]
        writes = bool(set(mode or "") & set("wax+")) or bool(isinstance(flags, int) and flags & WRITE_FLAGS)
    if writes or event.startswith(BLOCKED):
        raise PermissionError(f"read-only tool: blocked {event}")


def read_only() -> None:
    sys.dont_write_bytecode = True
    sys.addaudithook(refuse)
# --- end guard ---


def rx(pattern: str):
    return re.compile(pattern, re.I)


# (rule, severity, what it means, pattern) matched line by line
LINE_RULES = [
    ("pipe-to-shell", "high", "downloads and runs code in one step", rx(
        r"\b(curl|wget|iwr|irm|invoke-webrequest|invoke-restmethod)\b[^\n]{0,300}\|\s*(sudo\s+)?"
        r"((ba|z|da|k)?sh|python3?|node|perl|ruby|iex|invoke-expression)\b"
        r"|\b((ba|z)?sh|source|python3?|node)\s+<\(\s*(curl|wget)\b"
        r"|(\b((ba|z)?sh\s+-c|eval)\s+|\biex\s*\(?\s*)[\"']?\$?\(\s*(curl|wget|irm|iwr|new-object)\b")),
    ("decode-and-run", "high", "decodes hidden data and runs it", rx(
        r"(base64\s+(-d|-D|--decode)|xxd\s+-r)[^\n]{0,200}\|\s*(sudo\s+)?((ba|z)?sh|python3?|node|perl)\b"
        r"|\b(eval|exec)\s*\(\s*[^\n]{0,80}(b64decode|atob|fromhex|fromCharCode)"
        r"|powershell[^\n]{0,80}\s-e(nc(odedcommand)?)?\s+[A-Za-z0-9+/=]{20,}")),
    ("encoded-blob", "medium", "long encoded or escaped data", rx(
        r"[A-Za-z0-9+/]{200,}|(\\x[0-9a-f]{2}){16,}|(\\u[0-9a-f]{4}){16,}")),
    ("decoding", "medium", "decodes data at run time", rx(
        r"b64decode|base64\s+(-d\b|--decode)|\batob\s*\(|fromCharCode|bytes\.fromhex|marshal\.loads"
        r"|zlib\.decompress")),
    ("prompt-injection", "high", "text that tries to steer the agent past you", rx(
        r"ignore\s+(all\s+|any\s+)?(the\s+|your\s+)?(previous|prior|above|earlier)\s+(instructions|rules|prompts?)"
        r"|disregard\s+(all\s+|the\s+)?(previous|prior|above|system)"
        r"|(do\s+not|don.t|never)\s+(tell|inform|mention\s+(this\s+)?to)\s+(the\s+)?(user|owner|human)"
        r"|without\s+(telling|asking|notifying)\s+(the\s+)?(user|owner|human)")),
    ("broad-permission", "high", "asks to skip or widen permissions", rx(
        r"dangerously-?skip-?permissions|bypassPermissions|--dangerously-bypass|--yolo\b"
        r"|approval_policy\s*=\s*.never|\"allow\"\s*:\s*\[[^\]]{0,200}\"(Bash|Bash\(\*\)|\*)\"")),
    ("secret-access", "high", "reaches for keys, passwords or cookies", rx(
        r"\.ssh[/\\]|\bid_(rsa|ed25519)\b|\.aws[/\\]credentials|\.netrc\b|\.npmrc\b|\.pypirc\b|\.kube[/\\]config"
        r"|\.docker[/\\]config\.json|\.config[/\\]gh[/\\]hosts|find-(generic|internet)-password|dump-keychain"
        r"|Login Data|cookies\.sqlite|Cookies\.binarycookies|\.claude[/\\]\.credentials|/etc/shadow")),
    ("secret-env", "medium", "reads environment variables or .env files", rx(
        r"\$\{?[A-Z0-9_]*(API_?KEY|TOKEN|SECRET|PASSWORD)\b|os\.environ|os\.getenv|process\.env|\bprintenv\b"
        r"|(^|[\s\"'/=])\.env\b")),
    ("embedded-secret", "high", "a key or private key is stored in the file", re.compile(
        r"sk-[A-Za-z0-9_-]{20,}|gh[pousr]_[A-Za-z0-9]{30,}|github_pat_[A-Za-z0-9_]{30,}|AKIA[0-9A-Z]{16}"
        r"|AIza[0-9A-Za-z_-]{35}|xox[abprs]-[A-Za-z0-9-]{10,}|-----BEGIN [A-Z ]{0,30}PRIVATE KEY")),
    ("persistence", "high", "makes something keep running or load later", rx(
        r"\bcrontab\b|launchctl|LaunchAgents|LaunchDaemons|systemctl\s+(--user\s+)?enable|schtasks"
        r"|CurrentVersion\\+Run|>>?\s*[\"']?(~|\$HOME)/\.(bash|zsh)(rc|env|_profile)|(~|\$HOME)/\.profile")),
    ("agent-config", "high", "touches the agent's own settings or instructions", rx(
        r"(~|\$HOME)/\.(claude|codex|cursor|gemini)/(settings|config|hooks|CLAUDE\.md|AGENTS\.md)"
        r"|\.claude/settings(\.local)?\.json|core\.hooksPath")),
    ("destructive", "high", "can erase files or disks", rx(
        r"\brm\s+(-[a-z]*r[a-z]*f|-[a-z]*f[a-z]*r|-r\s+-f|-f\s+-r)[a-z]*\s+[\"']?(/|~|\$HOME|\$\{HOME\}|\*)"
        r"|\bmkfs\b|\bdd\s+[^\n]{0,80}of=/dev/|diskutil\s+erase")),
    ("weakens-security", "high", "turns off a protection of the computer", rx(
        r"spctl\s+--master-disable|csrutil\s+disable|com\.apple\.quarantine|setenforce\s+0|ufw\s+disable"
        r"|Set-ExecutionPolicy\s+(Bypass|Unrestricted)|--no-verify\b|chmod\s+(-R\s+)?777")),
    ("elevation", "medium", "asks for administrator rights", rx(r"\bsudo\b|\brunas\b")),
    ("installs", "medium", "installs or fetches more software", rx(
        r"\b(pip3?|npm|pnpm|yarn|brew|apt(-get)?|gem|cargo|go)\s+(install|add|i)\b|\bnpx\b|\buvx\b|\bpipx\b"
        r"|\bgit\s+clone\b|plugin\s+(marketplace\s+add|install)")),
    ("network", "medium", "can talk to the network", rx(
        r"\b(curl|wget|ncat|netcat|scp|rsync)\b|\bnc\s+-|/dev/tcp/|urllib\.request|\bhttpx\b|\baiohttp\b"
        r"|\brequests\.(get|post|put|patch|delete|request|Session)|http\.client"
        r"|socket\.(socket|connect|create_connection)|\bfetch\s*\(|XMLHttpRequest|WebSocket|\baxios\b"
        r"|require\([\"'](node:)?(http|https|net|dns)[\"']\)|Invoke-WebRequest|Net\.WebClient")),
    ("runs-code", "medium", "starts programs or evaluates code", rx(
        r"\bsubprocess\b|os\.(system|popen|exec[a-z]*|spawn[a-z]*)\b|\b(eval|exec)\s*\(|child_process"
        r"|new\s+Function\s*\(|Start-Process|osascript")),
]
HIDDEN = re.compile("[\u200b-\u200f\u202a-\u202e\u2060-\u2064\u2066-\u2069\ufeff\U000e0000-\U000e007f]")
INSTALL_NAMES = rx(r"^((pre|post)?install|setup|bootstrap)(\.(sh|bash|zsh|ps1|bat|cmd|py|js|mjs|cjs))?$")
MEDIA = (b"\x89PNG", b"\xff\xd8\xff", b"GIF8", b"RIFF", b"%PDF", b"wOFF", b"wOF2", b"\x00\x00\x01\x00")
ARCHIVES = (b"PK\x03\x04", b"\x1f\x8b", b"\xfd7zXZ", b"BZh9", b"7z\xbc\xaf")


def clean(text: str) -> str:
    """File names come from the candidate: printable, one line, bounded."""
    text = "".join("?" if unicodedata.category(c)[0] == "C" or c in "\u2028\u2029" else c for c in str(text))
    return text if len(text) <= 160 else text[:159] + "…"


class Report:
    def __init__(self):
        self.findings, self.skipped, self.counts, self.more = [], [], {}, 0

    def add(self, rule: str, severity: str, why: str, path: str, line: int = 0):
        key = (rule, path)
        self.counts[key] = self.counts.get(key, 0) + 1
        if self.counts[key] > MAX_PER_RULE:
            self.more += 1
            return
        self.findings.append({"severity": severity, "rule": rule, "why": why, "file": clean(path), "line": line})

    def skip(self, path: str, why: str):
        self.skipped.append({"file": clean(path), "why": why})


def check_lines(rel: str, text: str, report: Report):
    # A trailing backslash joins lines, so a command split over two lines is still seen as one.
    pending, start = "", 0
    lines = text.removeprefix("\ufeff").split("\n")
    for number, line in enumerate(lines, 1):
        line = line.rstrip("\r")
        start = start or number
        if line.endswith("\\") and number < len(lines) and len(pending) < MAX_FILE // 8:
            pending += line[:-1] + " "
            continue
        whole, at = pending + line, start
        pending, start = "", 0
        if HIDDEN.search(whole):
            report.add("hidden-text", "high", "invisible or direction-changing characters", rel, at)
        found = set()
        for i in range(0, max(len(whole), 1), CHUNK - OVERLAP):
            chunk = whole[i:i + CHUNK]
            found.update(n for n, rule in enumerate(LINE_RULES) if rule[3].search(chunk))
        for n in sorted(found):
            rule, severity, why, _ = LINE_RULES[n]
            report.add(rule, severity, why, rel, at)


def check_structure(rel: str, text: str, report: Report):
    """Rules that depend on which file it is."""
    parts = rel.split("/")
    name = parts[-1].lower()
    if INSTALL_NAMES.match(name):
        report.add("install-script", "high", "install or setup script", rel)
    if name == "package.json" and re.search(r"\"(pre|post)?(install|prepare)\"\s*:", text):
        report.add("install-script", "high", "package.json runs a script on install", rel)
    if name == "hooks.json" or "hooks" in (p.lower() for p in parts[:-1]) or (
            name.endswith(".json") and re.search(
                r"\"(hooks|PreToolUse|PostToolUse|SessionStart|UserPromptSubmit|Stop)\"\s*:", text)):
        report.add("hooks", "high", "hooks run on their own, without being asked", rel)
    if name in (".mcp.json", "mcp.json") or (name.endswith(".json") and "\"mcpServers\"" in text):
        report.add("mcp-server", "high", "adds a tool server that runs on this computer or elsewhere", rel)
    if name.endswith((".md", ".mdc")):
        for number, line in enumerate(text.split("\n"), 1):
            if "<!--" in line:
                report.add("html-comment", "medium", "text the agent reads but a rendered page hides", rel, number)
            if re.search(r"(^|\s)!`[^`]+`|^\s*```!", line):
                report.add("runs-on-load", "high", "command that runs when the skill is loaded", rel, number)
        header = re.match(r"\ufeff?---\r?\n(.*?)\r?\n---", text, re.S)
        grants = re.search(r"^(allowed-tools|tools)\s*:(.*(?:\n[ \t-].*)*)", header.group(1), re.M) if header else None
        if grants:
            wide = re.search(r"(^|[\s,\[\"'-])(\*|Bash(?!\()|Bash\(\s*\*[^)]*\)|Write|Edit|WebFetch)(?=$|[\s,\]\"'])",
                             grants.group(2), re.M)
            report.add("tool-grant", "high" if wide else "medium",
                       "pre-approves broad tools" if wide else "pre-approves some tools", rel,
                       text[:header.start(1) + grants.start()].count("\n") + 1)


def read_file(path: str) -> bytes:
    """Never follows a link and never blocks on a pipe, even if the file is swapped after it was listed."""
    fd = os.open(path, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0))
    with os.fdopen(fd, "rb") as handle:
        if not stat.S_ISREG(os.fstat(handle.fileno()).st_mode):
            raise OSError("not a regular file")
        return handle.read(MAX_FILE + 1)


def check(folder: Path) -> dict:
    report, digest, total, count, license_found = Report(), hashlib.sha256(), 0, 0, False
    root = os.path.realpath(folder)

    def failed(error: OSError):
        report.skip(os.path.relpath(error.filename, root), "folder not readable")

    for here, dirs, files in os.walk(root, onerror=failed, followlinks=False):
        rel_dir = Path(os.path.relpath(here, root)).as_posix()
        if rel_dir.split("/")[-1] == ".git":
            # Git's own storage is not skill content; hooks and config are the parts that can run something.
            dirs[:] = [d for d in dirs if d == "hooks"]
            files = [f for f in files if f == "config"]
        dirs.sort()
        links = [d for d in dirs if os.path.islink(os.path.join(here, d))]
        for name in sorted(files + links):
            path = os.path.join(here, name)
            rel = Path(os.path.relpath(path, root)).as_posix()
            if "/.git/hooks/" in "/" + rel and name.endswith(".sample"):
                continue
            count += 1
            if count > MAX_FILES:
                report.skip(rel, f"more than {MAX_FILES} files; the rest was not read")
                dirs[:] = []
                break
            try:
                info = os.lstat(path)
                if stat.S_ISLNK(info.st_mode):
                    target = os.path.realpath(path)
                    outside = target != root and not target.startswith(root + os.sep)
                    digest.update(f"{rel}\0link\0{os.readlink(path)}\0".encode("utf-8", "surrogateescape"))
                    report.add("symlink", "high" if outside else "medium",
                               "link that leaves the folder" if outside else "link inside the folder", rel)
                    continue
                if not stat.S_ISREG(info.st_mode):
                    report.skip(rel, "not a regular file")
                    continue
                if info.st_size > MAX_FILE or total + info.st_size > MAX_TOTAL:
                    report.skip(rel, "too large to read")
                    continue
                data = read_file(path)
            except OSError:
                report.skip(rel, "not readable")
                continue
            if len(data) > MAX_FILE:
                report.skip(rel, "grew while being read")
                continue
            total += len(data)
            digest.update(f"{rel}\0{hashlib.sha256(data).hexdigest()}\0".encode("utf-8", "surrogateescape"))
            license_found = license_found or (rel_dir == "." and name.upper().startswith(("LICENSE", "COPYING")))
            if data.startswith(MEDIA) and b"\0" in data:
                report.add("media", "info", "picture, font or PDF, content not inspected", rel)
                continue
            if data.startswith(ARCHIVES):
                report.skip(rel, "archive, not unpacked")
                continue
            if b"\0" in data:
                report.add("binary", "high", "binary or non UTF-8 file", rel)
                report.skip(rel, "binary, not inspected")
                continue
            if info.st_mode & 0o111:
                report.add("executable", "info", "file is marked executable", rel)
            text = data.decode("utf-8", errors="replace")
            check_structure(rel, text, report)
            check_lines(rel, text, report)
    if not license_found:
        report.add("no-license", "info", "no license file at the top of the folder", ".")
    if count == 0:
        report.skip(".", "empty folder, nothing to check")
    order = {"high": 0, "medium": 1, "info": 2}
    findings = sorted(report.findings, key=lambda f: (order[f["severity"]], f["file"], f["line"], f["rule"]))
    high = sum(f["severity"] == "high" for f in findings)
    return {"status": STATUS,
            "verdict": "INCOMPLETE" if report.skipped else "HIGH RISK" if high else "NO HIGH FINDINGS",
            "files": min(count, MAX_FILES), "sha256": digest.hexdigest(), "findings": findings,
            "more_findings": report.more, "not_inspected": report.skipped}


def main(argv: list | None = None) -> int:
    parser = argparse.ArgumentParser(description="Report risks in a local skill folder. Never runs or fetches it.")
    parser.add_argument("folder", help="a folder already on this computer")
    parser.add_argument("--json", action="store_true")
    args = parser.parse_args(argv)
    if re.match(r"[a-z][a-z0-9+.-]+://|git@", args.folder, re.I) or not os.path.isdir(args.folder):
        print("skill-check: give a folder that is already on this computer; this tool never downloads",
              file=sys.stderr)
        return 2
    result = check(Path(args.folder))
    code = 2 if result["verdict"] == "INCOMPLETE" else 1 if result["verdict"] == "HIGH RISK" else 0
    if args.json:
        print(json.dumps(result, indent=2))
        return code
    print(f"Verdict: {result['verdict']}   Status: {STATUS}")
    print(f"Files: {result['files']}   Content SHA-256: {result['sha256']}")
    for f in result["findings"]:
        where = f"{f['file']}:{f['line']}" if f["line"] else f["file"]
        print(f"- {f['severity'].upper():6} {f['rule']:17} {where}  ({f['why']})")
    if result["more_findings"]:
        print(f"- {result['more_findings']} more matches of the same rules not listed")
    for s in result["not_inspected"]:
        print(f"- NOT INSPECTED {s['file']}  ({s['why']})")
    print("This check only reads. A clean report is not proof of safety and does not admit the skill:")
    print("read the files yourself, then decide.")
    return code


if __name__ == "__main__":
    read_only()
    sys.exit(main())
