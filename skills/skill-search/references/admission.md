# Before you add a skill

A skill is a prompt, and often scripts, that run with your agent's permissions. Go through these in order and
stop at the first one that fails. Anything not reviewed stays untrusted.

1. **Source.** Who publishes it, and is this the real repository and not a look-alike name?
2. **Pin.** Pick one version or commit. Review and add that one, not "latest".
3. **Hash.** Note the SHA-256 that `skill_check.py` prints; check again before you add it.
4. **License.** No license means you have no permission to use it.
5. **Scan.** Run `skill_check.py` on your copy. Add a malware, secret and static-analysis scanner you trust for
   anything with code.
6. **Dependencies.** What else does it pull in, and are those known to be vulnerable?
7. **Read it.** SKILL.md and every script: hidden instructions, what it writes, what network it needs.
8. **Try it contained.** A throwaway folder, no secrets, no personal files, network off unless it needs it.
9. **Need.** Does something you already have do this?
10. **Your approval.** Only then add it, and write down what you approved (name, version, hash).

Unknown behavior fails closed: if you cannot tell what it does, do not add it.

To have the search mark it, add the name to `~/.claude/skill-registry.json`:

```json
{"approved": ["name-you-reviewed"], "rejected": ["name-you-refused"]}
```

The label is a name match, nothing more: it does not verify that the files are the ones you reviewed.
