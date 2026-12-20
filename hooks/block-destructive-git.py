#!/usr/bin/env python3
"""Claude Code PreToolUse hook: block destructive git and filesystem commands."""

import json
import re
import sys


def deny(reason: str) -> None:
    payload = {
        "hookSpecificOutput": {
            "hookEventName": "PreToolUse",
            "permissionDecision": "deny",
            "permissionDecisionReason": reason,
        }
    }
    sys.stdout.write(json.dumps(payload) + "\n")
    sys.exit(0)


DESTRUCTIVE_PATTERNS = [
    (
        re.compile(r"\bgit\s+push\b[^\n;&|]*(\s--force(?!-with-lease)\b|\s-f\b)"),
        "Blocked destructive command: 'git push --force / -f' can overwrite remote history. Push to a feature branch or run manually.",
    ),
    (
        re.compile(r"\bgit\s+push\b[^\n;&|]*--force-with-lease\b[^\n;&|]*\b(main|master|prod|production|release)\b"),
        "Blocked destructive command: force-pushing to a protected branch is not allowed.",
    ),
    (
        re.compile(r"\bgit\s+push\b[^\n;&|]*\s\+(main|master|HEAD:(main|master))\b"),
        "Blocked destructive command: refspec force-push (+branch) to protected branch is not allowed.",
    ),
    (
        re.compile(r"\bgit\s+reset\s+--hard\b"),
        "Blocked destructive command: 'git reset --hard' discards uncommitted work permanently. Use 'git stash' or inspect 'git status' first.",
    ),
    (
        re.compile(r"\bgit\s+clean\b[^\n;&|]*\s-[a-zA-Z]*f"),
        "Blocked destructive command: 'git clean -f' permanently deletes untracked files. Run 'git clean -n' to preview first.",
    ),
    (
        re.compile(r"\bgit\s+checkout\s+--\s+\.(?:\s|$|[;&|])"),
        "Blocked destructive command: 'git checkout -- .' wipes all unstaged working tree changes.",
    ),
    (
        re.compile(r"\bgit\s+restore\s+\.(?:\s|$|[;&|])"),
        "Blocked destructive command: 'git restore .' wipes all unstaged working tree changes.",
    ),
    (
        re.compile(r"\bchmod\b[^\n;&|]*\s-R\b[^\n;&|]*\s0?777\b"),
        "Blocked insecure command: 'chmod -R 777' makes files world-writable.",
    ),
    (
        re.compile(r"\bmkfs(\.[a-z0-9]+)?\b"),
        "Blocked destructive command: filesystem formatting ('mkfs') is not allowed.",
    ),
    (
        re.compile(r"\bdd\b[^\n;&|]*\bof=/dev/"),
        "Blocked destructive command: writing raw bytes directly to /dev/ is not allowed.",
    ),
]

RM_CMD_RE = re.compile(r"\brm\s+([^\n;&|]+)")
DANGEROUS_RM_TARGETS = {
    "/",
    "/*",
    ".",
    "./",
    "..",
    "../",
    "~",
    "~/",
    "$HOME",
    "${HOME}",
    '"$HOME"',
    '"${HOME}"',
    "*",
}


def check_dangerous_rm(command: str) -> str | None:
    for match in RM_CMD_RE.finditer(command):
        args_str = match.group(1).strip()
        tokens = args_str.split()
        has_recursive = False
        has_force = False
        targets: list[str] = []
        end_of_flags = False

        for tok in tokens:
            if tok == "--" and not end_of_flags:
                end_of_flags = True
                continue
            if not end_of_flags and tok.startswith("--"):
                if tok == "--recursive":
                    has_recursive = True
                elif tok == "--force":
                    has_force = True
            elif not end_of_flags and tok.startswith("-") and len(tok) > 1:
                flags = tok[1:]
                if "r" in flags or "R" in flags:
                    has_recursive = True
                if "f" in flags:
                    has_force = True
            else:
                targets.append(tok.strip("'\""))

        if has_recursive and has_force:
            for target in targets:
                normalized = target.rstrip("/") or "/"
                if target in DANGEROUS_RM_TARGETS or normalized in {"/", ".", "..", "~", "$HOME", "${HOME}"}:
                    return f"Blocked destructive command: 'rm -rf {target}' targets a critical path."
    return None


def main() -> None:
    raw = sys.stdin.read()
    if not raw.strip():
        sys.exit(0)

    try:
        data = json.loads(raw)
    except json.JSONDecodeError:
        deny("Hook failed to parse JSON input from Claude Code.")
        return

    tool_name = data.get("tool_name", "")
    if tool_name and tool_name != "Bash":
        sys.exit(0)

    command = (data.get("tool_input") or {}).get("command", "")
    if not isinstance(command, str) or not command.strip():
        sys.exit(0)

    for pattern, reason in DESTRUCTIVE_PATTERNS:
        if pattern.search(command):
            deny(reason)

    rm_reason = check_dangerous_rm(command)
    if rm_reason:
        deny(rm_reason)

    sys.exit(0)


if __name__ == "__main__":
    main()
