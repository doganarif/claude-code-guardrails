#!/usr/bin/env python3
"""Claude Code PreToolUse hook: block high-blast-radius database, cloud, and container commands."""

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


PROD_BLOCK_PATTERNS = [
    (
        re.compile(r"\bDROP\s+(?:DATABASE|SCHEMA|TABLE)\b", re.IGNORECASE),
        "Blocked destructive SQL statement (DROP DATABASE/SCHEMA/TABLE). Run schema destruction manually after verifying target DB.",
    ),
    (
        re.compile(r"\bTRUNCATE\s+TABLE\b", re.IGNORECASE),
        "Blocked destructive SQL statement (TRUNCATE TABLE). Run manually after verifying target environment.",
    ),
    (
        re.compile(r"\bDELETE\s+FROM\s+[A-Za-z0-9_.\"\x60]+\s*(?:;|$|['\"])", re.IGNORECASE),
        "Blocked unfiltered SQL DELETE FROM without a WHERE clause.",
    ),
    (
        re.compile(r"\bterraform\s+destroy\b"),
        "Blocked destructive IaC command: 'terraform destroy' must be executed manually with human review.",
    ),
    (
        re.compile(r"\bterraform\s+apply\b[^\n;&|]*-auto-approve\b"),
        "Blocked unreviewed IaC command: 'terraform apply -auto-approve' is disabled. Run 'terraform plan' instead.",
    ),
    (
        re.compile(r"\bpulumi\s+destroy\b"),
        "Blocked destructive IaC command: 'pulumi destroy' must be executed manually.",
    ),
    (
        re.compile(r"\bkubectl\s+delete\s+(?:namespace|ns)\b"),
        "Blocked high-blast-radius Kubernetes command: 'kubectl delete namespace' is not allowed.",
    ),
    (
        re.compile(r"\bkubectl\s+delete\b[^\n;&|]*--all\b"),
        "Blocked high-blast-radius Kubernetes command: 'kubectl delete --all' is not allowed.",
    ),
    (
        re.compile(r"\bhelm\s+(?:uninstall|delete)\b[^\n;&|]*(?:-n|--namespace)\s*(?:=|\s)?(?:prod|production)\b", re.IGNORECASE),
        "Blocked Helm uninstall targeting a production namespace.",
    ),
    (
        re.compile(r"\bdocker\s+system\s+prune\b[^\n;&|]*(?:-a\b|--all\b)"),
        "Blocked destructive Docker cleanup: 'docker system prune -a' removes all unused images and build cache.",
    ),
    (
        re.compile(r"\bdocker\s+volume\s+prune\b"),
        "Blocked destructive Docker cleanup: 'docker volume prune' can permanently delete database volumes.",
    ),
    (
        re.compile(r"\baws\s+(?:s3\s+rb\b[^\n;&|]*--force|rds\s+delete-db-(?:instance|cluster)|ec2\s+terminate-instances)\b"),
        "Blocked destructive AWS CLI command. Execute cloud resource deletions manually.",
    ),
    (
        re.compile(r"\bgcloud\s+projects\s+delete\b"),
        "Blocked destructive GCP command: 'gcloud projects delete' is not allowed.",
    ),
]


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

    for pattern, reason in PROD_BLOCK_PATTERNS:
        if pattern.search(command):
            deny(reason)

    sys.exit(0)


if __name__ == "__main__":
    main()
