# claude-code-guardrails

Deterministic runtime safety hooks for Claude Code. Zero dependencies (Python 3 stdlib only), tested against the official Claude Code `PreToolUse` / `PostToolUse` hook protocol.

## Why this exists

System prompts and `CLAUDE.md` rules are advisory. When an autonomous session drifts or runs in `acceptEdits` mode, prompts can be ignored. Claude Code hooks run deterministically outside the model loop and can deny tool calls before they execute.

This repository gives you the 5 core runtime guardrails every production developer needs:

| Hook | Event | Matcher | What it stops |
| --- | --- | --- | --- |
| `block-destructive-git.py` | `PreToolUse` | `Bash` | `git push --force/-f`, `git reset --hard`, `git clean -fd`, `rm -rf /`, `rm -rf .`, `rm -rf ~`, `chmod -R 777` |
| `block-secret-leaks.py` | `PreToolUse` | `Bash\|Read\|Write\|Edit` | Reading/staging `.env` (allows `.env.example`), SSH/PEM keys, and leaking `sk-ant-`, `sk-proj-`, `AKIA`, `ghp_`, `sk_live_` patterns |
| `guard-prod-commands.py` | `PreToolUse` | `Bash` | `DROP TABLE/DATABASE`, `TRUNCATE TABLE`, unfiltered `DELETE FROM`, `terraform destroy`, `kubectl delete namespace`, `docker system prune -a` |
| `token-budget-alert.py` | `PreToolUse` + `PostToolUse` | `Read`, `Bash\|Read` | Blocks full reads of lockfiles, minified bundles, and oversized files (default 250 KB); flags giant tool outputs (default 30k chars) |
| `session-audit-log.py` | `PostToolUse` | `*` | Writes secret-redacted JSONL audit records to `.claude/audit.jsonl` |

## 30-Second Quickstart

Install into the current project (`.claude/hooks/` + merged `.claude/settings.json`):

```bash
git clone https://github.com/doganarif/claude-code-guardrails.git
cd /path/to/your-project
/path/to/claude-code-guardrails/install.sh
```

Or install globally for all projects (`~/.claude/`):

```bash
./install.sh --global
```

The installer merges hooks into `settings.json` without overwriting your existing permissions, env vars, or unrelated hooks.

## Example Blocked Output

When Claude Code attempts a destructive command:

```bash
echo '{"hook_event_name":"PreToolUse","tool_name":"Bash","tool_input":{"command":"git push --force origin main"}}' \
  | ./hooks/block-destructive-git.py
```

Output returned to Claude Code:

```json
{
  "hookSpecificOutput": {
    "hookEventName": "PreToolUse",
    "permissionDecision": "deny",
    "permissionDecisionReason": "Blocked destructive command: 'git push --force / -f' can overwrite remote history. Push to a feature branch or run manually."
  }
}
```

## Configuration

Optional environment variables:

- `GUARDRAILS_MAX_READ_BYTES`: Max file size for unbounded `Read` calls in bytes (default: `250000`).
- `GUARDRAILS_MAX_OUTPUT_CHARS`: Threshold for `PostToolUse` token budget warning (default: `30000`).
- `GUARDRAILS_AUDIT_LOG`: Custom path for the JSONL audit log (default: `<cwd>/.claude/audit.jsonl`).

## Run the Test Suite

```bash
python3 -m unittest discover -s tests -v
```

## Need the Full Production Kit?

This repo stays free and MIT-licensed. If you want the complete setup for teams and client codebases, the **Claude Code & Codex Production Safety + Debugging Kit ($29)** adds:

- **5 additional production hooks**: branch protection (`main`/`master`), unpinned/piped dependency blocking (`curl | bash`), least-privilege `mcp__*` tool allowlist/denylist, PII-redacted audit logging, and pre-commit test/lint verification.
- **6 battle-tested `CLAUDE.md` + `AGENTS.md` templates** for Claude Code and OpenAI Codex (Python/FastAPI, TypeScript/Next.js, and Go services).
- **Least-privilege MCP security config pack** (read-only Postgres, scoped GitHub, sandboxed Filesystem + hardening guide).
- **50-point Production AI Agent QA Checklist** covering prompt injection, sandboxing, token runaway, evals, and rollback.

Get the Pro Kit on Polar: https://guardrails.arif.sh

## Author

Built by Arif Dogan ([@arifcodes](https://x.com/arifcodes)), Berlin-based AI systems and technical verification consultant.

## License

MIT
