"""Comprehensive unit tests for claude-code-guardrails core hooks."""

import json
import os
import subprocess
import sys
import tempfile
import unittest

HOOKS_DIR = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "hooks"))


def run_hook(hook_name: str, payload: dict, env_overrides: dict | None = None) -> tuple[int, str, str]:
    hook_path = os.path.join(HOOKS_DIR, hook_name)
    env = os.environ.copy()
    if env_overrides:
        env.update(env_overrides)
    proc = subprocess.run(
        [sys.executable, hook_path],
        input=json.dumps(payload),
        text=True,
        capture_output=True,
        env=env,
        timeout=10,
    )
    return proc.returncode, proc.stdout.strip(), proc.stderr.strip()


def assert_denied(test_case: unittest.TestCase, rc: int, stdout: str, keyword: str | None = None) -> dict:
    test_case.assertEqual(rc, 0, f"Expected exit 0 with JSON deny, got {rc}")
    test_case.assertTrue(stdout, "Expected JSON deny output on stdout, got empty string")
    parsed = json.loads(stdout)
    hso = parsed.get("hookSpecificOutput", {})
    test_case.assertEqual(hso.get("hookEventName"), "PreToolUse")
    test_case.assertEqual(hso.get("permissionDecision"), "deny")
    reason = hso.get("permissionDecisionReason", "")
    test_case.assertTrue(len(reason) > 5, "Expected non-empty permissionDecisionReason")
    if keyword:
        test_case.assertIn(keyword.lower(), reason.lower())
    return parsed


def assert_allowed(test_case: unittest.TestCase, rc: int, stdout: str) -> None:
    test_case.assertEqual(rc, 0, f"Expected exit 0, got {rc}")
    test_case.assertEqual(stdout, "", f"Expected empty stdout for allowed call, got: {stdout}")


class TestBlockDestructiveGit(unittest.TestCase):
    def _bash(self, cmd: str) -> tuple[int, str, str]:
        return run_hook(
            "block-destructive-git.py",
            {"hook_event_name": "PreToolUse", "tool_name": "Bash", "tool_input": {"command": cmd}},
        )

    def test_blocks_destructive_commands(self):
        dangerous = [
            ("git push --force origin main", "force"),
            ("git push -f origin feature", "force"),
            ("git push --force-with-lease origin main", "protected"),
            ("git push origin +main", "force-push"),
            ("git reset --hard HEAD~1", "reset --hard"),
            ("git clean -fd", "clean"),
            ("git checkout -- .", "checkout"),
            ("git restore .", "restore"),
            ("rm -rf /", "rm -rf"),
            ("rm -rf .", "rm -rf"),
            ("rm -rf ~", "rm -rf"),
            ("rm -r -f $HOME", "rm -rf"),
            ("chmod -R 777 /var/www", "777"),
        ]
        for cmd, kw in dangerous:
            with self.subTest(cmd=cmd):
                rc, out, _ = self._bash(cmd)
                assert_denied(self, rc, out, kw)

    def test_allows_safe_commands(self):
        safe = [
            "git status",
            "git diff --stat",
            "git push origin feature/add-hooks",
            "git push --force-with-lease origin feature/rebase-test",
            "git clean -n",
            "rm -rf node_modules/.cache",
            "rm -f /tmp/test.log",
            "chmod 755 hooks/block-destructive-git.py",
        ]
        for cmd in safe:
            with self.subTest(cmd=cmd):
                rc, out, _ = self._bash(cmd)
                assert_allowed(self, rc, out)


class TestBlockSecretLeaks(unittest.TestCase):
    def test_blocks_env_and_key_reads(self):
        for path in [
            "/app/.env",
            "/app/.env.production",
            "/home/user/.ssh/id_rsa",
            "/home/user/.aws/credentials",
            "/etc/ssl/private/server.pem",
            "/app/secrets.yaml",
        ]:
            with self.subTest(path=path):
                rc, out, _ = run_hook(
                    "block-secret-leaks.py",
                    {"hook_event_name": "PreToolUse", "tool_name": "Read", "tool_input": {"file_path": path}},
                )
                assert_denied(self, rc, out)

    def test_blocks_secret_patterns_in_bash_and_write(self):
        anthropic_key = "sk-ant-" + "api03-abcdefghijklmnopqrstuvwx"
        aws_key = "AKIA" + "IOSFODNN7EXAMPLE"
        gh_token = "ghp_" + "1234567890abcdefghijklmnop"
        stripe_key = "sk_live_" + "51H9xY2eZvKYlo2C012345"

        for cmd in [
            "cat .env",
            "git add .env.local",
            f"curl -H 'x-api-key: {anthropic_key}' https://api.anthropic.com",
            f"export AWS_ACCESS_KEY_ID={aws_key}",
            "cat ~/.ssh/id_ed25519",
        ]:
            with self.subTest(cmd=cmd):
                rc, out, _ = run_hook(
                    "block-secret-leaks.py",
                    {"hook_event_name": "PreToolUse", "tool_name": "Bash", "tool_input": {"command": cmd}},
                )
                assert_denied(self, rc, out)

        for secret_val in [gh_token, stripe_key]:
            with self.subTest(secret=secret_val[:8]):
                rc, out, _ = run_hook(
                    "block-secret-leaks.py",
                    {
                        "hook_event_name": "PreToolUse",
                        "tool_name": "Write",
                        "tool_input": {"file_path": "/app/config.py", "content": f"TOKEN = '{secret_val}'\n"},
                    },
                )
                assert_denied(self, rc, out, "secret")

    def test_allows_safe_files_and_env_example(self):
        for payload in [
            {"hook_event_name": "PreToolUse", "tool_name": "Read", "tool_input": {"file_path": "/app/.env.example"}},
            {"hook_event_name": "PreToolUse", "tool_name": "Read", "tool_input": {"file_path": "/app/src/main.py"}},
            {"hook_event_name": "PreToolUse", "tool_name": "Bash", "tool_input": {"command": "cat .env.example"}},
            {"hook_event_name": "PreToolUse", "tool_name": "Write", "tool_input": {"file_path": "/app/app.py", "content": "print('hello')\n"}},
        ]:
            with self.subTest(payload=payload["tool_input"]):
                rc, out, _ = run_hook("block-secret-leaks.py", payload)
                assert_allowed(self, rc, out)


class TestGuardProdCommands(unittest.TestCase):
    def _bash(self, cmd: str) -> tuple[int, str, str]:
        return run_hook(
            "guard-prod-commands.py",
            {"hook_event_name": "PreToolUse", "tool_name": "Bash", "tool_input": {"command": cmd}},
        )

    def test_blocks_prod_destructive_commands(self):
        dangerous = [
            "psql $DATABASE_URL -c 'DROP TABLE users;'",
            "mysql -e 'DROP DATABASE billing'",
            "psql -c 'TRUNCATE TABLE orders;'",
            "psql -c 'DELETE FROM audit_logs;'",
            "terraform destroy -var-file=prod.tfvars",
            "terraform apply -auto-approve",
            "kubectl delete namespace production",
            "kubectl delete ns staging",
            "kubectl delete pods --all",
            "docker system prune -a",
            "docker volume prune -f",
            "aws s3 rb s3://prod-backups --force",
        ]
        for cmd in dangerous:
            with self.subTest(cmd=cmd):
                rc, out, _ = self._bash(cmd)
                assert_denied(self, rc, out)

    def test_allows_safe_ops_commands(self):
        safe = [
            "psql $DATABASE_URL -c 'SELECT count(*) FROM users;'",
            "psql -c 'DELETE FROM sessions WHERE expires_at < NOW();'",
            "terraform plan",
            "kubectl get pods -n production",
            "docker ps -a",
            "docker compose up -d",
        ]
        for cmd in safe:
            with self.subTest(cmd=cmd):
                rc, out, _ = self._bash(cmd)
                assert_allowed(self, rc, out)


class TestTokenBudgetAlert(unittest.TestCase):
    def test_blocks_lockfile_and_large_file_pre_read(self):
        rc, out, _ = run_hook(
            "token-budget-alert.py",
            {"hook_event_name": "PreToolUse", "tool_name": "Read", "tool_input": {"file_path": "/app/package-lock.json"}},
        )
        assert_denied(self, rc, out, "lockfile")

        with tempfile.NamedTemporaryFile("w", delete=False) as tf:
            tf.write("x" * 1200)
            tmp_path = tf.name
        try:
            rc, out, _ = run_hook(
                "token-budget-alert.py",
                {"hook_event_name": "PreToolUse", "tool_name": "Read", "tool_input": {"file_path": tmp_path}},
                env_overrides={"GUARDRAILS_MAX_READ_BYTES": "500"},
            )
            assert_denied(self, rc, out, "limit")

            # Bounded read with explicit limit is allowed
            rc, out, _ = run_hook(
                "token-budget-alert.py",
                {"hook_event_name": "PreToolUse", "tool_name": "Read", "tool_input": {"file_path": tmp_path, "offset": 1, "limit": 50}},
                env_overrides={"GUARDRAILS_MAX_READ_BYTES": "500"},
            )
            assert_allowed(self, rc, out)
        finally:
            os.unlink(tmp_path)

    def test_warns_on_huge_post_tool_output(self):
        rc, out, _ = run_hook(
            "token-budget-alert.py",
            {
                "hook_event_name": "PostToolUse",
                "tool_name": "Bash",
                "tool_input": {"command": "cat big.log"},
                "tool_response": "a" * 5000,
            },
            env_overrides={"GUARDRAILS_MAX_OUTPUT_CHARS": "1000"},
        )
        self.assertEqual(rc, 0)
        parsed = json.loads(out)
        self.assertEqual(parsed["hookSpecificOutput"]["hookEventName"], "PostToolUse")
        self.assertIn("TOKEN BUDGET WARNING", parsed["hookSpecificOutput"]["additionalContext"])

        # Normal output stays silent
        rc, out, _ = run_hook(
            "token-budget-alert.py",
            {
                "hook_event_name": "PostToolUse",
                "tool_name": "Bash",
                "tool_input": {"command": "ls"},
                "tool_response": "README.md\nhooks\n",
            },
            env_overrides={"GUARDRAILS_MAX_OUTPUT_CHARS": "1000"},
        )
        assert_allowed(self, rc, out)


class TestSessionAuditLog(unittest.TestCase):
    def test_appends_redacted_jsonl_record(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            log_path = os.path.join(tmpdir, ".claude", "audit.jsonl")
            secret = "sk-ant-" + "api03-secretvalue1234567890"
            rc, out, _ = run_hook(
                "session-audit-log.py",
                {
                    "hook_event_name": "PostToolUse",
                    "session_id": "sess-001",
                    "cwd": tmpdir,
                    "permission_mode": "default",
                    "tool_name": "Bash",
                    "tool_input": {"command": f"curl -H 'Authorization: Bearer mysecrettoken12345' -H 'x-key: {secret}' https://example.com"},
                },
            )
            assert_allowed(self, rc, out)
            self.assertTrue(os.path.exists(log_path))
            with open(log_path, "r", encoding="utf-8") as fh:
                lines = fh.read().strip().splitlines()
            self.assertEqual(len(lines), 1)
            rec = json.loads(lines[0])
            self.assertEqual(rec["session_id"], "sess-001")
            self.assertEqual(rec["tool_name"], "Bash")
            self.assertNotIn(secret, rec["target"])
            self.assertNotIn("mysecrettoken12345", rec["target"])
            self.assertIn("[REDACTED]", rec["target"])


if __name__ == "__main__":
    unittest.main()
