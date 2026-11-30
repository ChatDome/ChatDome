import asyncio
from contextlib import nullcontext, redirect_stderr
import importlib.util
import io
import json
import logging
import os
import subprocess
import sys
import tempfile
import unittest
import urllib.request
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

import yaml


REPO_ROOT = Path(__file__).resolve().parents[2]
CLI_PATH = REPO_ROOT / "chatdome-cli.py"
MENU_PATH = REPO_ROOT / "chatdome"
INSTALL_PATH = REPO_ROOT / "install.sh"


def test_setup_uses_allowed_user_ids_command():
    script = MENU_PATH.read_text(encoding="utf-8")
    installer = INSTALL_PATH.read_text(encoding="utf-8")

    assert "Set allowed User IDs? [y/N]: " in script
    assert "User IDs (comma-separated): " in script
    assert 'run_cli set-allowed-ids "$chat_ids"' in script
    assert "set-chat-ids" not in script
    assert "allowed User IDs" in installer
    assert "allowed Chat IDs" not in installer


def _load_cli_module():
    spec = importlib.util.spec_from_file_location("chatdome_cli_under_test", CLI_PATH)
    module = importlib.util.module_from_spec(spec)
    assert spec.loader is not None
    spec.loader.exec_module(module)
    return module


class ChatDomeCLITests(unittest.TestCase):
    def setUp(self):
        self.tmp_dir = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp_dir.name)
        self.config_path = self.root / "config.yaml"
        self.example_path = self.root / "config.example.yaml"
        self.example_path.write_text(
            (REPO_ROOT / "config.example.yaml").read_text(encoding="utf-8"),
            encoding="utf-8",
        )
        self.run_dir = self.root / "chat_data" / "run"
        self.reload_request_path = self.run_dir / "reload_request.json"
        self.reload_status_path = self.run_dir / "reload_status.json"
        self.ready_path = self.run_dir / "ready.json"
        self.pid_path = self.run_dir / "chatdome.pid"
        self.config_path.write_text(
            yaml.safe_dump(
                {
                    "chatdome": {
                        "telegram": {
                            "bot_token": "telegram-token",
                            "allowed_ids": [123],
                            "admin_ids": [],
                        },
                        "active_ai_profile": "base",
                        "ai_profiles": {
                            "base": {
                                "provider": "openai",
                                "api_mode": "openai_api",
                                "base_url": "https://api.openai.com/v1",
                                "model": "gpt-4o",
                                "api_key": "sk-base",
                            }
                        },
                        "agent": {
                            "command_approval_mode": "require_approval_for_risky_commands",
                        },
                    }
                },
                sort_keys=False,
            ),
            encoding="utf-8",
        )
        self.cli = _load_cli_module()
        self.cli.CONFIG_PATH = self.config_path
        self.cli.EXAMPLE_CONFIG_PATH = self.example_path
        self.cli.RELOAD_REQUEST_PATH = self.reload_request_path
        self.cli.RELOAD_STATUS_PATH = self.reload_status_path
        self.cli.READY_PATH = self.ready_path
        self.cli.PID_PATH = self.pid_path
        self.cli.DATA_DIR = self.root / "chat_data"
        self.cli.RUN_DIR = self.run_dir
        self.cli.ENV_PROFILE_PATH = self.cli.DATA_DIR / "environment" / "profile.md"
        self.cli.LEGACY_ENV_PROFILE_PATH = self.cli.DATA_DIR / "environment_profile.md"
        self.cli.LLM_PROFILE_LOCK_PATH = self.run_dir / "llm-profile.lock"
        self.cli.PROFILE_AUDIT_RECORDER = lambda *args, **kwargs: None

    def tearDown(self):
        root = logging.getLogger()
        for handler in root.handlers[:]:
            if getattr(handler, "_chatdome_cli_file_handler", False):
                root.removeHandler(handler)
                handler.close()
        self.tmp_dir.cleanup()

    def _load_profiles(self):
        data = yaml.safe_load(self.config_path.read_text(encoding="utf-8"))
        return data["chatdome"]["ai_profiles"]

    def test_validate_config_reports_error_without_traceback(self):
        self.config_path.write_text("chatdome: {}\n", encoding="utf-8")

        with self.assertRaisesRegex(
            SystemExit,
            "配置检查失败，共 1 项",
        ):
            self.cli.validate_config(SimpleNamespace())

    def test_migrate_config_converts_legacy_fields_and_preserves_secrets(self):
        legacy = {
            "chatdome": {
                "telegram": {
                    "bot_token": "secret-token",
                    "allowed_chat_ids": [1],
                    "admin_chat_ids": [2],
                },
                "active_ai_profile": "base",
                "ai_profiles": {
                    "base": {
                        "model": "gpt-4o",
                        "api_key": "secret-key",
                    }
                },
                "agent": {
                    "allow_generated_commands": True,
                    "allow_unrestricted_commands": False,
                },
                "sentinel": {
                    "enabled": True,
                    "alert_chat_ids": [2],
                    "checks": [{"name": "disk", "check_id": "disk_usage"}],
                    "builtin_packs": ["network"],
                    "custom_packs_dir": "./packs",
                },
            }
        }
        self.config_path.write_text(yaml.safe_dump(legacy), encoding="utf-8")
        backup = self.root / "config.rollback"

        self.cli.migrate_config(
            SimpleNamespace(from_commit="old", backup_path=str(backup))
        )

        migrated = yaml.safe_load(self.config_path.read_text(encoding="utf-8"))["chatdome"]
        migrated_text = self.config_path.read_text(encoding="utf-8")
        self.assertIn("# ChatDome Configuration", migrated_text)
        self.assertEqual(migrated["telegram"]["allowed_ids"], [1])
        self.assertEqual(migrated["telegram"]["admin_ids"], [2])
        self.assertNotIn("allowed_chat_ids", migrated["telegram"])
        self.assertEqual(
            migrated["agent"]["command_approval_mode"],
            "require_approval_for_risky_commands",
        )
        self.assertNotIn("allow_generated_commands", migrated["agent"])
        self.assertNotIn("allow_unrestricted_commands", migrated["agent"])
        self.assertEqual(
            migrated["sentinel"]["alert_targets"]["telegram"]["user_ids"],
            [2],
        )
        self.assertNotIn("checks", migrated["sentinel"])
        self.assertNotIn("builtin_packs", migrated["sentinel"])
        self.assertNotIn("custom_packs_dir", migrated["sentinel"])
        self.assertEqual(migrated["telegram"]["bot_token"], "secret-token")
        self.assertEqual(migrated["ai_profiles"]["base"]["api_key"], "secret-key")
        self.assertEqual(migrated["agent"]["session_timeout"], 600)
        self.assertTrue(backup.is_file())

    def test_migrate_config_is_idempotent(self):
        first_backup = self.root / "first.rollback"
        second_backup = self.root / "second.rollback"

        self.cli.migrate_config(
            SimpleNamespace(from_commit="old", backup_path=str(first_backup))
        )
        first = self.config_path.read_text(encoding="utf-8")
        self.cli.migrate_config(
            SimpleNamespace(from_commit="old", backup_path=str(second_backup))
        )

        self.assertEqual(self.config_path.read_text(encoding="utf-8"), first)

    def test_migrate_config_restores_backup_when_candidate_validation_fails(self):
        original = "chatdome:\n  unknown: true\n"
        self.config_path.write_text(original, encoding="utf-8")
        backup = self.root / "config.rollback"

        with self.assertRaises(SystemExit):
            self.cli.migrate_config(
                SimpleNamespace(from_commit="old", backup_path=str(backup))
            )

        self.assertEqual(self.config_path.read_text(encoding="utf-8"), original)

    def test_agent_status_reports_only_command_approval_mode(self):
        with patch("builtins.print") as output:
            self.cli.agent_status(SimpleNamespace())

        rendered = "\n".join(str(call.args[0]) for call in output.call_args_list)
        self.assertIn(
            "- command_approval_mode: require_approval_for_risky_commands",
            rendered,
        )
        self.assertNotIn("allow_generated_commands", rendered)
        self.assertNotIn("allow_unrestricted_commands", rendered)

    def test_set_command_approval_mode_writes_single_policy_field(self):
        args = SimpleNamespace(mode="require_approval_for_all_commands")

        with patch.object(self.cli, "_request_reload") as request_reload:
            with patch("builtins.print") as output:
                self.cli.set_command_approval_mode(args)

        data = yaml.safe_load(self.config_path.read_text(encoding="utf-8"))
        agent = data["chatdome"]["agent"]
        self.assertEqual(
            agent["command_approval_mode"],
            "require_approval_for_all_commands",
        )
        self.assertEqual(agent["session_timeout"], 600)
        request_reload.assert_called_once_with(
            ["agent"],
            "menu:set-command-approval-mode",
        )
        output.assert_called_once_with(
            "command approval mode set to: require_approval_for_all_commands"
        )

    def test_command_approval_mode_parser_accepts_only_supported_values(self):
        parser = self.cli._build_parser()
        args = parser.parse_args(
            ["set-command-approval-mode", "execute_without_approval"]
        )

        self.assertIs(args.func, self.cli.set_command_approval_mode)
        with self.assertRaises(SystemExit):
            parser.parse_args(["set-command-approval-mode", "unrestricted"])

    def test_llm_profile_state_reports_exact_name_match(self):
        with patch("builtins.print") as output:
            self.cli.llm_profile_state(SimpleNamespace(profile="base"))
            output.assert_called_once_with("exists")

        with patch("builtins.print") as output:
            self.cli.llm_profile_state(SimpleNamespace(profile="Base"))
            output.assert_called_once_with("missing")

    def test_set_openai_reports_created_and_updated(self):
        created_args = SimpleNamespace(
            profile="new-profile",
            model="new-model",
            base_url="https://example.com/v1",
            api_key="sk-new",
            temperature=0.2,
            max_tokens=3000,
        )
        with patch("builtins.print") as output:
            self.cli.set_openai(created_args)
            output.assert_called_once_with(
                "created OpenAI-compatible profile: new-profile"
            )

        summary = asyncio.run(
            self.cli._profile_admin_service("test").get_profile_summary("base")
        )
        updated_args = SimpleNamespace(
            profile="base",
            model="updated-model",
            base_url="https://example.com/v1",
            api_key="sk-updated",
            temperature=0.3,
            max_tokens=4000,
            overwrite=True,
            expected_profile_fingerprint=summary.fingerprint,
        )
        with patch("builtins.print") as output:
            self.cli.set_openai(updated_args)
            output.assert_called_once_with(
                "updated OpenAI-compatible profile: base"
            )

        profiles = self._load_profiles()
        self.assertEqual(profiles["new-profile"]["model"], "new-model")
        self.assertEqual(profiles["base"]["model"], "updated-model")

    def test_set_openai_blank_key_does_not_create_profile(self):
        args = SimpleNamespace(
            profile="empty-openai",
            model="gpt-4o",
            base_url="https://api.openai.com/v1",
            api_key="",
            temperature=0.1,
            max_tokens=2000,
        )

        with self.assertRaises(SystemExit):
            self.cli.set_openai(args)

        self.assertNotIn("empty-openai", self._load_profiles())

    def test_set_codex_missing_token_does_not_create_profile(self):
        args = SimpleNamespace(
            profile="codex-test",
            model="gpt-5.5",
            client_id="",
            token_file=str(self.root / "missing-auth.json"),
            base_url="https://chatgpt.com/backend-api/codex",
            temperature=0.1,
            max_tokens=2000,
        )

        with self.assertRaises(SystemExit):
            self.cli.set_codex(args)

        self.assertNotIn("codex-test", self._load_profiles())

    def test_set_codex_writes_profile_after_token_exists(self):
        token_file = self.root / "auth.json"
        token_file.write_text("{}", encoding="utf-8")
        args = SimpleNamespace(
            profile="codex-test",
            model="gpt-5.5",
            client_id="",
            token_file=str(token_file),
            base_url="https://chatgpt.com/backend-api/codex",
            temperature=0.1,
            max_tokens=2000,
        )

        self.cli.set_codex(args)

        profile = self._load_profiles()["codex-test"]
        self.assertEqual(profile["api_mode"], "codex_responses")
        self.assertEqual(profile["codex_token_file"], str(token_file))

    def test_new_codex_profile_uses_profile_scoped_default_token_file(self):
        token_file = self.root / "codex-test.json"
        token_file.write_text("{}", encoding="utf-8")
        args = SimpleNamespace(
            profile="codex-test",
            model="gpt-5.5",
            client_id="",
            token_file=None,
            base_url="https://chatgpt.com/backend-api/codex",
            temperature=0.1,
            max_tokens=2000,
        )

        with patch("chatdome.llm.profile_admin.Path.is_file", return_value=True):
            self.cli.set_codex(args)

        profile = self._load_profiles()["codex-test"]
        self.assertEqual(profile["codex_token_file"], "~/.chatdome/codex-auth/codex-test.json")

    def test_codex_login_migrates_blank_legacy_token_file(self):
        token_file = self.cli._resolve_codex_login_token_file(
            "codex-old",
            None,
            {"codex_token_file": ""},
        )

        self.assertEqual(token_file, "~/.chatdome/codex-auth/codex-old.json")

    def test_codex_login_logs_auth_error_without_traceback_output(self):
        from chatdome.errors import CodexAuthError

        async def fail_login(_args):
            raise CodexAuthError(
                "Unexpected OAuth polling HTTP status: 429 - <html>Just a moment</html>",
                user_message="Codex 认证轮询被限流，请稍后重试或切换网络。",
                retryable=True,
            )

        with patch.object(self.cli, "_codex_login_async", fail_login):
            with patch("builtins.print") as output:
                with self.assertRaises(SystemExit) as raised:
                    self.cli.codex_login(SimpleNamespace())

        self.assertEqual(raised.exception.code, 1)
        printed = "\n".join(str(call.args[0]) for call in output.call_args_list)
        self.assertIn("Codex 认证轮询被限流，请稍后重试或切换网络。", printed)
        self.assertIn("操作: 稍后重试，或切换网络后重新认证。", printed)
        self.assertIn("查看日志: tail -n 80", printed)
        self.assertNotIn("Traceback", printed)

        log_text = (self.cli.DATA_DIR / "chatdome-cli.log").read_text(encoding="utf-8")
        self.assertIn("Traceback", log_text)
        self.assertIn("Unexpected OAuth polling HTTP status: 429", log_text)

    def test_hello_runs_terminal_chat_loop_with_fake_agent(self):
        class FakeAgent:
            def __init__(self):
                self.messages = []
                self.stopped = False

            async def handle_message(self, chat_id, message):
                self.messages.append((chat_id, message))
                return SimpleNamespace(kind="reply", content="pong", payload={})

            async def stop(self):
                self.stopped = True

            def clear_session(self, chat_id):
                raise AssertionError("clear_session should not be called")

        fake_agent = FakeAgent()
        runtime = self.cli._TerminalChatRuntime(fake_agent, -42)

        with patch.object(self.cli, "_create_terminal_chat_runtime", return_value=runtime):
            with patch("builtins.input", side_effect=["hello", "/exit"]):
                with patch("builtins.print") as output:
                    self.cli.hello(SimpleNamespace(chat_id=-42))

        self.assertEqual(fake_agent.messages, [(-42, "hello")])
        self.assertTrue(fake_agent.stopped)
        printed = "\n".join(str(call.args[0]) for call in output.call_args_list)
        self.assertIn("____  _   _", printed)
        self.assertIn("ChatDome\n│ pong", printed)

    def test_hello_writes_terminal_messages_to_main_log_when_configured(self):
        class FakeAgent:
            async def handle_message(self, chat_id, message):
                return SimpleNamespace(kind="reply", content="pong", payload={})

            async def stop(self):
                return None

            def clear_session(self, chat_id):
                raise AssertionError("clear_session should not be called")

        log_file = self.root / "logs" / "chatdome.log"
        runtime = self.cli._TerminalChatRuntime(FakeAgent(), -42)

        with patch.dict(os.environ, {"CHATDOME_LOG_FILE": str(log_file)}, clear=False):
            with patch.object(self.cli, "_create_terminal_chat_runtime", return_value=runtime):
                with patch("builtins.input", side_effect=["hello from cli", "/exit"]):
                    with patch("builtins.print") as output:
                        self.cli.hello(SimpleNamespace(chat_id=-42))

        for handler in logging.getLogger().handlers:
            handler.flush()
        log_text = log_file.read_text(encoding="utf-8")
        self.assertIn("[terminal.chat] Message from chat_id=-42 via terminal: hello from cli", log_text)
        printed = "\n".join(str(call.args[0]) for call in output.call_args_list)
        self.assertNotIn("Message from chat_id=-42 via terminal", printed)

    def test_terminal_compact_start_can_be_enabled_by_flag_or_env(self):
        async def noop_loop(_args):
            return None

        with patch.object(self.cli, "_terminal_chat_loop", noop_loop):
            with patch("builtins.print") as output:
                self.cli.hello(SimpleNamespace(chat_id=-1, quiet=True))

        printed = "\n".join(str(call.args[0]) for call in output.call_args_list)
        self.assertIn("ChatDome terminal · model: base", printed)
        self.assertNotIn("____  _   _", printed)
        self.assertNotIn("session: local", printed)

        with patch.dict("os.environ", {"CHATDOME_COMPACT": "1"}):
            with patch.object(self.cli, "_terminal_chat_loop", noop_loop):
                with patch("builtins.print") as output:
                    self.cli.hello(SimpleNamespace(chat_id=-1))

        printed = "\n".join(str(call.args[0]) for call in output.call_args_list)
        self.assertIn("ChatDome terminal · model: base", printed)
        self.assertNotIn("____  _   _", printed)


    def test_terminal_chat_handles_help_and_clear_commands(self):
        class FakeAgent:
            def __init__(self):
                self.cleared = []
                self.stopped = False

            def clear_session(self, chat_id):
                self.cleared.append(chat_id)
                return True

            async def stop(self):
                self.stopped = True

        fake_agent = FakeAgent()
        runtime = self.cli._TerminalChatRuntime(fake_agent, -9)

        with patch.object(self.cli, "_create_terminal_chat_runtime", return_value=runtime):
            with patch("builtins.input", side_effect=["/help", "/clear", "/exit"]):
                with patch("builtins.print") as output:
                    self.cli.hello(SimpleNamespace(chat_id=-9))

        self.assertEqual(fake_agent.cleared, [-9])
        self.assertTrue(fake_agent.stopped)
        printed = "\n".join(str(call.args[0]) for call in output.call_args_list)
        self.assertIn("/audit [N]", printed)
        self.assertIn("ChatDome\n│ ✅ Session cleared.", printed)

    def test_terminal_audit_filters_command_events(self):
        events = [
            {"timestamp_iso": "2026-07-02T00:00:02Z", "event_type": "llm_profile_updated"},
            {
                "timestamp_iso": "2026-07-02T00:00:01Z",
                "event_type": "command_pending_approval",
                "risk_level": "high",
                "command": "systemctl restart sshd",
            },
        ]
        with patch("chatdome.agent.audit.CommandAuditTracker.get_recent_events", return_value=events):
            text = self.cli._format_terminal_audit_events(-1, 10)

        self.assertIn("command_pending_approval", text)
        self.assertIn("systemctl restart sshd", text)
        self.assertNotIn("llm_profile_updated", text)

    def test_terminal_audit_command_does_not_initialize_agent_runtime(self):
        events = [
            {
                "timestamp_iso": "2026-07-02T00:00:01Z",
                "event_type": "command_executed",
                "risk_level": "low",
                "command": "whoami",
            }
        ]
        with patch("chatdome.agent.audit.CommandAuditTracker.get_recent_events", return_value=events):
            with patch.object(self.cli, "_create_terminal_chat_runtime", side_effect=AssertionError("runtime initialized")):
                with patch("builtins.input", side_effect=["/audit 1", "/exit"]):
                    with patch("builtins.print") as output:
                        self.cli.hello(SimpleNamespace(chat_id=-1))

        printed = "\n".join(str(call.args[0]) for call in output.call_args_list)
        self.assertIn("command_executed", printed)
        self.assertIn("whoami", printed)

    def test_terminal_details_outputs_pending_approval(self):
        class FakeAgent:
            async def get_pending_approval_details(self, chat_id, approval_id=None, include_llm=True):
                self.request = (chat_id, approval_id, include_llm)
                return {
                    "ok": True,
                    "approval_id": "AP-1",
                    "command": "systemctl restart sshd",
                    "command_hash": "abcdef1234567890",
                    "reason": "restart ssh service",
                    "analysis": {
                        "risk_level": "HIGH",
                        "safety_status": "UNSAFE",
                        "mutation_detected": True,
                        "deletion_detected": False,
                        "impact_analysis": "Restarts SSH service.",
                        "command_breakdown": {
                            "tokens": [
                                {"token": "systemctl", "role": "command", "label": "命令", "meaning": "控制系统服务"},
                                {"token": "restart", "role": "subcommand", "label": "子命令", "meaning": "重启服务"},
                                {"token": "sshd", "role": "target_service", "label": "目标服务", "meaning": "将被操作的服务"},
                            ],
                            "warnings": ["会改变服务运行状态"],
                        },
                    },
                }

            async def stop(self):
                pass

        fake_agent = FakeAgent()
        runtime = self.cli._TerminalChatRuntime(fake_agent, -5)
        with patch.object(self.cli, "_create_terminal_chat_runtime", return_value=runtime):
            with patch("builtins.input", side_effect=["/details", "/exit"]):
                with patch("builtins.print") as output:
                    self.cli.hello(SimpleNamespace(chat_id=-5))

        self.assertEqual(fake_agent.request, (-5, None, True))
        printed = "\n".join(str(call.args[0]) for call in output.call_args_list)
        self.assertIn("ChatDome · details", printed)
        self.assertIn("Approval details", printed)
        self.assertIn("systemctl restart sshd", printed)
        self.assertIn("Risk: HIGH    Safety: UNSAFE", printed)
        self.assertIn("Flags: modifies system", printed)
        self.assertIn("\u547d\u4ee4\u89e3\u6790:", printed)
        self.assertIn("restart", printed)
        self.assertIn("\u76ee\u6807\u670d\u52a1", printed)
        self.assertNotIn("Command hash:", printed)
        self.assertNotIn("Mutation:", printed)
        self.assertNotIn("Deletion:", printed)
        self.assertIn("\nAllow operation? [y/n]", printed)
        self.assertNotIn("│ Allow operation? [y/n]", printed)
        self.assertNotIn("Approval ID:", printed)

    def test_terminal_pending_approval_accepts_yes_no_and_details_choice(self):
        compact = self.cli._format_terminal_pending_approval(
            {
                "approval_id": "AP-1",
                "risk_level": "HIGH",
                "command": "systemctl restart sshd",
                "command_hash": "abcdef1234567890",
                "reason": "Restart the SSH service to apply its configuration.",
            }
        )
        self.assertIn("Approval required", compact)
        self.assertIn(
            "ChatDome 请求执行一项操作：Restart the SSH service to apply its configuration.",
            compact,
        )
        self.assertNotIn("configuration.。", compact)
        self.assertIn("当前还不能确认具体影响，请先查看命令分析。", compact)
        self.assertIn("Allow operation? [y/n]  d=details", compact)
        self.assertNotIn("Approval ID", compact)
        self.assertNotIn("systemctl restart sshd", compact)
        self.assertNotIn("Purpose:", compact)

        fallback = self.cli._format_terminal_pending_approval({})
        self.assertIn(
            "ChatDome 请求执行一项命令。当前还不能确认具体影响，请先查看命令分析。",
            fallback,
        )
        with patch("builtins.print"):
            blocked_state = self.cli._print_terminal_agent_result(
                SimpleNamespace(
                    kind="pending_approval",
                    payload={"approval_id": "AP-2", "reason": "无说明"},
                )
            )
        self.assertEqual(blocked_state, self.cli.ChatSessionState.APPROVAL_REVIEW_REQUIRED.value)
        provider = SimpleNamespace(get=lambda: object())
        with patch.object(self.cli, "_resolve_terminal_confirm") as confirm:
            with patch("builtins.print"):
                blocked_choice = asyncio.run(
                    self.cli._handle_terminal_approval_choice(
                        provider,
                        "y",
                        approval_allowed=False,
                    )
                )
        confirm.assert_not_awaited()
        self.assertEqual(blocked_choice.state, self.cli.ChatSessionState.APPROVAL_REVIEW_REQUIRED.value)

        class FakeAgent:
            def __init__(self):
                self.messages = []
                self.detail_requests = []
                self.resume_calls = []

            async def handle_message(self, chat_id, message):
                self.messages.append((chat_id, message))
                return SimpleNamespace(
                    kind="pending_approval",
                    content="",
                    payload={
                        "approval_id": "AP-1",
                        "risk_level": "HIGH",
                        "command": "systemctl restart sshd",
                        "command_hash": "abcdef1234567890",
                        "reason": "Restart the SSH service.",
                    },
                )

            async def get_pending_approval_details(self, chat_id, approval_id=None, include_llm=True):
                self.detail_requests.append((chat_id, approval_id, include_llm))
                return {
                    "ok": True,
                    "approval_id": "AP-1",
                    "command": "systemctl restart sshd",
                    "command_hash": "abcdef1234567890",
                    "reason": "restart ssh service",
                    "analysis": {
                        "risk_level": "HIGH",
                        "safety_status": "UNSAFE",
                        "mutation_detected": True,
                        "deletion_detected": False,
                        "impact_analysis": "Restarts SSH service.",
                        "command_breakdown": {
                            "tokens": [
                                {"token": "systemctl", "role": "command", "label": "命令", "meaning": "控制系统服务"},
                                {"token": "restart", "role": "subcommand", "label": "子命令", "meaning": "重启服务"},
                                {"token": "sshd", "role": "target_service", "label": "目标服务", "meaning": "将被操作的服务"},
                            ],
                            "warnings": ["会改变服务运行状态"],
                        },
                    },
                }

            async def resume_session(self, chat_id, action, approval_id=None):
                self.resume_calls.append((chat_id, action, approval_id))
                return "", SimpleNamespace(kind="reply", content=f"{action.lower()} ok", payload={})

            async def stop(self):
                pass

        fake_agent = FakeAgent()
        runtime = self.cli._TerminalChatRuntime(fake_agent, -11)
        prompts = []
        values = iter(["task", "d", "y", "task", "n", "/exit"])

        def fake_input(prompt):
            prompts.append(prompt)
            return next(values)

        with patch.object(self.cli, "_create_terminal_chat_runtime", return_value=runtime):
            with patch("builtins.input", side_effect=fake_input):
                with patch("builtins.print") as output:
                    self.cli.hello(SimpleNamespace(chat_id=-11))

        self.assertEqual(fake_agent.messages, [(-11, "task"), (-11, "task")])
        self.assertEqual(fake_agent.detail_requests, [(-11, None, True)])
        self.assertEqual(fake_agent.resume_calls, [(-11, "APPROVE", None), (-11, "REJECT", None)])
        self.assertEqual(
            prompts,
            ["› ", "approve [y/n/d]> ", "approve [y/n]> ", "› ", "approve [y/n/d]> ", "› "],
        )
        printed = "\n".join(str(call.args[0]) for call in output.call_args_list)
        self.assertIn("ChatDome · approval", printed)
        self.assertIn("Allow operation? [y/n]  d=details", printed)
        self.assertIn("Approval details", printed)
        self.assertNotIn("│ Allow operation? [y/n]", printed)
        self.assertIn("approve ok", printed)
        self.assertIn("reject ok", printed)
        self.assertNotIn("Approval ID:", printed)

    def test_terminal_approval_text_uses_agent_classifier_and_keeps_state(self):
        class FakeSessionManager:
            def get_or_create(self, _chat_id):
                return SimpleNamespace(pending_approval=True)

        class FakeAgent:
            def __init__(self):
                self.calls = []
                self.session_manager = FakeSessionManager()

            async def handle_message(self, chat_id, message, *, user_id=None):
                self.calls.append((chat_id, user_id, message))
                return self_result.reply("The command may restart the service.")

        self_result = self.cli.AgentResult
        agent = FakeAgent()
        runtime = self.cli._TerminalChatRuntime(agent, -11)
        provider = self.cli._StaticTerminalRuntimeProvider(runtime)

        with patch.object(self.cli, "_print_chatdome_message"):
            result = asyncio.run(
                self.cli._handle_terminal_approval_choice(
                    provider,
                    "What is the risk?",
                )
            )

        self.assertEqual(agent.calls, [(-11, -11, "What is the risk?")])
        self.assertEqual(
            result.state,
            self.cli.ChatSessionState.APPROVAL_REQUIRED.value,
        )


    def test_terminal_details_full_expands_reason_and_impact_without_hash(self):
        class FakeAgent:
            async def get_pending_approval_details(self, chat_id, approval_id=None, include_llm=True):
                self.request = (chat_id, approval_id, include_llm)
                return {
                    "ok": True,
                    "approval_id": "AP-1",
                    "command": "rm -rf /tmp/chatdome-old",
                    "command_hash": "abcdef1234567890",
                    "reason": "clean old temporary files",
                    "analysis": {
                        "risk_level": "HIGH",
                        "safety_status": "UNSAFE",
                        "mutation_detected": True,
                        "deletion_detected": True,
                        "impact_analysis": "Removes old temporary files and may delete data if the path is wrong.",
                        "command_breakdown": {
                            "tokens": [
                                {"token": "rm", "role": "command", "label": "命令", "meaning": "删除文件或目录"},
                                {"token": "-rf", "role": "option", "label": "选项", "meaning": "递归并强制执行"},
                                {"token": "/tmp/chatdome-old", "role": "target_directory", "label": "目标目录", "meaning": "将被删除的目录"},
                            ],
                            "warnings": ["无 -i 标志，删除时不会提示确认"],
                        },
                    },
                }

            async def stop(self):
                pass

        fake_agent = FakeAgent()
        runtime = self.cli._TerminalChatRuntime(fake_agent, -12)
        with patch.object(self.cli, "_create_terminal_chat_runtime", return_value=runtime):
            with patch("builtins.input", side_effect=["/details full", "/exit"]):
                with patch("builtins.print") as output:
                    self.cli.hello(SimpleNamespace(chat_id=-12))

        self.assertEqual(fake_agent.request, (-12, None, True))
        printed = "\n".join(str(call.args[0]) for call in output.call_args_list)
        self.assertIn("Flags: modifies system, deletes files", printed)
        self.assertIn("Reason:", printed)
        self.assertIn("clean old temporary files", printed)
        self.assertIn("Removes old temporary files and may delete data if the path is wrong.", printed)
        self.assertIn("\u547d\u4ee4\u89e3\u6790:", printed)
        self.assertIn("/tmp/chatdome-old", printed)
        self.assertIn("\u65e0 -i \u6807\u5fd7", printed)
        self.assertNotIn("Command hash:", printed)


    def test_terminal_continue_uses_round_limit_resolution(self):
        class FakeAgent:
            def __init__(self):
                self.continued = []
                self.resume_calls = []

            async def resolve_round_limit(self, chat_id, action):
                self.continued.append((chat_id, action))
                return SimpleNamespace(kind="reply", content="continued", payload={})

            async def resume_session(self, chat_id, action, approval_id=None):
                self.resume_calls.append((chat_id, action, approval_id))
                return "", SimpleNamespace(kind="reply", content="approved", payload={})

            async def stop(self):
                pass

        fake_agent = FakeAgent()
        runtime = self.cli._TerminalChatRuntime(fake_agent, -6)
        with patch.object(self.cli, "_create_terminal_chat_runtime", return_value=runtime):
            with patch("builtins.input", side_effect=["/continue", "/confirm", "/exit"]):
                with patch("builtins.print"):
                    self.cli.hello(SimpleNamespace(chat_id=-6))

        self.assertEqual(fake_agent.continued, [(-6, "CONTINUE")])
        self.assertEqual(fake_agent.resume_calls, [(-6, "APPROVE", None)])

    def test_terminal_runs_deferred_message_after_approval_result_delivery(self):
        events = []
        agent_result = self.cli.AgentResult

        class FakeAgent:
            async def resume_session(self, chat_id, action, approval_id=None):
                events.append(("resume", chat_id, action, approval_id))
                return "", agent_result.reply(
                    "approved",
                    {"deferred_user_message": "next question"},
                )

            async def handle_message(self, chat_id, message, *, user_id=None):
                events.append(("message", chat_id, user_id, message))
                return agent_result.reply("next answer")

        runtime = self.cli._TerminalChatRuntime(FakeAgent(), -6)

        def record_output(text):
            events.append(("output", text))

        with patch.object(self.cli, "_print_chatdome_message", side_effect=record_output):
            asyncio.run(self.cli._dispatch_terminal_interaction(runtime, "/confirm", ()))

        approved_index = next(
            index
            for index, event in enumerate(events)
            if event[0] == "output" and "approved" in event[1]
        )
        deferred_index = events.index(("message", -6, -6, "next question"))
        next_answer_index = next(
            index
            for index, event in enumerate(events)
            if event[0] == "output" and "next answer" in event[1]
        )
        self.assertLess(approved_index, deferred_index)
        self.assertLess(deferred_index, next_answer_index)

    def test_terminal_deferred_approval_updates_controller_result_state(self):
        agent_result = self.cli.AgentResult

        class FakeAgent:
            async def resume_session(self, chat_id, action, approval_id=None):
                del chat_id, action, approval_id
                return "", agent_result.reply(
                    "approved",
                    {"deferred_user_message": "next question"},
                )

            async def handle_message(self, chat_id, message, *, user_id=None):
                del chat_id, message, user_id
                return agent_result.pending_approval(
                    {
                        "approval_id": "AP-2",
                        "reason": "Run the next command.",
                    }
                )

        runtime = self.cli._TerminalChatRuntime(FakeAgent(), -6)

        with patch.object(self.cli, "_print_chatdome_message"):
            result = asyncio.run(
                self.cli._dispatch_terminal_interaction(runtime, "/confirm", ())
            )

        self.assertEqual(
            result.state,
            self.cli.ChatSessionState.APPROVAL_REQUIRED.value,
        )

    def test_terminal_round_limit_accepts_yes_no_choice(self):
        class FakeSessionManager:
            def get_or_create(self, _chat_id):
                return SimpleNamespace(pending_round_limit=True, pending_approval=False)

        class FakeAgent:
            def __init__(self):
                self.messages = []
                self.resolutions = []
                self.session_manager = FakeSessionManager()

            async def handle_message(self, chat_id, message):
                self.messages.append((chat_id, message))
                return SimpleNamespace(
                    kind="round_limit",
                    content="",
                    payload={"rounds": 10, "window": 5},
                )

            async def resolve_round_limit(self, chat_id, action):
                self.resolutions.append((chat_id, action))
                return SimpleNamespace(kind="reply", content=f"resolved {action}", payload={})

            async def stop(self):
                pass

        fake_agent = FakeAgent()
        runtime = self.cli._TerminalChatRuntime(fake_agent, -10)
        with patch.object(self.cli, "_create_terminal_chat_runtime", return_value=runtime):
            with patch("builtins.input", side_effect=["task", "y", "task", "n", "/exit"]):
                with patch("builtins.print") as output:
                    self.cli.hello(SimpleNamespace(chat_id=-10))

        self.assertEqual(fake_agent.messages, [(-10, "task"), (-10, "task")])
        self.assertEqual(fake_agent.resolutions, [(-10, "CONTINUE"), (-10, "ABANDON")])
        printed = "\n".join(str(call.args[0]) for call in output.call_args_list)
        self.assertIn("Continue? [y/n]", printed)
        self.assertIn("resolved CONTINUE", printed)
        self.assertIn("resolved ABANDON", printed)

    def test_read_terminal_line_handles_ctrl_h_backspace(self):
        class FakeIn:
            def __init__(self):
                self.chars = iter("ab\x08c\n")

            def isatty(self):
                return True

            def fileno(self):
                return 0

            def read(self, _size):
                return next(self.chars)

        class FakeOut:
            def __init__(self):
                self.text = ""

            def isatty(self):
                return True

            def write(self, value):
                self.text += value

            def flush(self):
                pass

        fake_in = FakeIn()
        fake_out = FakeOut()
        fake_termios = SimpleNamespace(
            TCSADRAIN=0,
            tcgetattr=lambda _fd: ["old"],
            tcsetattr=lambda _fd, _when, _attrs: None,
        )
        fake_tty = SimpleNamespace(setraw=lambda _fd: None)
        modules = {"termios": fake_termios, "tty": fake_tty}
        with patch.dict(sys.modules, modules):
            with patch.object(sys, "stdin", fake_in):
                with patch.object(sys, "stdout", fake_out):
                    line = self.cli._read_terminal_line("you> ")

        self.assertEqual(line, "ac")
        self.assertIn("\b \b", fake_out.text)

    def test_terminal_command_completion_matches_model_commands(self):
        self.assertEqual(self.cli._terminal_command_matches("/l"), [])
        self.assertEqual(self.cli._terminal_command_matches("/list"), ["/model_list"])
        self.assertEqual(self.cli._terminal_command_matches("/m")[0], "/model")
        self.assertEqual(self.cli._terminal_command_matches("/model other"), [])
        self.assertIn("/cmd_echo", self.cli._terminal_command_names())

    def test_terminal_command_registry_completes_model_profiles(self):
        registry = self.cli._build_terminal_command_registry()

        self.assertIsNone(registry.resolve_name("/l"))
        self.assertEqual(registry.command_matches("/l"), [])
        self.assertEqual(registry.completions("/m")[0].text, "/model")
        self.assertEqual(registry.completions("/model ")[0].text, "base")

    def test_prompt_toolkit_completer_exposes_async_interface(self):
        from chatdome.terminal.prompt_toolkit_view import PromptToolkitCommandCompleter

        class FakeCompletion:
            def __init__(self, text, **_kwargs):
                self.text = text

        fake_completion_module = SimpleNamespace(Completion=FakeCompletion)
        fake_prompt_module = SimpleNamespace(completion=fake_completion_module)
        registry = self.cli._build_terminal_command_registry()
        completer = PromptToolkitCommandCompleter(registry)

        async def collect():
            document = SimpleNamespace(text_before_cursor="/m")
            with patch.dict(
                sys.modules,
                {
                    "prompt_toolkit": fake_prompt_module,
                    "prompt_toolkit.completion": fake_completion_module,
                },
            ):
                return [item.text async for item in completer.get_completions_async(document, None)]

        self.assertIn("/model", asyncio.run(collect()))

    def test_terminal_prompt_reflects_approval_and_continue_state(self):
        self.assertEqual(
            self.cli._terminal_prompt_for_state(self.cli.ChatSessionState.APPROVAL_REQUIRED),
            "approve [y/n/d]> ",
        )
        self.assertEqual(
            self.cli._terminal_prompt_for_state(self.cli.ChatSessionState.APPROVAL_DETAILS),
            "approve [y/n]> ",
        )
        self.assertEqual(
            self.cli._terminal_prompt_for_state(self.cli.ChatSessionState.APPROVAL_REVIEW_REQUIRED),
            "review [n/d]> ",
        )
        self.assertEqual(
            self.cli._terminal_prompt_for_state(self.cli.ChatSessionState.CONTINUATION_REQUIRED),
            "continue [y/n]> ",
        )

        class FakeSessionManager:
            def __init__(self, agent):
                self._agent = agent

            def get_or_create(self, _chat_id):
                return SimpleNamespace(
                    pending_round_limit=self._agent.pending_kind == "round_limit",
                    pending_approval=self._agent.pending_kind == "approval",
                )

        class FakeAgent:
            def __init__(self):
                self.messages = []
                self.resume_calls = []
                self.resolutions = []
                self.pending_kind = None
                self.session_manager = FakeSessionManager(self)

            async def handle_message(self, chat_id, message):
                self.messages.append((chat_id, message))
                if message == "needs approval":
                    self.pending_kind = "approval"
                    return SimpleNamespace(
                        kind="pending_approval",
                        content="",
                        payload={"approval_id": "AP-1", "reason": "Restart the SSH service."},
                    )
                self.pending_kind = "round_limit"
                return SimpleNamespace(kind="round_limit", content="", payload={"rounds": 10})

            async def resume_session(self, chat_id, action, approval_id=None):
                self.pending_kind = None
                self.resume_calls.append((chat_id, action, approval_id))
                return "", SimpleNamespace(kind="reply", content="rejected", payload={})

            async def resolve_round_limit(self, chat_id, action):
                self.pending_kind = None
                self.resolutions.append((chat_id, action))
                return SimpleNamespace(kind="reply", content="stopped", payload={})

            async def stop(self):
                pass

        fake_agent = FakeAgent()
        runtime = self.cli._TerminalChatRuntime(fake_agent, -13)
        prompts = []
        values = iter(["needs approval", "n", "needs continue", "n", "/exit"])

        def fake_input(prompt):
            prompts.append(prompt)
            return next(values)

        with patch.object(self.cli, "_create_terminal_chat_runtime", return_value=runtime):
            with patch("builtins.input", side_effect=fake_input):
                with patch("builtins.print"):
                    self.cli.hello(SimpleNamespace(chat_id=-13))

        self.assertEqual(prompts, ["› ", "approve [y/n/d]> ", "› ", "continue [y/n]> ", "› "])
        self.assertEqual(fake_agent.resume_calls, [(-13, "REJECT", None)])
        self.assertEqual(fake_agent.resolutions, [(-13, "ABANDON")])


    def test_terminal_prompt_can_be_overridden(self):
        with patch.dict("os.environ", {}, clear=True):
            self.assertEqual(self.cli._terminal_prompt(), "› ")
        with patch.dict("os.environ", {"CHATDOME_PROMPT": ""}):
            self.assertEqual(self.cli._terminal_prompt(), "")
        with patch.dict("os.environ", {"CHATDOME_PROMPT": "chat> "}):
            self.assertEqual(self.cli._terminal_prompt(), "chat> ")
            self.assertEqual(self.cli._terminal_prompt_for_state(self.cli.ChatSessionState.IDLE), "chat> ")

    def test_terminal_stop_cancels_running_background_message(self):
        async def run_case():
            started = asyncio.Event()
            cancelled = asyncio.Event()
            never_finish = asyncio.Event()
            busy_inputs = []
            controller_ref = {}

            async def message_handler(_text):
                started.set()
                try:
                    await never_finish.wait()
                except asyncio.CancelledError:
                    cancelled.set()
                    raise

            async def stop_request():
                return await controller_ref["controller"].cancel_active_message()

            async def busy_handler(text):
                busy_inputs.append(text)
                return self.cli.CommandResult(
                    state=self.cli.ChatSessionState.WORKING.value,
                )

            registry = self.cli._build_terminal_command_registry(
                stop_request_handler=stop_request,
            )
            self.assertIsNone(registry.parse("/cancel"))
            self.assertIsNone(registry.parse("/abort"))
            controller = self.cli.ChatSessionController(
                registry,
                message_handler=message_handler,
                busy_handler=busy_handler,
                background_messages=True,
            )
            controller_ref["controller"] = controller

            with patch("builtins.print") as output:
                self.assertTrue(await controller.handle_line("long task"))
                await asyncio.wait_for(started.wait(), timeout=1)
                self.assertEqual(controller.state, self.cli.ChatSessionState.WORKING)

                self.assertTrue(await controller.handle_line("second task"))
                self.assertTrue(await controller.handle_line("/clear"))
                self.assertEqual(busy_inputs, ["second task", "/clear"])

                self.assertTrue(await controller.handle_line("/stop"))
                await asyncio.wait_for(cancelled.wait(), timeout=1)

            self.assertEqual(controller.state, self.cli.ChatSessionState.IDLE)
            printed = "\n".join(str(call.args[0]) for call in output.call_args_list)
            self.assertIn("Task stopped.", printed)

        asyncio.run(run_case())

    def test_terminal_ctrl_c_cancels_running_background_message(self):
        class FakeView:
            def __init__(self):
                self.inputs = [KeyboardInterrupt(), "/exit"]
                self.messages = []
                self.line_breaks = 0

            async def read_line(self, _prompt):
                value = self.inputs.pop(0)
                if isinstance(value, BaseException):
                    raise value
                return value

            def write_message(self, text):
                self.messages.append(text)

            def write_line_break(self):
                self.line_breaks += 1

            def output_context(self):
                return nullcontext()

        async def run_case():
            started = asyncio.Event()
            cancelled = asyncio.Event()
            never_finish = asyncio.Event()

            async def message_handler(_text):
                started.set()
                try:
                    await never_finish.wait()
                except asyncio.CancelledError:
                    cancelled.set()
                    raise

            registry = self.cli._build_terminal_command_registry()
            adapter = self.cli._terminal_platform_adapter()
            controller = self.cli.ChatSessionController(
                registry,
                message_handler=message_handler,
                command_handler=lambda text: adapter.execute_terminal_input(registry, text),
                local_command_predicate=adapter.is_local_command,
                background_messages=True,
            )
            view = FakeView()

            self.assertTrue(await controller.handle_line("long task"))
            await asyncio.wait_for(started.wait(), timeout=1)

            app = self.cli.TerminalChatApp(view, controller)
            await app.run()

            await asyncio.wait_for(cancelled.wait(), timeout=1)
            self.assertEqual(controller.state, self.cli.ChatSessionState.IDLE)
            self.assertEqual(view.line_breaks, 1)
            self.assertEqual(view.messages, ["Task stopped."])

        asyncio.run(run_case())

    def test_terminal_local_exit_is_allowed_while_message_runs(self):
        async def run_case():
            started = asyncio.Event()
            cancelled = asyncio.Event()
            never_finish = asyncio.Event()

            async def message_handler(_text):
                started.set()
                try:
                    await never_finish.wait()
                except asyncio.CancelledError:
                    cancelled.set()
                    raise

            registry = self.cli._build_terminal_command_registry()
            adapter = self.cli._terminal_platform_adapter()
            controller = self.cli.ChatSessionController(
                registry,
                message_handler=message_handler,
                command_handler=lambda text: adapter.execute_terminal_input(registry, text),
                local_command_predicate=adapter.is_local_command,
                background_messages=True,
            )
            self.assertTrue(await controller.handle_line("long task"))
            await asyncio.wait_for(started.wait(), timeout=1)

            self.assertFalse(await controller.handle_line("/exit"))
            await controller.stop()

            await asyncio.wait_for(cancelled.wait(), timeout=1)
            self.assertEqual(controller.state, self.cli.ChatSessionState.IDLE)

        asyncio.run(run_case())
    def test_terminal_ctrl_c_exits_when_idle(self):
        class FakeView:
            def __init__(self):
                self.messages = []
                self.line_breaks = 0

            async def read_line(self, _prompt):
                raise KeyboardInterrupt()

            def write_message(self, text):
                self.messages.append(text)

            def write_line_break(self):
                self.line_breaks += 1

            def output_context(self):
                return nullcontext()

        async def run_case():
            registry = self.cli._build_terminal_command_registry()
            controller = self.cli.ChatSessionController(
                registry,
                message_handler=lambda _text: None,
            )
            view = FakeView()

            app = self.cli.TerminalChatApp(view, controller)
            await app.run()

            self.assertEqual(view.line_breaks, 1)
            self.assertEqual(view.messages, [])
            self.assertEqual(controller.state, self.cli.ChatSessionState.IDLE)

        asyncio.run(run_case())

    def test_terminal_retry_command_is_removed(self):
        class FakeAgent:
            def __init__(self):
                self.messages = []
                self.stopped = False

            async def handle_message(self, chat_id, message):
                self.messages.append((chat_id, message))
                raise RuntimeError("boom")

            async def stop(self):
                self.stopped = True

        fake_agent = FakeAgent()
        runtime = self.cli._TerminalChatRuntime(fake_agent, -8)

        with patch.object(self.cli, "_create_terminal_chat_runtime", return_value=runtime):
            with patch("builtins.input", side_effect=["fail", "/retry", "/exit"]):
                with patch("builtins.print") as output:
                    self.cli.hello(SimpleNamespace(chat_id=-8))

        self.assertEqual(fake_agent.messages, [(-8, "fail")])
        self.assertTrue(fake_agent.stopped)
        printed = "\n".join(str(call.args[0]) for call in output.call_args_list)
        self.assertIn("ChatDome · error", printed)
        self.assertIn("Request failed.", printed)
        self.assertIn("Unknown command.", printed)
        self.assertNotIn("Run: /retry", printed)

    def test_read_terminal_line_does_not_complete_removed_l_alias(self):
        class FakeIn:
            def __init__(self):
                self.chars = iter("/l\n")

            def isatty(self):
                return True

            def fileno(self):
                return 0

            def read(self, _size):
                return next(self.chars)

        class FakeOut:
            def __init__(self):
                self.text = ""

            def isatty(self):
                return True

            def write(self, value):
                self.text += value

            def flush(self):
                pass

        fake_in = FakeIn()
        fake_out = FakeOut()
        fake_termios = SimpleNamespace(
            TCSADRAIN=0,
            tcgetattr=lambda _fd: ["old"],
            tcsetattr=lambda _fd, _when, _attrs: None,
        )
        fake_tty = SimpleNamespace(setraw=lambda _fd: None)
        modules = {"termios": fake_termios, "tty": fake_tty}
        with patch.dict(sys.modules, modules):
            with patch.object(sys, "stdin", fake_in):
                with patch.object(sys, "stdout", fake_out):
                    line = self.cli._read_terminal_line("you> ")

        self.assertEqual(line, "/l")
        self.assertNotIn("/model_list", fake_out.text)

    def test_terminal_model_commands_list_and_switch(self):
        data = yaml.safe_load(self.config_path.read_text(encoding="utf-8"))
        data["chatdome"]["ai_profiles"]["other"] = {
            "provider": "openai",
            "api_mode": "openai_api",
            "base_url": "https://api.openai.com/v1",
            "model": "gpt-4o-mini",
            "api_key": "sk-other",
        }
        self.config_path.write_text(yaml.safe_dump(data, sort_keys=False), encoding="utf-8")

        class FakeManager:
            def __init__(self):
                self.active = "base"
                self.reloaded = []

            def get_active_profile_name(self):
                return self.active

            def list_profiles(self):
                return [
                    SimpleNamespace(
                        name="base",
                        provider="openai",
                        api_mode="openai_api",
                        model="gpt-4o",
                        base_url="https://api.openai.com/v1",
                        key_ref="configured fp=12345678",
                        status="ready",
                        active=self.active == "base",
                    ),
                    SimpleNamespace(
                        name="other",
                        provider="openai",
                        api_mode="openai_api",
                        model="gpt-4o-mini",
                        base_url="https://api.openai.com/v1",
                        key_ref="configured fp=87654321",
                        status="ready",
                        active=self.active == "other",
                    ),
                ]

            async def reload_profiles(self, profiles, active_profile):
                self.reloaded.append((profiles, active_profile))
                self.active = active_profile

        class FakeAgent:
            def __init__(self):
                self.llm_manager = FakeManager()

        fake_agent = FakeAgent()
        runtime = self.cli._TerminalChatRuntime(fake_agent, -7)

        with patch("builtins.print") as output:
            asyncio.run(self.cli._handle_terminal_command(runtime, "/model_list"))
            asyncio.run(self.cli._handle_terminal_command(runtime, "/model other"))
            asyncio.run(self.cli._handle_terminal_command(runtime, "/llm_list"))

        written = yaml.safe_load(self.config_path.read_text(encoding="utf-8"))
        self.assertEqual(written["chatdome"]["active_ai_profile"], "other")
        reload_payload = json.loads(self.reload_request_path.read_text(encoding="utf-8"))
        self.assertEqual(reload_payload["domains"], ["llm"])
        self.assertEqual(reload_payload["source"], "terminal:model:switched")
        self.assertEqual(fake_agent.llm_manager.reloaded[0][1], "other")
        printed = "\n".join(str(call.args[0]) for call in output.call_args_list)
        self.assertIn("Switch: /model <profile>", printed)
        self.assertIn("  /model other", printed)
        self.assertIn("model switched: other", printed)
        self.assertIn("Active: other", printed)

    def test_set_admin_ids_writes_telegram_config(self):
        with patch("builtins.print") as output:
            self.cli.set_admin_ids(SimpleNamespace(ids="1, 2"))
            output.assert_called_once_with(
                "admin_ids updated. Restart ChatDome for this change to take effect."
            )

        data = yaml.safe_load(self.config_path.read_text(encoding="utf-8"))
        self.assertEqual(data["chatdome"]["telegram"]["admin_ids"], [1, 2])
        self.assertIn(
            "# ChatDome Configuration",
            self.config_path.read_text(encoding="utf-8"),
        )

    def test_telegram_status_shows_allowed_and_admin_ids(self):
        with patch("builtins.print"):
            self.cli.set_allowed_ids(SimpleNamespace(ids="123"))

        with patch("builtins.print") as output:
            self.cli.telegram_status(SimpleNamespace())

        output.assert_any_call("- allowed ids: [123]")
        output.assert_any_call("- admin ids: (none)")

    def test_check_telegram_exits_with_token_setup_hint_on_401(self):
        url = "https://api.telegram.org/bottelegram-token/getMe"
        body = io.BytesIO(b'{"ok":false,"error_code":401,"description":"Unauthorized"}')
        response = urllib.request.addinfourl(body, {}, url, 401)
        response.msg = "Unauthorized"

        stderr = io.StringIO()
        with (
            patch.object(sys, "argv", [str(CLI_PATH), "check-telegram"]),
            patch.object(urllib.request.HTTPSHandler, "https_open", return_value=response),
            redirect_stderr(stderr),
            self.assertRaises(SystemExit) as exit_info,
        ):
            self.cli.main()

        self.assertEqual(exit_info.exception.code, 1)
        self.assertEqual(
            stderr.getvalue(),
            "❌ Telegram authentication failed (401) — re-enter your token in "
            "Telegram Configuration → Set Bot Token.\n",
        )
        self.assertTrue(body.closed)

    def test_check_telegram_displays_bot_identity_after_saving_token(self):
        token = "123:EXAMPLE_TOKEN"
        with patch("builtins.print"):
            self.cli.set_bot_token(SimpleNamespace(token=token))

        def respond(request):
            url = f"https://api.telegram.org/bot{token}/getMe"
            self.assertEqual(request.full_url, url)
            body = io.BytesIO(b'{"ok":true,"result":{"id":123,"username":"example_bot"}}')
            response = urllib.request.addinfourl(body, {}, url, 200)
            response.msg = "OK"
            return response

        with (
            patch.object(sys, "argv", [str(CLI_PATH), "check-telegram"]),
            patch.object(urllib.request.HTTPSHandler, "https_open", side_effect=respond),
            patch("builtins.print") as output,
        ):
            self.assertEqual(self.cli.main(), 0)

        output.assert_called_once_with("Telegram API OK: @example_bot id=123")

    def test_health_check_requires_matching_ready_process(self):
        self.pid_path.parent.mkdir(parents=True, exist_ok=True)
        self.pid_path.write_text("1234\n", encoding="utf-8")
        self.ready_path.write_text('{"pid": 1234}', encoding="utf-8")

        with patch.object(self.cli, "_process_running", return_value=True):
            self.cli.health_check(SimpleNamespace())

    def test_health_check_reports_component_states(self):
        self.pid_path.parent.mkdir(parents=True, exist_ok=True)
        self.pid_path.write_text("1234\n", encoding="utf-8")
        self.ready_path.write_text(
            json.dumps(
                {
                    "pid": 1234,
                    "components": {
                        "core": {"state": "ready", "detail": ""},
                        "sentinel": {"state": "ready", "detail": ""},
                        "llm": {"state": "not_configured", "detail": ""},
                        "telegram": {"state": "degraded", "detail": "API unavailable"},
                    },
                }
            ),
            encoding="utf-8",
        )

        with patch.object(self.cli, "_process_running", return_value=True):
            with patch("builtins.print") as output:
                self.cli.health_check(SimpleNamespace())

        rendered = "\n".join(str(call.args[0]) for call in output.call_args_list)
        self.assertIn("core: ready", rendered)
        self.assertIn("llm: not_configured", rendered)
        self.assertIn("telegram: degraded (API unavailable)", rendered)

    def test_terminal_runtime_requires_configured_model(self):
        data = yaml.safe_load(self.config_path.read_text(encoding="utf-8"))
        data["chatdome"]["active_ai_profile"] = ""
        data["chatdome"]["ai_profiles"] = {}
        self.config_path.write_text(yaml.safe_dump(data), encoding="utf-8")

        with self.assertRaisesRegex(SystemExit, "Model Configuration"):
            self.cli._create_terminal_chat_runtime(SimpleNamespace(chat_id=-1))

    def test_health_check_rejects_stale_ready_file(self):
        self.pid_path.parent.mkdir(parents=True, exist_ok=True)
        self.pid_path.write_text("1234\n", encoding="utf-8")
        self.ready_path.write_text('{"pid": 9999}', encoding="utf-8")

        with patch.object(self.cli, "_process_running", return_value=True):
            with self.assertRaises(SystemExit):
                self.cli.health_check(SimpleNamespace())


    def test_delete_profile_and_profile_info(self):
        args = SimpleNamespace(
            profile="second",
            model="gpt-4o-mini",
            base_url="https://api.openai.com/v1",
            api_key="sk-second",
            temperature=0.1,
            max_tokens=2000,
        )
        self.cli.set_openai(args)

        with patch("builtins.print") as output:
            self.cli.llm_profile_info(
                SimpleNamespace(profile="second", field="model")
            )
            output.assert_called_once_with("gpt-4o-mini")

        self.cli.delete_profile(SimpleNamespace(profile="second"))
        self.assertNotIn("second", self._load_profiles())




class ChatDomeCLIHelloTests(unittest.TestCase):
    def test_hello_starts_terminal_chat_and_exits(self):
        result = subprocess.run(
            [sys.executable, str(CLI_PATH), "hello"],
            text=True,
            input="/exit\n",
            capture_output=True,
            check=False,
            encoding="utf-8",
            env={**os.environ, "PYTHONIOENCODING": "utf-8"},
        )

        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertNotIn("CHATDOME", result.stdout)
        self.assertIn("____  _   _", result.stdout)
        self.assertIn("|_____|", result.stdout)
        self.assertLessEqual(max(len(line) for line in result.stdout.splitlines()), 72)


if __name__ == "__main__":
    unittest.main()
