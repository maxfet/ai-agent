#!/usr/bin/env python3
"""Tests for secrets_loader.py (#579 — Docker secrets prep, no live calls).

Run as part of the offline ai-agent suite:
    python3 -m unittest discover -s stacks/ai-agent -p "test_*.py"
"""

from __future__ import annotations

import os
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, os.path.join(os.path.dirname(__file__)))

from swarm_agent import secrets_loader
from swarm_agent.incident_adapter import build_pathb_itop_client_from_env
from swarm_agent.incident_replay import _build_pathb_read_client_from_env


class TestSecretsModeToggle(unittest.TestCase):
    def test_disabled_by_default(self) -> None:
        self.assertFalse(secrets_loader.secrets_mode_enabled({}))
        self.assertFalse(secrets_loader.secrets_mode_enabled({"AI_AGENT_SECRETS_MODE": "file"}))

    def test_enabled_only_with_docker_value(self) -> None:
        self.assertTrue(secrets_loader.secrets_mode_enabled({"AI_AGENT_SECRETS_MODE": "docker"}))
        self.assertTrue(secrets_loader.secrets_mode_enabled({"AI_AGENT_SECRETS_MODE": "DOCKER"}))

    def test_unknown_mode_value_raises_instead_of_falling_back_to_file(self) -> None:
        for bogus in ("dockerish", "yes", "true", "docke", " "):
            with self.assertRaises(secrets_loader.InvalidSecretsModeError):
                secrets_loader.secrets_mode_enabled({"AI_AGENT_SECRETS_MODE": bogus})

    def test_unknown_mode_value_rejected_by_load_required_secrets(self) -> None:
        with self.assertRaises(secrets_loader.InvalidSecretsModeError):
            secrets_loader.load_required_secrets(environ={"AI_AGENT_SECRETS_MODE": "bogus"})

    def test_unknown_mode_value_rejected_by_resolve_optional_credential(self) -> None:
        with self.assertRaises(secrets_loader.InvalidSecretsModeError):
            secrets_loader.resolve_optional_credential(
                "AI_AGENT_PATHB_ITOP_AUTH_TOKEN",
                environ={"AI_AGENT_SECRETS_MODE": "bogus"},
            )


class TestRequireSecret(unittest.TestCase):
    def test_secret_reading_strips_whitespace(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "openai_api_key"
            path.write_text("sk-test-value\n", encoding="utf-8")
            value = secrets_loader.require_secret("OPENAI_API_KEY", secrets_root=tmp)
            self.assertEqual(value, "sk-test-value")

    def test_missing_file_raises(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            with self.assertRaises(secrets_loader.MissingSecretError):
                secrets_loader.require_secret("OPENAI_API_KEY", secrets_root=tmp)

    def test_empty_file_raises(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "openai_api_key"
            path.write_text("   \n", encoding="utf-8")
            with self.assertRaises(secrets_loader.MissingSecretError):
                secrets_loader.require_secret("OPENAI_API_KEY", secrets_root=tmp)

    def test_unknown_var_raises(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            with self.assertRaises(secrets_loader.MissingSecretError):
                secrets_loader.require_secret("NOT_A_REGISTERED_VAR", secrets_root=tmp)


class TestNoFallbackToEnv(unittest.TestCase):
    """Once secrets mode is on, a missing secret file must never silently
    fall back to a value already present in os.environ/.env."""

    def test_load_required_secrets_is_noop_in_file_mode(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            env = {"AI_AGENT_SECRETS_MODE": "file", "OPENAI_API_KEY": "from-dotenv"}
            loaded = secrets_loader.load_required_secrets(environ=env, secrets_root=tmp)
            self.assertEqual(loaded, [])
            self.assertEqual(env["OPENAI_API_KEY"], "from-dotenv")

    def test_docker_mode_raises_despite_env_value_present(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            # Secret file deliberately absent, but the (stale) plaintext value
            # is still present in the environ dict — must NOT be used.
            env = {"AI_AGENT_SECRETS_MODE": "docker", "OPENAI_API_KEY": "stale-dotenv-value"}
            with self.assertRaises(secrets_loader.MissingSecretError):
                secrets_loader.load_required_secrets(environ=env, secrets_root=tmp)
            # The stale value must not have been "accepted" as a fallback.
            self.assertEqual(env["OPENAI_API_KEY"], "stale-dotenv-value")

    def test_docker_mode_overwrites_env_from_secret_file(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            for name in ("openai_api_key", "grafana_cloud_logs_token", "smtp_password"):
                (Path(tmp) / name).write_text(f"real-{name}", encoding="utf-8")
            env = {
                "AI_AGENT_SECRETS_MODE": "docker",
                "OPENAI_API_KEY": "stale-dotenv-value",
            }
            loaded = secrets_loader.load_required_secrets(environ=env, secrets_root=tmp)
            self.assertEqual(sorted(loaded), sorted(secrets_loader.BASELINE_REQUIRED_VARS))
            self.assertEqual(env["OPENAI_API_KEY"], "real-openai_api_key")
            self.assertEqual(env["GRAFANA_CLOUD_LOGS_TOKEN"], "real-grafana_cloud_logs_token")
            self.assertEqual(env["SMTP_PASSWORD"], "real-smtp_password")


class TestResolveOptionalCredentialPrecedence(unittest.TestCase):
    """Path B tokens: in docker mode the secret file is the ONLY source —
    a same-named env/.env value never takes precedence nor acts as a
    fallback, whether the secret is simply absent or holds a different
    value than the environment."""

    def test_docker_mode_uses_secret_even_though_env_has_a_value(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            (Path(tmp) / "pathb_itop_auth_token").write_text("from-secret-file", encoding="utf-8")
            env = {
                "AI_AGENT_SECRETS_MODE": "docker",
                "AI_AGENT_PATHB_ITOP_AUTH_TOKEN": "stale-env-value",
            }
            value = secrets_loader.resolve_optional_credential(
                "AI_AGENT_PATHB_ITOP_AUTH_TOKEN", environ=env, secrets_root=tmp
            )
            self.assertEqual(value, "from-secret-file")

    def test_docker_mode_returns_empty_when_secret_absent_despite_env_value(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            # Secret file deliberately NOT created in this empty tmp dir.
            env = {
                "AI_AGENT_SECRETS_MODE": "docker",
                "AI_AGENT_PATHB_ITOP_AUTH_TOKEN": "stale-env-value",
            }
            value = secrets_loader.resolve_optional_credential(
                "AI_AGENT_PATHB_ITOP_AUTH_TOKEN", environ=env, secrets_root=tmp
            )
            self.assertEqual(value, "")

    def test_docker_mode_returns_empty_when_secret_differs_and_is_unreadable_name(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            # A secret file exists for a different var only; the requested
            # one stays absent -> must not fall back to the env value.
            (Path(tmp) / "openai_api_key").write_text("unrelated", encoding="utf-8")
            env = {
                "AI_AGENT_SECRETS_MODE": "docker",
                "AI_AGENT_PATHB_ITOP_READ_AUTH_TOKEN": "stale-env-value",
            }
            value = secrets_loader.resolve_optional_credential(
                "AI_AGENT_PATHB_ITOP_READ_AUTH_TOKEN", environ=env, secrets_root=tmp
            )
            self.assertEqual(value, "")

    def test_file_mode_uses_env_value_unchanged(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            env = {
                "AI_AGENT_SECRETS_MODE": "file",
                "AI_AGENT_PATHB_ITOP_AUTH_TOKEN": "legacy-env-value",
            }
            value = secrets_loader.resolve_optional_credential(
                "AI_AGENT_PATHB_ITOP_AUTH_TOKEN", environ=env, secrets_root=tmp
            )
            self.assertEqual(value, "legacy-env-value")


class TestNoGiteaTokenStartup(unittest.TestCase):
    """Regression tied to #695: ai-agent has no Gitea dependency anymore."""

    def test_no_gitea_name_in_secret_registry(self) -> None:
        for name in list(secrets_loader.SECRET_ENV_VARS) + list(secrets_loader.BASELINE_REQUIRED_VARS):
            self.assertNotIn("GITEA", name.upper())

    def test_no_gitea_value_in_secret_registry(self) -> None:
        for value in secrets_loader.SECRET_ENV_VARS.values():
            self.assertNotIn("GITEA", value.upper())


class TestMissingPathBCredential(unittest.TestCase):
    """Path B tokens stay optional: a missing secret must degrade to the
    existing descriptive string, never raise and never crash the agent."""

    def test_apply_client_missing_secret_file_returns_reason_string(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            env = {
                "AI_AGENT_SECRETS_MODE": "docker",
                "AI_AGENT_ITOP_BASE_URL": "https://itop.example.test",
            }
            # No AI_AGENT_PATHB_ITOP_AUTH_TOKEN in env, no secret file present.
            result = build_pathb_itop_client_from_env(env)
            self.assertIsInstance(result, str)
            self.assertIn("missing dedicated AI_AGENT_PATHB_ITOP_AUTH_TOKEN", result)

    def test_read_client_missing_secret_file_returns_reason_string(self) -> None:
        env = {
            "AI_AGENT_SECRETS_MODE": "docker",
            "AI_AGENT_ITOP_BASE_URL": "https://itop.example.test",
        }
        result = _build_pathb_read_client_from_env(env)
        self.assertIsInstance(result, str)
        self.assertIn("missing dedicated AI_AGENT_PATHB_ITOP_READ_AUTH_TOKEN", result)

    def test_apply_client_file_mode_unaffected(self) -> None:
        # Default (file) mode: behavior identical to before this PR — no
        # secrets_loader involvement at all.
        env = {"AI_AGENT_ITOP_BASE_URL": "https://itop.example.test"}
        result = build_pathb_itop_client_from_env(env)
        self.assertEqual(result, "missing dedicated AI_AGENT_PATHB_ITOP_AUTH_TOKEN")


if __name__ == "__main__":
    unittest.main()
