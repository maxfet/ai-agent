"""Runtime configuration checks for swarm-ai-agent."""

from __future__ import annotations

import os
from dataclasses import dataclass


REQUIRED_ENV_KEYS: tuple[str, ...] = (
    "OPENAI_API_KEY",
    "GRAFANA_CLOUD_LOGS_TOKEN",
    "GRAFANA_CLOUD_LOKI_URL",
    "GRAFANA_CLOUD_LOKI_USER",
    "SMTP_HOST",
    "SMTP_PORT",
    "SMTP_USER",
    "SMTP_PASSWORD",
    "SMTP_TO",
    "DRY_RUN",
    "LOG_LEVEL",
    "WEBHOOK_PORT",
    "CRON_HOUR",
    "CRON_MINUTE",
    "SWARM_MANAGER_HOST",
    "SWARM_WORKER2_HOST",
    "QNAP_HOST",
    "QNAP_PORT",
    "UBIQUITI_HOST",
    "UBIQUITI_PORT",
    "ALERTMANAGER_URL",
    "SSH_KEY_PATH",
    "SSH_KNOWN_HOSTS",
)


@dataclass(frozen=True)
class ConfigStatus:
    ready: bool
    missing: list[str]


def validate_environment(environ: dict[str, str] | None = None) -> ConfigStatus:
    """Validate required runtime variables without exposing secret values."""
    env = os.environ if environ is None else environ
    missing = [key for key in REQUIRED_ENV_KEYS if not str(env.get(key, "")).strip()]
    return ConfigStatus(ready=not missing, missing=missing)
