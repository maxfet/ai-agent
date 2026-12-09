"""secrets_loader.py — Docker secrets support for ai-agent process credentials.

Prepared for issue #579 (Docker secrets migration, Fase 1 pattern #474/#477/
#478). This module is OFF by default: with ``AI_AGENT_SECRETS_MODE`` unset or
explicitly set to ``"file"`` (the default), every function here preserves the
legacy behaviour (plaintext values coming from the GlusterFS-mounted
``/app/.env``, loaded by ``python-dotenv`` in ``__main__.py``) completely
unchanged. Setting it to ``"docker"`` switches to reading the real Docker
secret files instead. Any other value raises ``InvalidSecretsModeError``
immediately — it is never silently treated as a no-op or as ``"file"``.

Scope — ai-agent **process** credentials only:

- ``OPENAI_API_KEY``, ``GRAFANA_CLOUD_LOGS_TOKEN``, ``SMTP_PASSWORD``: used
  today, always required for the baseline agent loop (LLM + Loki + summary
  email).
- ``AI_AGENT_PATHB_ITOP_AUTH_TOKEN`` / ``AI_AGENT_PATHB_ITOP_READ_AUTH_TOKEN``:
  Path B iTop write/read tokens (#690/#577 Incremento 3). Not required at
  startup — only consulted on demand by ``incident_adapter``/``incident_replay``
  when Path B apply/replay is actually attempted, so a site that never enables
  Path B apply never needs these secrets provisioned.

Out of scope: the Cloudflare tunnel token belongs to the separate
``cloudflared`` sidecar container/service boundary, not to the
``swarm-ai-agent`` Python process. It is mounted directly into that service
as ``/run/secrets/cloudflare_tunnel_token`` and consumed by cloudflared's
native ``--token-file`` option, so it is not read anywhere in this module.
The now-removed ``GITEA_TOKEN``/``GITEA_BASE_URL``/``GITEA_REPO`` (#695) must
never be re-added here: the ai-agent runtime has no Gitea dependency anymore.

Fail-closed contract: once secrets mode is enabled, a missing Docker secret
file raises ``MissingSecretError`` — there is intentionally no fallback to
reading the same variable from ``os.environ``/``.env``. Two sources of truth
for the same credential is exactly the drift this migration removes. This
also means a same-named value left over in the environment/``.env`` (stale
plaintext, shell export, etc.) never takes precedence over, nor substitutes
for, the Docker secret file: in ``docker`` mode the secret file is the only
source consulted, even when it is missing or its content differs from the
environment value.

``AI_AGENT_SECRETS_MODE`` only accepts ``"file"`` (default) or ``"docker"``.
Any other value raises ``InvalidSecretsModeError`` immediately — an unknown
value is never silently treated as ``"file"``.
"""

from __future__ import annotations

import os
from pathlib import Path

DEFAULT_SECRETS_ROOT = "/run/secrets"

# var name -> Docker secret file name (matches the `_v1` suffixed external
# secret convention used by #477/#478, without the version suffix in the
# in-container target name).
SECRET_ENV_VARS: dict[str, str] = {
    "OPENAI_API_KEY": "openai_api_key",
    "GRAFANA_CLOUD_LOGS_TOKEN": "grafana_cloud_logs_token",
    "SMTP_PASSWORD": "smtp_password",
    "AI_AGENT_PATHB_ITOP_AUTH_TOKEN": "pathb_itop_auth_token",
    "AI_AGENT_PATHB_ITOP_READ_AUTH_TOKEN": "pathb_itop_read_auth_token",
}

# Required at process startup, regardless of Path B being enabled.
BASELINE_REQUIRED_VARS: tuple[str, ...] = (
    "OPENAI_API_KEY",
    "GRAFANA_CLOUD_LOGS_TOKEN",
    "SMTP_PASSWORD",
)


class MissingSecretError(RuntimeError):
    """A required Docker secret is not mounted. No .env fallback is attempted."""


class InvalidSecretsModeError(RuntimeError):
    """AI_AGENT_SECRETS_MODE is set to a value other than 'file' or 'docker'."""


VALID_SECRETS_MODES = ("file", "docker")


def secrets_mode_enabled(environ: dict[str, str] | None = None) -> bool:
    env = os.environ if environ is None else environ
    raw = env.get("AI_AGENT_SECRETS_MODE", "file").strip().lower()
    if raw not in VALID_SECRETS_MODES:
        raise InvalidSecretsModeError(
            f"AI_AGENT_SECRETS_MODE={raw!r} non valido: valori ammessi {VALID_SECRETS_MODES!r}"
        )
    return raw == "docker"


def require_secret(
    var_name: str,
    *,
    secret_file: str | None = None,
    secrets_root: str | os.PathLike = DEFAULT_SECRETS_ROOT,
) -> str:
    """Read one Docker secret file. Raises ``MissingSecretError`` if absent or empty.

    Never reads ``os.environ`` as a fallback — callers that want the legacy
    plaintext behaviour should simply not call this function.
    """
    name = secret_file or SECRET_ENV_VARS.get(var_name)
    if not name:
        raise MissingSecretError(
            f"{var_name} non e' una variabile registrata in SECRET_ENV_VARS"
        )
    path = Path(secrets_root) / name
    if not path.is_file():
        raise MissingSecretError(
            f"Docker secret mancante per {var_name}: {path} "
            "(nessun fallback automatico a .env in modalita' secrets)"
        )
    value = path.read_text(encoding="utf-8").strip()
    if not value:
        raise MissingSecretError(f"Docker secret vuoto per {var_name}: {path}")
    return value


def load_required_secrets(
    var_names: list[str] | None = None,
    *,
    environ: dict[str, str] | None = None,
    secrets_root: str | os.PathLike = DEFAULT_SECRETS_ROOT,
) -> list[str]:
    """Overwrite ``environ[var]`` for each name in ``var_names`` from its secret file.

    No-op (returns ``[]``) unless ``AI_AGENT_SECRETS_MODE=docker``, keeping the
    current `.env`-only production deployment behaviourally identical until a
    Human explicitly provisions Docker secrets and flips the mode. When
    enabled, a missing secret for any requested var raises immediately
    (fail-closed, intentionally not caught here) — callers that need a
    graceful "not configured yet" outcome (e.g. optional Path B tokens) must
    call ``require_secret`` directly and handle ``MissingSecretError``
    themselves, as ``incident_adapter.build_pathb_itop_client_from_env`` does.
    """
    env = os.environ if environ is None else environ
    if not secrets_mode_enabled(env):
        return []

    names = list(BASELINE_REQUIRED_VARS) if var_names is None else var_names
    loaded: list[str] = []
    for name in names:
        value = require_secret(name, secrets_root=secrets_root)
        env[name] = value
        loaded.append(name)
    return loaded


def resolve_optional_credential(
    var_name: str,
    *,
    environ: dict[str, str] | None = None,
    secrets_root: str | os.PathLike = DEFAULT_SECRETS_ROOT,
) -> str:
    """Resolve one optional credential (e.g. a Path B token) per the active mode.

    - ``docker`` mode: the value comes **only** from the Docker secret file.
      A same-named value left in ``environ`` (stale ``.env``, shell export)
      is never consulted — if the secret file is missing, empty, or simply
      holds a different value than ``environ``, the secret file still wins:
      this returns ``""`` (never the environ value) so callers can treat it
      exactly like "credential not configured".
    - ``file`` mode (default): the value comes only from ``environ``,
      unchanged legacy behaviour.

    Raises ``InvalidSecretsModeError`` (via ``secrets_mode_enabled``) if
    ``AI_AGENT_SECRETS_MODE`` holds an unknown value — never silently treated
    as ``file`` mode.
    """
    env = os.environ if environ is None else environ
    if secrets_mode_enabled(env):
        try:
            return require_secret(var_name, secrets_root=secrets_root)
        except MissingSecretError:
            return ""
    return (env.get(var_name) or "").strip()
