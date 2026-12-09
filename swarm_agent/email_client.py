"""
email_client.py — Summary email per run investigate (issue #46).

Inviata dopo ogni run che processa almeno un cluster di tipo investigate.
Usa smtplib stdlib con STARTTLS Gmail (SMTP_HOST=smtp.gmail.com, SMTP_PORT=587).
DRY_RUN guard: logga il body senza inviare se DRY_RUN=true.
"""

from __future__ import annotations

import logging
import os
import smtplib
from dataclasses import dataclass, field
from datetime import datetime, timezone
from email.message import EmailMessage

logger = logging.getLogger(__name__)

# ---------------------------------------------------------------------------
# Config da env
# ---------------------------------------------------------------------------

_DRY_RUN = os.environ.get("DRY_RUN", "true").lower() in ("1", "true", "yes")

_SMTP_HOST = os.environ.get("SMTP_HOST", "smtp.gmail.com")
_SMTP_PORT = int(os.environ.get("SMTP_PORT", "587"))
_SMTP_USER = os.environ.get("SMTP_USER", "")
_SMTP_PASSWORD = os.environ.get("SMTP_PASSWORD", "")
_SMTP_FROM = os.environ.get("SMTP_FROM", _SMTP_USER)
_SMTP_TO = os.environ.get("SMTP_TO", "")

_GITEA_BASE_URL = os.environ.get("GITEA_BASE_URL", "http://192.168.3.4:3000")
_GITEA_REPO = os.environ.get("GITEA_REPO", "massimo/swarm-infra")


# ---------------------------------------------------------------------------
# Dataclass risultato per cluster investigate
# ---------------------------------------------------------------------------


@dataclass
class InvestigateResult:
    origin_host: str
    noise_class: str
    event_count: int
    verdict: str                   # "anomaly" | "incident" | "normal_operation" | "log_only"
    root_cause: str = ""
    issue_number: int | None = None   # popolato se verdict apre una issue
    normal_op_pattern: str = ""       # popolato se verdict == "normal_operation"
    silence_ids: list[str] = field(default_factory=list)


# ---------------------------------------------------------------------------
# Funzione pubblica
# ---------------------------------------------------------------------------


def send_run_summary(results: list[InvestigateResult]) -> None:
    """Invia mail di riepilogo per i cluster investigate processati nel run.

    Non solleva eccezioni: gli errori vengono loggati come warning.
    Se results è vuoto, non invia nulla.
    """
    if not results:
        return

    subject, body = _build_message(results)

    if _DRY_RUN:
        logger.info(
            "[DRY_RUN] email_client: invierebbe a %s\nSubject: %s\n%s",
            _SMTP_TO,
            subject,
            body,
        )
        return

    if not _SMTP_USER or not _SMTP_PASSWORD or not _SMTP_TO:
        logger.warning(
            "email_client: SMTP_USER/SMTP_PASSWORD/SMTP_TO non configurati — skip invio"
        )
        return

    _send(subject, body)


# ---------------------------------------------------------------------------
# Internals
# ---------------------------------------------------------------------------


def _build_message(results: list[InvestigateResult]) -> tuple[str, str]:
    now = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
    total = len(results)
    issues = [r for r in results if r.verdict in {"anomaly", "incident", "open_issue"}]
    normal = [r for r in results if r.verdict == "normal_operation"]
    log_only = [r for r in results if r.verdict == "log_only"]
    pipeline = [r for r in results if r.verdict not in {"normal_operation", "log_only", "anomaly", "incident", "open_issue"}]

    subject = f"[swarm-ai-agent] Riepilogo investigate {now} — {total} cluster"

    lines: list[str] = [
        f"Run completato: {now}",
        f"Cluster investigate processati: {total}",
        "",
    ]

    if issues:
        lines.append(f"=== Issue aperte in Gitea ({len(issues)}) ===")
        for r in issues:
            issue_ref = f"#{r.issue_number}" if r.issue_number is not None else "#n/a"
            lines.append(
                f"  • {issue_ref} [{r.origin_host}] {r.verdict} — {r.root_cause}"
            )
            if r.issue_number is not None:
                url = f"{_GITEA_BASE_URL}/{_GITEA_REPO}/issues/{r.issue_number}"
                lines.append(f"    {url}")
        lines.append("")

    if pipeline:
        lines.append(f"=== Esiti classificazione / Incident ({len(pipeline)}) ===")
        for r in pipeline:
            lines.append(f"  • [{r.origin_host}] {r.verdict} — {r.root_cause}")
        lines.append("")

    if normal:
        lines.append(f"=== Normal operation confermati ({len(normal)}) ===")
        for r in normal:
            silence_info = ""
            if r.silence_ids:
                silence_info = f" | silence: {', '.join(r.silence_ids)}"
            lines.append(
                f"  • [{r.origin_host}] {r.normal_op_pattern or r.root_cause}{silence_info}"
            )
        lines.append("")

    if log_only:
        lines.append(f"=== Log only ({len(log_only)}) ===")
        for r in log_only:
            lines.append(
                f"  • [{r.origin_host}] {r.noise_class} — {r.event_count} eventi — {r.root_cause}"
            )
        lines.append("")

    lines += [
        "---",
        "swarm-ai-agent @ ubntraspberrypi",
    ]

    return subject, "\n".join(lines)


def _send(subject: str, body: str) -> None:
    msg = EmailMessage()
    msg["Subject"] = subject
    msg["From"] = _SMTP_FROM
    msg["To"] = _SMTP_TO
    msg.set_content(body)

    try:
        with smtplib.SMTP(_SMTP_HOST, _SMTP_PORT, timeout=15) as smtp:
            smtp.ehlo()
            smtp.starttls()
            smtp.ehlo()
            smtp.login(_SMTP_USER, _SMTP_PASSWORD)
            smtp.send_message(msg)
        logger.info("email_client: mail inviata a %s (subject: %s)", _SMTP_TO, subject)
    except Exception:
        logger.warning("email_client: errore invio mail", exc_info=True)
