"""
__main__.py — Entry point swarm-ai-agent.

Avvia due trigger concorrenti:
  1. Webhook receiver (aiohttp) su WEBHOOK_PORT (default 8765)
     Riceve alert da Grafana (locale 192.168.3.3 o futuro relay Cloud).
      Processa solo le noise_class urgenti configurate.
    2. APScheduler cron giornaliero (default 07:00 ora locale host)
     Query Loki per eventi classificati nelle ultime 24h.

Entrambi i trigger convergono su sift.ingest() → orchestrator.run().
DRY_RUN=true (default) — pipeline completa, effetti esterni in dry-run.
"""

from __future__ import annotations

import asyncio
import logging
import os
import time
import json
from datetime import datetime
from types import SimpleNamespace

try:
    from dotenv import load_dotenv
except ModuleNotFoundError:
    def load_dotenv(*_args: object, **_kwargs: object) -> bool:
        return False

# MUST be before local imports — popola os.environ prima che i moduli locali
# eseguano os.environ.get() a livello di modulo (es. loki_client._LOKI_TOKEN,
# alertmanager_client._DRY_RUN).
load_dotenv("/app/.env")

# Docker secrets prep (#579, non ancora abilitato in produzione): se
# AI_AGENT_SECRETS_MODE=docker, sovrascrive le credenziali baseline da
# /run/secrets/<name>, fail-closed se un secret manca. No-op altrimenti —
# comportamento .env legacy invariato finche' nessun secret Docker reale
# viene provisionato da un operatore Human.
from .secrets_loader import load_required_secrets  # noqa: E402

load_required_secrets()

try:
    from aiohttp import web
except ModuleNotFoundError:
    class _WebCompat:
        Request = object
        Response = SimpleNamespace

        @staticmethod
        def json_response(data: dict, status: int = 200) -> SimpleNamespace:
            return SimpleNamespace(text=json.dumps(data), status=status)

    web = _WebCompat()

try:
    from apscheduler.schedulers.asyncio import AsyncIOScheduler
except ModuleNotFoundError:
    AsyncIOScheduler = None

from . import orchestrator, sift
from .config_check import validate_environment
from .health import run_all_checks
from .loki_client import query_classified_events, query_context_events

# ---------------------------------------------------------------------------
# Config bootstrap — .env montato da GlusterFS
# ---------------------------------------------------------------------------

LOG_LEVEL = os.environ.get("LOG_LEVEL", "INFO")
WEBHOOK_PORT = int(os.environ.get("WEBHOOK_PORT", "8765"))
CRON_HOUR = int(os.environ.get("CRON_HOUR", "7"))
CRON_MINUTE = int(os.environ.get("CRON_MINUTE", "0"))
DRY_RUN = os.environ.get("DRY_RUN", "true").lower() == "true"
WEBHOOK_CONTEXT_WINDOW_MINUTES = int(os.environ.get("WEBHOOK_CONTEXT_WINDOW_MINUTES", "60"))
WEBHOOK_CONTEXT_LIMIT = int(os.environ.get("WEBHOOK_CONTEXT_LIMIT", "50"))
WEBHOOK_DEDUP_TTL_SECONDS = int(os.environ.get("WEBHOOK_DEDUP_TTL_SECONDS", "300"))
LOCAL_TZ = datetime.now().astimezone().tzinfo
WEBHOOK_ALLOWED_NOISE_CLASSES = {
    item.strip()
    for item in os.environ.get(
        "WEBHOOK_ALLOWED_NOISE_CLASSES",
        "critical_kernel,auth_failure,hw_warning",
    ).split(",")
    if item.strip()
}

logging.basicConfig(
    level=getattr(logging, LOG_LEVEL, logging.INFO),
    format="%(asctime)s %(levelname)s %(name)s %(message)s",
)
logger = logging.getLogger("swarm_agent")

# ---------------------------------------------------------------------------
# Mapping alertname → noise_class (Grafana unified alerting)
# ---------------------------------------------------------------------------

_ALERTNAME_TO_NOISE_CLASS: dict[str, str] = {
    "critical-kernel-any": "critical_kernel",
    "auth-failure-burst": "auth_failure",
    "investigate-sustained": "investigate",
    "investigate-anomaly-score": "investigate",
    "hw-warning-undervoltage": "hw_warning",
    "ap-driver-loop-sustained": "investigate",
    "cross-class-volume-anomaly": "investigate",
    "docker-stack-volume-anomaly": "investigate",
}

_RECENT_WEBHOOKS: dict[str, float] = {}


# ---------------------------------------------------------------------------
# Webhook handler — POST /webhook/alert
# ---------------------------------------------------------------------------


async def handle_webhook(request: web.Request) -> web.Response:
    """Riceve alert Grafana (unified alerting webhook v1) e avvia analisi.

    Formato atteso:
      { "status": "firing", "alerts": [ { "status": "firing", "labels": {...},
        "annotations": {...} } ] }

    Nota reachability: Grafana locale (192.168.3.3) può raggiungere direttamente
    la porta 8765 via VLAN 3. Grafana Cloud usa il tunnel Cloudflare.
    """
    try:
        payload = await request.json()
    except Exception as exc:
        logger.warning("webhook payload non valido: %s", exc)
        return web.json_response({"error": "invalid JSON"}, status=400)

    if payload.get("status") != "firing":
        state = payload.get("status", "unknown")
        logger.debug("webhook stato=%s — ignorato (solo firing processato)", state)
        return web.json_response({"status": "ignored", "reason": state})

    raw_events: list[dict] = []
    dedup_skipped = 0
    class_skipped = 0
    context_events = 0
    fallback_events = 0
    for alert in payload.get("alerts", []):
        if alert.get("status") != "firing":
            continue
        labels = alert.get("labels", {})
        alertname = labels.get("alertname", "unknown")
        noise_class = (
            labels.get("noise_class")
            or _ALERTNAME_TO_NOISE_CLASS.get(alertname, "investigate")
        )
        if noise_class not in WEBHOOK_ALLOWED_NOISE_CLASSES:
            class_skipped += 1
            logger.info(
                "webhook alert ignorato per noise_class=%s (allowed=%s)",
                noise_class,
                sorted(WEBHOOK_ALLOWED_NOISE_CLASSES),
            )
            continue
        origin_host = _origin_host_from_alert(labels)
        summary = alert.get("annotations", {}).get("summary", alertname)
        fingerprint = _webhook_fingerprint(alert, origin_host, noise_class)
        if _is_duplicate_webhook(fingerprint):
            dedup_skipped += 1
            continue

        events = await query_context_events(
            origin_host=origin_host,
            noise_class=noise_class,
            window_minutes=_window_minutes_for_noise_class(noise_class),
            limit=WEBHOOK_CONTEXT_LIMIT,
        )
        if events:
            raw_events.extend(events)
            context_events += len(events)
            continue

        fallback_events += 1
        raw_events.append(
            {
                "origin_host": origin_host,
                "noise_class": noise_class,
                "message": summary,
                "severity": labels.get("severity", ""),
                "source_type": "webhook",
                "collector": "grafana-alert",
                "startsAt": alert.get("startsAt"),
                "fingerprint": labels.get("fingerprint") or alert.get("fingerprint"),
            }
        )

    if not raw_events:
        return web.json_response({
            "status": "ok",
            "clusters": 0,
            "context_events": context_events,
            "fallback_events": fallback_events,
            "dedup_skipped": dedup_skipped,
            "class_skipped": class_skipped,
        })

    clusters = sift.ingest(raw_events)

    result = await asyncio.to_thread(orchestrator.run, clusters, trigger="webhook")
    logger.info(
        "webhook run: processed=%d issues=%d normal_op=%d context_events=%d fallback_events=%d dedup_skipped=%d",
        result.processed,
        result.issues_opened,
        result.normal_op_added,
        context_events,
        fallback_events,
        dedup_skipped,
    )
    return web.json_response(
        {
            "status": "dry_run" if DRY_RUN else "ok",
            "dry_run": DRY_RUN,
            "clusters": len(clusters),
            "processed": result.processed,
            "issues_opened": result.issues_opened,
            "normal_op_added": result.normal_op_added,
            "log_only": result.log_only,
            "skipped_guardrail": result.skipped_guardrail,
            "context_events": context_events,
            "fallback_events": fallback_events,
            "dedup_skipped": dedup_skipped,
            "class_skipped": class_skipped,
            "known_normal": result.known_normal,
            "analyzed": result.analyzed,
            "llm_failed": result.llm_failed,
            "classification_pending": result.classification_pending,
            "incident_candidates": result.incident_candidates,
            "incident_confirmed": result.incident_confirmed,
            "incident_reused": result.incident_reused,
            "incident_pending": result.incident_pending,
            "elapsed_seconds": result.elapsed_seconds,
            "queue_wait_seconds": result.queue_wait_seconds,
        }
    )


def _origin_host_from_alert(labels: dict) -> str:
    raw_origin = labels.get("origin_host") or labels.get("host") or labels.get("instance", "unknown")
    origin_host = raw_origin.split(":")[0] if ":" in raw_origin else raw_origin
    return origin_host or "unknown"


def _webhook_fingerprint(alert: dict, origin_host: str, noise_class: str) -> str:
    labels = alert.get("labels", {})
    annotations = alert.get("annotations", {})
    return "|".join(
        [
            labels.get("alertname", "unknown"),
            origin_host,
            noise_class,
            labels.get("fingerprint", ""),
            alert.get("startsAt", ""),
            annotations.get("summary", ""),
        ]
    )


def _is_duplicate_webhook(fingerprint: str) -> bool:
    now = time.time()
    expired = [
        key
        for key, last_seen in _RECENT_WEBHOOKS.items()
        if now - last_seen > WEBHOOK_DEDUP_TTL_SECONDS
    ]
    for key in expired:
        _RECENT_WEBHOOKS.pop(key, None)
    if fingerprint in _RECENT_WEBHOOKS:
        _RECENT_WEBHOOKS[fingerprint] = now
        return True
    _RECENT_WEBHOOKS[fingerprint] = now
    return False


def _window_minutes_for_noise_class(noise_class: str) -> int:
    if noise_class == "critical_kernel":
        return int(os.environ.get("WEBHOOK_CRITICAL_CONTEXT_WINDOW_MINUTES", "30"))
    if noise_class in {"auth_failure", "hw_warning"}:
        return int(os.environ.get("WEBHOOK_WARNING_CONTEXT_WINDOW_MINUTES", "60"))
    return WEBHOOK_CONTEXT_WINDOW_MINUTES


async def handle_health(request: web.Request) -> web.Response:
    config = validate_environment()
    return web.json_response(
        {
            "status": "ok" if config.ready else "degraded",
            "dry_run": DRY_RUN,
            "config_ready": config.ready,
            "missing_config": config.missing,
        },
        status=200 if config.ready else 503,
    )


# ---------------------------------------------------------------------------
# Daily cron — query Loki + orchestrator run
# ---------------------------------------------------------------------------


async def run_daily() -> None:
    logger.info("cron daily avviato")
    health = await asyncio.to_thread(run_all_checks)
    if not health.swarm_healthy:
        logger.warning("swarm manager irraggiungibile — cron daily annullato")
        return

    raw_events = await query_classified_events(window_hours=24)
    coverage = getattr(raw_events, "coverage", None)
    if coverage is not None:
        await asyncio.to_thread(orchestrator._EPISODE_STORE.record_acquisition, coverage)
    if not raw_events:
        logger.info("cron daily: nessun evento estratto da Loki")
        return

    clusters = sift.ingest(raw_events, window_hours=24)

    await asyncio.to_thread(orchestrator.run, clusters, health=health, trigger="cron")


# ---------------------------------------------------------------------------
# Main
# ---------------------------------------------------------------------------


async def main() -> None:
    if AsyncIOScheduler is None or not hasattr(web, "Application"):
        raise RuntimeError("aiohttp e apscheduler sono richiesti per avviare swarm-ai-agent")

    logger.info(
        "swarm-ai-agent avvio: dry_run=%s webhook_port=%d cron=%02d:%02d local_tz=%s",
        DRY_RUN,
        WEBHOOK_PORT,
        CRON_HOUR,
        CRON_MINUTE,
        LOCAL_TZ,
    )
    config = validate_environment()
    if not config.ready:
        logger.warning("config incompleta: missing=%s", ",".join(config.missing))

    # APScheduler
    scheduler = AsyncIOScheduler(timezone=LOCAL_TZ)
    scheduler.add_job(run_daily, "cron", hour=CRON_HOUR, minute=CRON_MINUTE)
    scheduler.start()

    # aiohttp webhook server
    app = web.Application()
    app.router.add_post("/webhook/alert", handle_webhook)
    app.router.add_get("/health", handle_health)

    runner = web.AppRunner(app)
    await runner.setup()
    site = web.TCPSite(runner, "0.0.0.0", WEBHOOK_PORT)
    await site.start()
    logger.info("webhook server in ascolto su 0.0.0.0:%d", WEBHOOK_PORT)

    try:
        await asyncio.Event().wait()
    except asyncio.CancelledError:
        pass
    finally:
        await runner.cleanup()
        scheduler.shutdown()


if __name__ == "__main__":
    asyncio.run(main())
