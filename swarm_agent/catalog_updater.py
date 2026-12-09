"""
catalog_updater.py — Catalogo dei pattern normal_operation.

Quando il verdict LLM è "normal_operation", aggiunge il pattern al catalogo
locale per escluderlo dalle future alert investigate.

Implementazione completa (Loki label feed via Vector pipeline) in issue #32.
"""

from __future__ import annotations

import json
import logging
import os
import hashlib
import math
from datetime import datetime, timezone
from pathlib import Path

from .sift import EventCluster, has_critical_signal
from .vector_proposals import upsert_reclassification_proposal

logger = logging.getLogger(__name__)

_CATALOG_PATH = Path(
    os.environ.get(
        "NORMAL_OP_CATALOG_PATH",
        "/mnt/glusterfs/data/ai-agent/normal_op_catalog.json",
    )
)


# ---------------------------------------------------------------------------
# Funzioni pubbliche
# ---------------------------------------------------------------------------


def add_normal_op_pattern(
    origin_host: str,
    root_cause: str,
    pattern: str,
    noise_class: str = "",
    source_type: str = "",
    app: str | None = None,
    component: str | None = None,
    service_name: str | None = None,
    stack_name: str | None = None,
    message_signature: str = "",
    confidence: float = 0.0,
) -> None:
    """Aggiunge o aggiorna un pattern nel catalogo normal_operation.

    Schema entry:
        root_cause:   str  — slug machineable (es. "undervoltage")
        pattern:      str  — fingerprint testuale del comportamento
        origin_host:  str  — host su cui è stato osservato
        noise_class:  str  — classe rumore di origine (es. "hw_warning")
        first_seen:   str  — ISO8601
        last_seen:    str  — ISO8601
        confirmed_count: int — volte confermate come normal_operation
    """
    catalog = _load()
    now = datetime.now(timezone.utc).isoformat()
    pattern_id = pattern_id_for(
        origin_host=origin_host,
        source_type=source_type,
        noise_class=noise_class,
        app=app,
        component=component,
        service_name=service_name,
        stack_name=stack_name,
        message_signature=message_signature or pattern,
    )
    key = pattern_id

    if key in catalog:
        catalog[key]["last_seen"] = now
        catalog[key]["confirmed_count"] = catalog[key].get(
            "confirmed_count", catalog[key].get("count", 0)
        ) + 1
        catalog[key]["count"] = catalog[key]["confirmed_count"]
        catalog[key]["confidence"] = max(float(catalog[key].get("confidence", 0.0)), confidence)
        if noise_class and not catalog[key].get("noise_class"):
            catalog[key]["noise_class"] = noise_class
    else:
        catalog[key] = {
            "pattern_id": pattern_id,
            "root_cause": root_cause,
            "pattern": pattern,
            "origin_host": origin_host,
            "host_match": origin_host,
            "noise_class": noise_class,
            "source_type": source_type,
            "app_match": app or component or "",
            "app": app,
            "component": component,
            "service_name": service_name or "",
            "stack_name": stack_name or "",
            "message_signature": message_signature or pattern,
            "confidence": confidence,
            "first_seen": now,
            "last_seen": now,
            "confirmed_count": 1,
            "count": 1,
        }

    _save(catalog)
    if catalog[key].get("confirmed_count", 0) >= 2:
        upsert_reclassification_proposal(catalog[key])
    logger.info(
        "catalog_updater: pattern_id=%s root_cause='%s' host='%s' aggiornato (confirmed_count=%d)",
        pattern_id,
        root_cause,
        origin_host,
        catalog[key]["confirmed_count"],
    )


def load_patterns() -> list[dict]:
    """Restituisce tutti i pattern del catalogo come lista."""
    return list(_load().values())


def is_known_normal(origin_host: str, root_cause: str) -> bool:
    """Restituisce True se il pattern è già nel catalogo normal_operation."""
    catalog = _load()
    for entry in catalog.values():
        if entry.get("origin_host") == origin_host and entry.get("root_cause") == root_cause:
            return True
    return False


def is_noise_class_known_normal(origin_host: str, noise_class: str) -> bool:
    """Restituisce True se almeno un entry nel catalogo corrisponde a
    origin_host + noise_class con count >= 2 (doppia conferma LLM).

    Usato dall'orchestrator come pre-filter prima della chiamata LLM:
    se True, il cluster viene skippato senza consumare token.
    Count >= 2 evita falsi positivi da singola classificazione.
    """
    if not noise_class:
        return False
    catalog = _load()
    for entry in catalog.values():
        if (
            entry.get("origin_host") == origin_host
            and entry.get("noise_class") == noise_class
            and entry.get("confirmed_count", entry.get("count", 0)) >= 2
        ):
            return True
    return False


def match_known_normal(cluster: EventCluster) -> dict | None:
    """Restituisce l'entry normal_operation confermata che matcha il cluster."""
    if has_critical_signal(cluster) or not cluster.message_signature or cluster.origin_host == "unknown":
        return None
    # Legacy broad entries are never a wildcard. Empty optional fields must match
    # empty fields; full app/component identity is retained in new entries.
    expected = {
        "origin_host": cluster.origin_host, "noise_class": cluster.noise_class,
        "source_type": cluster.source_type, "stack_name": cluster.stack_name or "",
        "service_name": cluster.service_name or "", "app": cluster.app or "",
        "component": cluster.component or "", "message_signature": cluster.message_signature,
    }
    for entry in _load().values():
        if not isinstance(entry, dict):
            continue
        count = entry.get("confirmed_count", entry.get("count", 0))
        if not isinstance(count, int) or count < 2:
            continue
        confidence = entry.get("confidence", 0)
        if type(confidence) not in (int, float) or not math.isfinite(confidence) or not 0.7 <= confidence <= 1:
            continue
        if any(str(entry.get(key) or "") != value for key, value in expected.items()):
            continue
        if entry.get("host_match", cluster.origin_host) != cluster.origin_host:
            continue
        return entry
    return None


def pattern_id_for(
    origin_host: str,
    source_type: str,
    noise_class: str,
    app: str | None,
    component: str | None,
    service_name: str | None,
    stack_name: str | None,
    message_signature: str,
) -> str:
    raw = "|".join([
        origin_host,
        source_type,
        noise_class,
        stack_name or "",
        app or "",
        component or "",
        service_name or "",
        message_signature,
    ])
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()[:16]


# ---------------------------------------------------------------------------
# Internals
# ---------------------------------------------------------------------------


def _load() -> dict:
    if not _CATALOG_PATH.exists():
        return {}
    try:
        value = json.loads(_CATALOG_PATH.read_text(encoding="utf-8"))
        if not isinstance(value, dict):
            logger.warning("catalog_updater: invalid catalog shape; no suppression")
            return {}
        return value
    except (json.JSONDecodeError, OSError) as exc:
        logger.warning("catalog_updater: impossibile leggere catalogo: %s", exc)
        return {}


def _save(catalog: dict) -> None:
    """Atomic write per evitare corruzione in caso di crash."""
    _CATALOG_PATH.parent.mkdir(parents=True, exist_ok=True)
    tmp = _CATALOG_PATH.with_suffix(".tmp")
    try:
        tmp.write_text(
            json.dumps(catalog, indent=2, ensure_ascii=False),
            encoding="utf-8",
        )
        tmp.replace(_CATALOG_PATH)
    except OSError as exc:
        logger.error("catalog_updater: impossibile salvare catalogo: %s", exc)
        raise
