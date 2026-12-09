"""Structured ai-agent verdict export for Loki dashboards."""

from __future__ import annotations

import json
import logging
import os
from datetime import datetime, timezone
from pathlib import Path

from .llm import LLMAnalysis
from .sift import EventCluster

logger = logging.getLogger(__name__)

_VERDICT_LOG_PATH = Path(
    os.environ.get(
        "AGENT_VERDICT_LOG_PATH",
        "/mnt/glusterfs/data/ai-agent/agent_verdicts.jsonl",
    )
)


def export_verdict(
    cluster: EventCluster,
    verdict: str,
    analysis: LLMAnalysis | None = None,
    issue_number: int | None = None,
    episode_id: str | None = None,
    matched_pattern_id: str | None = None,
    trigger: str = "cron",
    classification: str | None = None,
    reason: str | None = None,
) -> None:
    record = {
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "record_class": "agent_verdict",
        "origin_host": cluster.origin_host,
        "source_type": cluster.source_type,
        "collector": cluster.collector,
        "noise_class": cluster.noise_class,
        "message_signature": cluster.message_signature,
        "verdict": verdict,
        "classification": classification,
        "classification_reason": reason,
        "issue_number": issue_number,
        "episode_id": episode_id,
        "trigger": trigger,
        "event_count": cluster.event_count,
        "stack_name": cluster.stack_name,
        "service_name": cluster.service_name,
        "app": cluster.app,
        "component": cluster.component,
        "matched_pattern_id": matched_pattern_id,
    }
    if analysis is not None:
        record.update({
            "root_cause": analysis.root_cause,
            "priority": analysis.priority,
            "confidence": analysis.confidence,
            "severity": analysis.severity,
        })
    _append(record)
    logger.info("AGENT_VERDICT %s", json.dumps(record, ensure_ascii=False, sort_keys=True))


def _append(record: dict) -> None:
    try:
        _VERDICT_LOG_PATH.parent.mkdir(parents=True, exist_ok=True)
        with _VERDICT_LOG_PATH.open("a", encoding="utf-8") as handle:
            handle.write(json.dumps(record, ensure_ascii=False, sort_keys=True) + "\n")
    except OSError as exc:
        logger.warning("verdict_exporter: impossibile scrivere verdict JSONL: %s", exc)
