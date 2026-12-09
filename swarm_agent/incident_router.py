"""Routing incident-first per l'AI agent.

Regola fondamentale della Fase 12:
- l'AI Finding non apre issue Gitea direttamente;
- propone o crea un Incident iTop in dry-run/apply controllato;
- la remediation tecnica produce issue Gitea solo come azione secondaria.
"""

from __future__ import annotations

import logging
import os
import math
from typing import Any

from .llm import LLMAnalysis
from .sift import EventCluster

logger = logging.getLogger(__name__)

def route_ai_finding(cluster: EventCluster, analysis: LLMAnalysis) -> dict[str, Any]:
    """Valuta se un AI Finding deve diventare Incident, proposal o issue legacy.

    Default di sicurezza: dry-run incident-only, senza issue diretta.
    """
    verdict = (analysis.verdict or "log_only").lower()
    summary = (
        analysis.root_cause_description or analysis.summary or "AI finding requires investigation"
    )
    incident_summary = (
        f"AI Finding {analysis.root_cause or 'unknown'} on {cluster.origin_host}: {summary}"
    )

    if (
        analysis.classification_error
        or not math.isfinite(analysis.confidence)
        or not 0.7 <= analysis.confidence <= 1
        or verdict not in {"log_only", "normal_operation", "anomaly", "incident", "open_issue"}
    ):
        return {
            "route": "classification_pending", "incident_summary": incident_summary,
            "issue_number": None, "reason": "incomplete classification, no Incident route",
        }

    if verdict in {"log_only", "normal_operation"}:
        return {
            "route": "log_only",
            "incident_summary": incident_summary,
            "issue_number": None,
            "reason": "non actionable in incident-first mode",
        }

    if _incident_mode() == "apply":
        logger.info(
            "incident_router: apply mode enabled for %s/%s root_cause=%s",
            cluster.origin_host,
            cluster.noise_class,
            analysis.root_cause,
        )
        return {
            "route": "incident_apply",
            "incident_summary": incident_summary,
            "issue_number": None,
            "reason": "incident apply enabled; issue creation remains deferred",
        }

    logger.info(
        "incident_router: incident dry-run for %s/%s root_cause=%s",
        cluster.origin_host,
        cluster.noise_class,
        analysis.root_cause,
    )
    return {
        "route": "incident_dry_run",
        "incident_summary": incident_summary,
        "issue_number": None,
        "reason": "default safe behavior: AI finding becomes incident proposal without direct Gitea issue",
    }


def _incident_mode() -> str:
    return os.environ.get("AI_AGENT_INCIDENT_MODE", "dry_run").strip().lower()
