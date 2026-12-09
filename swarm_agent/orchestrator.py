"""
orchestrator.py — Loop principale dell'agente AI.

Riceve una lista di EventCluster da sift.py, le processa in ordine
di priorità euristica, chiama il layer LLM e instrada ogni risultato
verso catalog_updater, incident_adapter (Path B iTop) o log strutturato.

L'ai-agent non apre piu' issue Gitea direttamente (vedi #695): il Finding
diventa al piu' un Incident iTop in dry-run/apply controllato.

Known-normal uses exact context/signature matching. #844 removes numeric
quotas and exposes incomplete classifications without granting runtime apply.
"""

from __future__ import annotations

import logging
import os
import math
import threading
import time
from contextlib import contextmanager
from dataclasses import dataclass, field

from . import alertmanager_client
from . import catalog_updater
from . import email_client
from . import verdict_exporter
from .incident_adapter import (
    IncidentAdapterConfig,
    build_pathb_itop_client_from_env,
    ensure_incident_and_links,
)
from .incident_ledger import IncidentEpisodeStore
from .incident_router import route_ai_finding
from .email_client import InvestigateResult
from .health import InfraHealth, run_all_checks
from .llm import (
    LLMAnalysis,
    analyze_auth_failure,
    analyze_critical_kernel,
    analyze_hw_warning,
    analyze_investigate_cluster,
)
from .priority import MIN_PRIORITY_FOR_ISSUE
from .sift import EventCluster, has_critical_signal

logger = logging.getLogger(__name__)
_EPISODE_STORE = IncidentEpisodeStore()
_UNVERIFIED_NORMAL_CAUSES = frozenset({"normal_package_installation_failure"})
class ClassificationGate:
    """One writer; urgent source signals precede queued ordinary work.

    Never preempt an in-flight model request / ledger transaction. No worker,
    scheduler or unbounded background queue is introduced.
    """
    def __init__(self):
        self.condition = threading.Condition()
        self.waiters = []
        self.sequence = 0
        self.active = False

    @contextmanager
    def acquire(self, urgent=False):
        with self.condition:
            ticket = (0 if urgent else 1, self.sequence)
            self.sequence += 1
            self.waiters.append(ticket)
            self.condition.notify_all()
            try:
                self.condition.wait_for(lambda: not self.active and ticket == min(self.waiters))
                self.active = True
            finally:
                self.waiters.remove(ticket)
        try:
            yield
        finally:
            with self.condition:
                self.active = False
                self.condition.notify_all()

_CLASSIFIER_GATE = ClassificationGate()


# ---------------------------------------------------------------------------
# Dataclasses output
# ---------------------------------------------------------------------------


@dataclass
class RunResult:
    processed: int
    issues_opened: int
    normal_op_added: int
    log_only: int
    skipped_guardrail: int
    infra_health: InfraHealth | None = None
    investigate_results: list[InvestigateResult] = None

    # Legacy issues_opened/skipped_guardrail stay zero: no Gitea writes or quotas.
    known_normal: int = 0
    analyzed: int = 0
    llm_failed: int = 0
    classification_pending: int = 0
    incident_candidates: int = 0
    incident_confirmed: int = 0
    incident_reused: int = 0
    incident_pending: int = 0
    elapsed_seconds: float = 0.0
    queue_wait_seconds: float = 0.0
    llm_seconds: float = 0.0
    prompt_tokens: int = 0
    completion_tokens: int = 0
    outcomes: list[dict] = field(default_factory=list)

    def __post_init__(self) -> None:
        if self.investigate_results is None:
            self.investigate_results = []


def run(
    clusters: list[EventCluster],
    health: InfraHealth | None = None,
    trigger: str = "cron",
) -> RunResult:
    """Classify every admitted cluster, without count quotas.

    Serialize in-process writers; authoritative critical signals precede heuristic
    score. Incomplete inputs are retained separately from Incident write intent.
    Legacy MAX_ISSUES_PER_RUN/CRON_MAX_ISSUES_PER_RUN/WEBHOOK_MAX_ISSUES_PER_RUN
    environment settings are intentionally ignored. No automatic retry is added.
    """
    started = time.monotonic()
    if health is None:
        health = run_all_checks()
    result = RunResult(len(clusters), 0, 0, 0, 0, health)
    if not health.swarm_healthy:
        logger.warning("classification continuing with degraded infrastructure")
    ordered = sorted(clusters, key=lambda c: (has_critical_signal(c), c.heuristic_priority), reverse=True)
    for cluster in ordered:
        queued_at = time.monotonic()
        with _CLASSIFIER_GATE.acquire(urgent=has_critical_signal(cluster)):
            result.queue_wait_seconds += time.monotonic() - queued_at
            try:
                outcome, analysis = _classify_cluster(cluster, result, trigger)
            except Exception as exc:
                # A bad cluster/catalog must not abandon the rest of the batch.
                logger.warning("classification incomplete: %s", type(exc).__name__)
                outcome, analysis = {"classification": "classification_pending", "reason": "processing_failed"}, None
            try:
                _EPISODE_STORE.record_classification_work(
                    cluster, outcome.get("reason", "incomplete"), trigger,
                    pending=outcome["classification"] == "classification_pending",
                )
            except Exception:
                logger.error("classification_backlog_persistence_failed; work not durably acknowledged")
                if outcome["classification"] == "incident_candidate":
                    # Do not erase a possibly confirmed remote side effect or
                    # re-label an UNCERTAIN Incident as a retryable classifier error.
                    outcome.update(pending=True, backlog_persistence_failed=True)
                    outcome.setdefault("reason", "backlog_persistence_failed")
                else:
                    outcome = {"classification": "classification_pending", "reason": "backlog_persistence_failed"}
            state = outcome["classification"]
            if state == "classification_pending":
                result.classification_pending += 1
            elif state == "known_normal":
                result.known_normal += 1
                result.normal_op_added += 1  # compatibility: includes catalog hits
            elif state == "normal_operation":
                result.normal_op_added += 1
            elif state == "log_only":
                result.log_only += 1
            elif state == "incident_candidate":
                result.incident_candidates += 1
                result.incident_confirmed += int(outcome.get("newly_created", False))
                result.incident_reused += int(outcome.get("reused", False))
                result.incident_pending += int(outcome.get("pending", False))
            result.outcomes.append(outcome)
            verdict_exporter.export_verdict(
                cluster, outcome.get("verdict", state), analysis,
                episode_id=outcome.get("episode_id"),
                matched_pattern_id=outcome.get("matched_pattern_id"),
                trigger=trigger, classification=state, reason=outcome.get("reason"),
            )
            if cluster.noise_class == "investigate" and state != "known_normal":
                result.investigate_results.append(InvestigateResult(
                    origin_host=cluster.origin_host, noise_class=cluster.noise_class,
                    event_count=cluster.event_count, verdict=outcome.get("verdict", state),
                    root_cause=analysis.root_cause if analysis else outcome.get("reason", state),
                    normal_op_pattern=(analysis.normal_op_pattern or "") if analysis else "",
                    silence_ids=outcome.get("silence_ids", []),
                ))
    result.elapsed_seconds = time.monotonic() - started
    logger.info(
        "classification run trigger=%s in=%d known_normal=%d analyzed=%d llm_failed=%d "
        "pending=%d candidates=%d confirmed=%d reused=%d incident_pending=%d "
        "elapsed_s=%.3f queue_wait_s=%.3f llm_s=%.3f tokens_in=%d tokens_out=%d",
        trigger, result.processed, result.known_normal, result.analyzed, result.llm_failed,
        result.classification_pending, result.incident_candidates, result.incident_confirmed,
        result.incident_reused, result.incident_pending, result.elapsed_seconds,
        result.queue_wait_seconds, result.llm_seconds, result.prompt_tokens, result.completion_tokens,
    )
    email_client.send_run_summary(result.investigate_results)
    return result


def _classification_problem(analysis: LLMAnalysis | None) -> str | None:
    if analysis is None:
        return "llm_unavailable"
    if analysis.classification_error:
        return analysis.classification_error
    if not math.isfinite(analysis.confidence) or not 0.7 <= analysis.confidence <= 1:
        return "low_or_invalid_confidence"
    if analysis.verdict not in {"normal_operation", "anomaly", "incident", "open_issue", "log_only"}:
        return "invalid_verdict"
    if analysis.severity not in {"info", "warning", "critical"}:
        return "invalid_severity"
    if not math.isfinite(analysis.priority) or not 1 <= analysis.priority <= 25:
        return "invalid_priority"
    if not analysis.summary.strip() or not analysis.root_cause.strip():
        return "missing_classification_evidence"
    return None


def _classify_cluster(cluster: EventCluster, result: RunResult, trigger: str):
    critical = has_critical_signal(cluster)
    normal_match = catalog_updater.match_known_normal(cluster)
    if (normal_match is not None and not critical
            and normal_match.get("root_cause") not in _UNVERIFIED_NORMAL_CAUSES):
        return {"classification": "known_normal", "verdict": "normal_operation",
                "matched_pattern_id": normal_match.get("pattern_id")}, None
    static_analysis = None if critical else _static_declassification(cluster)
    if static_analysis is not None:
        return {"classification": "log_only", "reason": static_analysis.root_cause}, static_analysis
    result.analyzed += 1
    started = time.monotonic()
    try:
        analysis = _analyze(cluster)
    except Exception:
        analysis = None
    finally:
        result.llm_seconds += time.monotonic() - started
    if analysis is not None:
        result.prompt_tokens += analysis.prompt_tokens or 0
        result.completion_tokens += analysis.completion_tokens or 0
    problem = _classification_problem(analysis)
    if problem:
        result.llm_failed += 1
        return {"classification": "classification_pending", "reason": problem}, analysis
    if analysis.severity == "critical" and not critical:
        return {"classification": "classification_pending", "reason": "critical_requires_source_corroboration"}, analysis
    if analysis.verdict == "normal_operation" and analysis.root_cause in _UNVERIFIED_NORMAL_CAUSES:
        return {"classification": "classification_pending", "reason": "normal_failure_requires_review"}, analysis
    verdict = analysis.verdict
    # Contradictory critical/benign verdict needs review, never silent suppression.
    if (critical or analysis.severity == "critical") and verdict in {"normal_operation", "log_only"}:
        return {"classification": "classification_pending", "reason": "critical_verdict_conflict"}, analysis
    if _is_issue_verdict(verdict):
        if analysis.severity == "info":
            return {"classification": "classification_pending", "reason": "actionability_severity_conflict"}, analysis
        if not analysis.root_cause_description.strip():
            return {"classification": "classification_pending", "reason": "missing_actionability"}, analysis
        if not critical and analysis.severity != "critical" and analysis.priority < MIN_PRIORITY_FOR_ISSUE:
            return {"classification": "log_only", "reason": "low_warning_priority"}, analysis
    if verdict == "normal_operation":
        catalog_updater.add_normal_op_pattern(
            origin_host=cluster.origin_host, root_cause=analysis.root_cause,
            pattern=analysis.normal_op_pattern or analysis.root_cause,
            noise_class=cluster.noise_class, source_type=cluster.source_type,
            app=cluster.app, component=cluster.component, service_name=cluster.service_name,
            stack_name=cluster.stack_name, message_signature=cluster.message_signature,
            confidence=analysis.confidence,
        )
        silence_ids = alertmanager_client.create_silence(noise_class=cluster.noise_class, origin_host=cluster.origin_host)
        return {"classification": "normal_operation", "silence_ids": silence_ids,
                "matched_pattern_id": catalog_updater.pattern_id_for(
                    cluster.origin_host, cluster.source_type, cluster.noise_class,
                    cluster.app, cluster.component, cluster.service_name, cluster.stack_name,
                    cluster.message_signature or analysis.normal_op_pattern or analysis.root_cause)}, analysis
    if not _is_issue_verdict(verdict):
        return {"classification": "log_only"}, analysis
    route = route_ai_finding(cluster, analysis)
    if route.get("route") == "classification_pending":
        return {"classification": "classification_pending", "reason": "router_incomplete"}, analysis
    if route.get("route") == "log_only":
        return {"classification": "log_only"}, analysis
    outcome = {"classification": "incident_candidate", "verdict": "incident_dry_run"}
    try:
        episode = _EPISODE_STORE.get_or_create_episode(cluster, analysis, trigger=trigger)
        outcome["episode_id"] = episode.episode_id
        # Existence of a NEW proposal is not confirmation of a remote Incident.
        if episode.status in {"UNCERTAIN", "CREATE_INCIDENT_INTENT"} or episode.incident_create_maybe_sent:
            outcome.update(verdict="incident_uncertain", pending=True, reason="uncertain_no_retry")
            return outcome, analysis
        related = _EPISODE_STORE.propose_correlations(cluster, episode)
        if related:
            outcome.update(episode_id=episode.episode_id, pending=True,
                           reason="causal_review_required", correlation_proposals=related)
            return outcome, analysis
        if route.get("route") == "incident_apply" and _pathb_apply_enabled():
            adapter_result = _apply_incident_pathb(cluster, analysis, episode, trigger)
            if adapter_result is None:
                outcome.update(verdict="incident_pending", pending=True, reason="adapter_no_result")
            else:
                confirmed = bool(adapter_result.incident_ref) and adapter_result.status in {"COMPLETE", "INCIDENT_CONFIRMED", "LINKS_PENDING"}
                outcome.update(
                    verdict=f"incident_{adapter_result.status.lower()}",
                    newly_created=confirmed and adapter_result.newly_created,
                    reused=confirmed and not adapter_result.newly_created,
                    pending=adapter_result.status not in {"COMPLETE", "INCIDENT_CONFIRMED"},
                )
        elif episode.incident_ref:
            # Stored reference only; no claim of current remote readback in dry-run.
            outcome["reason"] = "stored_reference_not_revalidated"
    except Exception as exc:
        # Never retry after a possibly mutating adapter call; ledger retains intent.
        logger.warning("incident candidate pending: %s", type(exc).__name__)
        outcome.update(verdict="incident_pending", pending=True, reason="incident_processing_failed")
    return outcome, analysis


# ---------------------------------------------------------------------------
# Internals
# ---------------------------------------------------------------------------


def _analyze(cluster: EventCluster) -> LLMAnalysis | None:
    """Dispatching verso la funzione LLM corretta per noise_class."""
    try:
        if cluster.noise_class == "investigate":
            return analyze_investigate_cluster(
                origin_host=cluster.origin_host,
                log_samples=cluster.log_samples,
                event_count=cluster.event_count,
                window_hours=cluster.window_hours,
                stack_name=cluster.stack_name,
                detector_type=cluster.detector_type,
                source_type=cluster.source_type,
                collector=cluster.collector,
                app=cluster.app,
                component=cluster.component,
                service_name=cluster.service_name,
                message_signature=cluster.message_signature,
            )
        elif cluster.noise_class == "hw_warning":
            sample = cluster.log_samples[0] if cluster.log_samples else ""
            return analyze_hw_warning(
                origin_host=cluster.origin_host,
                log_sample=sample,
                event_count=cluster.event_count,
            )
        elif cluster.noise_class == "auth_failure":
            sample = cluster.log_samples[0] if cluster.log_samples else ""
            return analyze_auth_failure(
                origin_host=cluster.origin_host,
                log_sample=sample,
            )
        elif cluster.noise_class == "critical_kernel":
            return analyze_critical_kernel(
                origin_host=cluster.origin_host,
                log_samples=cluster.log_samples,
                event_count=cluster.event_count,
            )
        else:
            logger.warning(
                "noise_class sconosciuta: %s — cluster %s skippato",
                cluster.noise_class,
                cluster.origin_host,
            )
            return None
    except Exception:
        logger.warning("LLM analysis unavailable; classification remains pending")
        return None


def _pathb_apply_enabled() -> bool:
    """Require both global and Path B gates before any iTop mutation path."""
    global_dry_run = os.environ.get("DRY_RUN", "true").strip().lower()
    mode = os.environ.get("AI_AGENT_INCIDENT_MODE", "dry_run").strip().lower()
    return global_dry_run in {"0", "false", "no"} and mode == "apply"


def _incident_config_from_env() -> IncidentAdapterConfig | str:
    org_id = (os.environ.get("AI_AGENT_ITOP_ORG_ID") or os.environ.get("ITOP_ORG_ID") or "").strip()
    if not org_id:
        return "missing AI_AGENT_ITOP_ORG_ID/ITOP_ORG_ID"
    return IncidentAdapterConfig(org_id=org_id, apply=True)


def _apply_incident_pathb(
    cluster: EventCluster,
    analysis: LLMAnalysis,
    episode,
    trigger: str,
):
    client = build_pathb_itop_client_from_env()
    config = _incident_config_from_env()
    if isinstance(client, str) or isinstance(config, str):
        reason = client if isinstance(client, str) else config
        logger.warning("incident Path B apply pending: %s", reason)
        _EPISODE_STORE.record_outcome(
            episode.episode_id,
            "PENDING",
            {"reason": reason, "trigger": trigger},
        )
        from .incident_adapter import IncidentAdapterResult, episode_marker

        return IncidentAdapterResult(
            status="PENDING",
            episode_id=episode.episode_id,
            marker=episode_marker(episode.episode_id),
            reason=reason,
        )
    return ensure_incident_and_links(
        client=client,
        store=_EPISODE_STORE,
        episode=episode,
        cluster=cluster,
        analysis=analysis,
        config=config,
    )


def _is_issue_verdict(verdict: str) -> bool:
    return verdict in {"anomaly", "incident", "open_issue"}


def _static_declassification(cluster: EventCluster) -> LLMAnalysis | None:
    """Declassa pattern noti a basso segnale prima di consumare LLM/token."""
    if _is_agent_self_log(cluster):
        return _log_only_analysis(
            root_cause="agent_self_observation",
            summary="Log interno dell'ai-agent rilevato nella sorgente docker; declassato per evitare feedback loop.",
            confidence=0.95,
        )
    if _is_known_ssh_disconnect(cluster):
        return _log_only_analysis(
            root_cause="known_ssh_transient_disconnect",
            summary="Disconnessione SSH kex/banner senza evidenze di autenticazione fallita; probabile scan o chiusura transitoria.",
            confidence=0.85,
        )
    if _is_known_cadvisor_host_metadata_noise(cluster):
        return _log_only_analysis(
            root_cause="cadvisor_host_metadata_unavailable",
            summary="cAdvisor in container non vede metadata host come product_name o machine-id; rumore noto non azionabile.",
            confidence=0.9,
        )
    if _is_known_ephemeral_veth_noise(cluster):
        return _log_only_analysis(
            root_cause="ephemeral_veth_interface_gone",
            summary="Interfaccia veth effimera gia' rimossa da Docker/networkd; rumore noto non azionabile.",
            confidence=0.9,
        )
    return None


def _is_agent_self_log(cluster: EventCluster) -> bool:
    service = (cluster.service_name or "").lower()
    stack = (cluster.stack_name or "").lower()
    sample_text = "\n".join(cluster.log_samples).lower()
    return (
        service == "ai-agent_swarm-ai-agent"
        or (stack == "ai-agent" and "swarm_agent." in sample_text)
        or (stack == "ai-agent" and "http request:" in sample_text)
    )


def _is_known_ssh_disconnect(cluster: EventCluster) -> bool:
    text = "\n".join(cluster.log_samples).lower()
    if not any(token in text for token in (
        "kex_exchange_identification",
        "banner exchange: connection",
    )):
        return False
    suspicious = (
        "failed password",
        "invalid user",
        "authentication failure",
        "accepted password",
        "accepted publickey",
    )
    return not any(token in text for token in suspicious)


def _is_known_cadvisor_host_metadata_noise(cluster: EventCluster) -> bool:
    service = (cluster.service_name or "").lower()
    if service != "monitoring_cadvisor":
        return False
    text = "\n".join(cluster.log_samples).lower()
    return any(
        token in text
        for token in (
            "/sys/class/dmi/id/product_name",
            "failed to get system uuid",
            "open /etc/machine-id: no such file or directory",
        )
    )


def _is_known_ephemeral_veth_noise(cluster: EventCluster) -> bool:
    text = "\n".join(cluster.log_samples).lower()
    signature = (cluster.message_signature or "").lower()
    app = (cluster.app or "").lower()
    combined = f"{app}\n{signature}\n{text}"
    return (
        "veth" in combined
        and "not found" in combined
        and (
            "networkctl" in combined
            or "networkd-dispatcher" in combined
            or "failed to get interface" in combined
        )
    )


def _log_only_analysis(*, root_cause: str, summary: str, confidence: float) -> LLMAnalysis:
    return LLMAnalysis(
        summary=summary,
        severity="info",
        confidence=confidence,
        suggested_title="",
        suggested_labels=[],
        action="log_only",
        raw_response="{}",
        root_cause=root_cause,
        root_cause_description=summary,
        impact_score=1,
        probability_score=2,
        priority=2.0,
        verdict="log_only",
    )


def _log_structured(cluster: EventCluster, analysis: LLMAnalysis) -> None:
    logger.info(
        "LOG_ONLY host=%s noise_class=%s root_cause=%s priority=%.1f confidence=%.2f summary=%r",
        cluster.origin_host,
        cluster.noise_class,
        analysis.root_cause,
        analysis.priority,
        analysis.confidence,
        analysis.summary[:120],
    )
