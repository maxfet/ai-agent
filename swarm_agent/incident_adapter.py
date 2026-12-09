"""Offline-testable iTop Incident adapter for Path B.

The adapter performs no credential loading and is not wired to production
apply. Callers inject an iTop-like client exposing ``call(payload)``.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import socket
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any, Protocol

from .incident_ci_mapping import FunctionalCIRef, functional_ci_refs_for_cluster
from .incident_ledger import EpisodeRecord, IncidentEpisodeStore, IncidentLedgerError
from .llm import LLMAnalysis
from .secrets_loader import resolve_optional_credential
from .sift import EventCluster

INCIDENT_CLASS = "Incident"
LINK_CLASS = "lnkFunctionalCIToTicket"
CREATE_OPERATION = "CREATE_INCIDENT"
CREATE_LINK_OPERATION = "CREATE_CI_LINK"
ALLOWED_IMPACTS = {"1", "2", "3"}
ALLOWED_URGENCIES = {"1", "2", "3", "4"}
SEVERITY_TO_IMPACT_URGENCY = {
    "critical": ("1", "1"),
    "warning": ("2", "2"),
    "info": ("3", "3"),
}
UNCERTAIN_STATUSES = {"CREATE_INCIDENT_INTENT", "UNCERTAIN"}
MAX_ITOP_RESPONSE_BYTES = 1024 * 1024
MAX_ITOP_MESSAGE_SCAN = 2048
MAX_DIAGNOSTIC_TEXT = 240
_SAFE_FIELD_NAMES = {
    "description",
    "functionalci_id",
    "impact",
    "org_id",
    "ticket_id",
    "title",
    "urgency",
}


class ItopClientError(RuntimeError):
    """Transport/protocol failure carrying only bounded safe diagnostics."""

    def __init__(self, diagnostic: dict[str, Any]) -> None:
        self.diagnostic = _bounded_diagnostic(diagnostic)
        super().__init__(_format_diagnostic(self.diagnostic))


class IncidentMutationOutcomeError(RuntimeError):
    """A mutating iTop call was invoked but its outcome could not be persisted."""

    def __init__(self, episode_id: str, reason: str, *, mutating_calls: int = 1) -> None:
        self.episode_id = episode_id
        self.mutating_calls = mutating_calls
        super().__init__(reason)


class ItopIncidentClient(Protocol):
    def call(self, payload: dict[str, Any]) -> dict[str, Any]:
        """Execute one iTop REST operation."""


@dataclass(frozen=True)
class IncidentAdapterConfig:
    org_id: str | None
    apply: bool = False
    # Explicit offline opt-in; not configured by any runtime environment flag.
    plan_notifications: bool = False


@dataclass(frozen=True)
class IncidentAdapterResult:
    status: str
    episode_id: str
    marker: str
    incident_ref: str | None = None
    reason: str = ""
    mutating_calls: int = 0
    link_results: list[dict[str, Any]] | None = None
    # True only after normal first create + verified readback + durable outcome.
    newly_created: bool = False


@dataclass(frozen=True)
class ExceptionalRetryAuthorization:
    """Validated Human decision for one additional Incident create attempt."""

    decision_id: str
    review_decision_id: str
    expected_audit_seq: int
    expected_audit_hash: str
    original_intent_hash: str
    payload_fingerprint: str
    mapping_fingerprint: str
    resolved_ci_refs: tuple[str, ...]
    org_id: str
    code_revision: str
    image_digest: str
    reviewer: str
    evidence_refs: tuple[str, ...]
    expires_at: str


@dataclass(frozen=True)
class _IncidentMatch:
    ref: str
    fields: dict[str, Any]


@dataclass(frozen=True)
class _LinkMatch:
    ref: str
    fields: dict[str, Any]


def _utc_now() -> datetime:
    return datetime.now(timezone.utc)


def _exceptional_retry_expiry_conflict(
    authorization: ExceptionalRetryAuthorization,
    *,
    phase: str,
) -> str | None:
    try:
        expires = datetime.fromisoformat(authorization.expires_at.replace("Z", "+00:00"))
    except ValueError:
        return "exceptional retry expiry is invalid"
    if expires.tzinfo is None:
        return "exceptional retry expiry is invalid"
    if expires.astimezone(timezone.utc) <= _utc_now():
        return f"exceptional retry decision expired {phase}"
    return None


def _record_post_create_outcome(
    *,
    store: IncidentEpisodeStore,
    episode_id: str,
    status: str,
    fields: dict[str, Any],
    mutating_calls: int = 1,
    notification_opt_in: bool = False,
) -> None:
    try:
        if notification_opt_in:
            store.record_outcome_locked(episode_id, status, fields, notification_opt_in=True)
        else:
            store.record_outcome_locked(episode_id, status, fields)
    except (IncidentLedgerError, OSError) as exc:
        raise IncidentMutationOutcomeError(
            episode_id,
            "core/create was invoked but its outcome could not be persisted; "
            "reconcile before any further retry",
            mutating_calls=mutating_calls,
        ) from exc


class ItopRestClient:
    """Minimal iTop REST client for the future explicit Path B apply gate."""

    def __init__(self, *, base_url: str, auth_token: str, timeout: int = 10) -> None:
        self.base_url = base_url.rstrip("/")
        self.auth_token = auth_token
        self.timeout = timeout

    def call(self, payload: dict[str, Any]) -> dict[str, Any]:
        endpoint = f"{self.base_url}/webservices/rest.php?version=1.3"
        data = urllib.parse.urlencode(
            {"auth_token": self.auth_token, "json_data": json.dumps(payload)}
        ).encode("utf-8")
        request = urllib.request.Request(endpoint, data=data, method="POST")
        try:
            with urllib.request.urlopen(request, timeout=self.timeout) as response:
                raw = response.read(MAX_ITOP_RESPONSE_BYTES + 1)
        except urllib.error.HTTPError as exc:
            raise ItopClientError(
                {
                    "category": "http_error",
                    "http_status": exc.code,
                    "summary": "http_request_rejected",
                }
            ) from exc
        except (TimeoutError, socket.timeout) as exc:
            raise ItopClientError(
                {"category": "timeout", "summary": "request_outcome_unknown"}
            ) from exc
        except urllib.error.URLError as exc:
            category = (
                "timeout"
                if isinstance(exc.reason, (TimeoutError, socket.timeout))
                else "transport_error"
            )
            summary = (
                "request_outcome_unknown"
                if category == "timeout"
                else "transport_failure"
            )
            raise ItopClientError({"category": category, "summary": summary}) from exc
        except OSError as exc:
            raise ItopClientError(
                {"category": "transport_error", "summary": "transport_failure"}
            ) from exc
        if len(raw) > MAX_ITOP_RESPONSE_BYTES:
            raise ItopClientError(
                {"category": "malformed_response", "summary": "response_too_large"}
            )
        try:
            decoded = json.loads(raw.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise ItopClientError(
                {
                    "category": "malformed_response",
                    "summary": "invalid_json",
                    "response_fingerprint": hashlib.sha256(raw).hexdigest()[:16],
                }
            ) from exc
        if not isinstance(decoded, dict):
            raise ItopClientError(
                {
                    "category": "malformed_response",
                    "summary": "non_object_json",
                    "response_type": type(decoded).__name__,
                }
            )
        return decoded


def build_pathb_itop_client_from_env(environ: dict[str, str] | None = None) -> ItopRestClient | str:
    """Build the Path B client only from dedicated, unresolved credentials.

    Returns a reason string instead of raising when the future apply gate is not
    fully configured. This avoids accidentally reusing the Path A writeback
    token while #579 is still a Human decision.
    """
    env = os.environ if environ is None else environ
    base_url = (env.get("AI_AGENT_ITOP_BASE_URL") or env.get("ITOP_BASE_URL") or env.get("ITOP_URL") or "").strip()
    token = resolve_optional_credential("AI_AGENT_PATHB_ITOP_AUTH_TOKEN", environ=env)
    if not base_url:
        return "missing AI_AGENT_ITOP_BASE_URL/ITOP_BASE_URL"
    if not token:
        return "missing dedicated AI_AGENT_PATHB_ITOP_AUTH_TOKEN"
    try:
        timeout = int(env.get("AI_AGENT_ITOP_TIMEOUT_SECONDS", "10"))
    except ValueError:
        timeout = 10
    return ItopRestClient(base_url=base_url, auth_token=token, timeout=max(1, timeout))


def episode_marker(episode_id: str) -> str:
    return f"[mfh-episode:{episode_id}]"


def ensure_incident(
    *,
    client: ItopIncidentClient,
    store: IncidentEpisodeStore,
    episode: EpisodeRecord,
    cluster: EventCluster,
    analysis: LLMAnalysis,
    config: IncidentAdapterConfig,
) -> IncidentAdapterResult:
    """Create or reconcile one iTop Incident for an episode.

    The store lock covers lookup, durable intent, create, reread and persisted
    outcome. Ambiguous or uncertain results never issue a second blind create.
    """
    marker = episode_marker(episode.episode_id)
    with store.locked():
        return _ensure_incident_locked(
            client=client,
            store=store,
            episode=episode,
            cluster=cluster,
            analysis=analysis,
            config=config,
            marker=marker,
        )


def ensure_incident_and_links(
    *,
    client: ItopIncidentClient,
    store: IncidentEpisodeStore,
    episode: EpisodeRecord,
    cluster: EventCluster,
    analysis: LLMAnalysis,
    config: IncidentAdapterConfig,
    ci_refs: list[FunctionalCIRef] | None = None,
    exceptional_retry: ExceptionalRetryAuthorization | None = None,
) -> IncidentAdapterResult:
    """Create/reconcile the Incident and its exact FunctionalCI links."""
    marker = episode_marker(episode.episode_id)
    expected_ci_refs = functional_ci_refs_for_cluster(cluster) if ci_refs is None else ci_refs
    with store.locked():
        incident = _ensure_incident_locked(
            client=client,
            store=store,
            episode=episode,
            cluster=cluster,
            analysis=analysis,
            config=config,
            marker=marker,
            ci_refs=expected_ci_refs,
            exceptional_retry=exceptional_retry,
        )
        if incident.status != "INCIDENT_CONFIRMED" or not incident.incident_ref:
            return incident
        if exceptional_retry is not None and incident.reason == "existing incident confirmed":
            return incident
        try:
            links = _ensure_links_locked(
                client=client,
                store=store,
                episode_id=episode.episode_id,
                incident_ref=incident.incident_ref,
                marker=marker,
                org_id=config.org_id,
                ci_refs=expected_ci_refs,
                apply=config.apply,
            )
        except IncidentMutationOutcomeError as exc:
            exc.mutating_calls += incident.mutating_calls
            raise
        except (IncidentLedgerError, OSError) as exc:
            if not incident.mutating_calls:
                raise
            raise IncidentMutationOutcomeError(
                episode.episode_id,
                "core/create was invoked before a later ledger failure; "
                "reconcile before any further retry",
                mutating_calls=incident.mutating_calls,
            ) from exc
        return IncidentAdapterResult(
            status=links["status"],
            episode_id=episode.episode_id,
            marker=marker,
            incident_ref=incident.incident_ref,
            reason=links["reason"],
            mutating_calls=incident.mutating_calls + int(links["mutating_calls"]),
            link_results=links["links"],
            newly_created=incident.newly_created,
        )


def _ensure_incident_locked(
    *,
    client: ItopIncidentClient,
    store: IncidentEpisodeStore,
    episode: EpisodeRecord,
    cluster: EventCluster,
    analysis: LLMAnalysis,
    config: IncidentAdapterConfig,
    marker: str,
    ci_refs: list[FunctionalCIRef] | None = None,
    exceptional_retry: ExceptionalRetryAuthorization | None = None,
) -> IncidentAdapterResult:
    current = store.get_episode_locked(episode.episode_id)
    fields_or_error = _build_fields(marker, current, cluster, analysis, config)
    if isinstance(fields_or_error, IncidentAdapterResult):
        status = "UNCERTAIN" if current.incident_create_maybe_sent else "PENDING"
        store.record_outcome_locked(
            episode.episode_id,
            status,
            {
                "reason": fields_or_error.reason,
                "marker": marker,
                "incident_create_maybe_sent": current.incident_create_maybe_sent,
            },
        )
        if current.incident_create_maybe_sent:
            return IncidentAdapterResult(
                status="UNCERTAIN",
                episode_id=episode.episode_id,
                marker=marker,
                incident_ref=current.incident_ref,
                reason=f"{fields_or_error.reason}; previous create may have been sent",
            )
        return fields_or_error

    retry_conflict = _exceptional_retry_conflict(
        client=client,
        store=store,
        episode_id=episode.episode_id,
        fields=fields_or_error,
        ci_refs=ci_refs or [],
        config=config,
        authorization=exceptional_retry,
    )
    if retry_conflict:
        return IncidentAdapterResult(
            status="CONFLICT",
            episode_id=episode.episode_id,
            marker=marker,
            reason=retry_conflict,
        )

    existing = _lookup_existing(client, marker, current.incident_ref, config.org_id)
    if isinstance(existing, IncidentAdapterResult):
        status = existing.status
        if current.incident_create_maybe_sent and status == "PENDING":
            status = "UNCERTAIN"
        store.record_outcome_locked(
            episode.episode_id,
            status if status in {"CONFLICT", "PENDING", "UNCERTAIN"} else "PENDING",
            {
                "reason": existing.reason,
                "marker": marker,
                "incident_create_maybe_sent": current.incident_create_maybe_sent,
            },
        )
        return IncidentAdapterResult(
            status=status,
            episode_id=episode.episode_id,
            marker=marker,
            reason=existing.reason,
        )

    if existing is not None:
        store.record_outcome_locked(
            episode.episode_id,
            "INCIDENT_CONFIRMED",
            {"incident_ref": existing.ref, "marker": marker, "source": "lookup"},
        )
        return IncidentAdapterResult(
            status="INCIDENT_CONFIRMED",
            episode_id=episode.episode_id,
            marker=marker,
            incident_ref=existing.ref,
            reason="existing incident confirmed",
        )

    if current.incident_ref:
        store.record_outcome_locked(
            episode.episode_id,
            "UNCERTAIN",
            {
                "reason": "persisted incident_ref was not confirmed by readback",
                "marker": marker,
                "incident_ref": current.incident_ref,
            },
        )
        return IncidentAdapterResult(
            status="UNCERTAIN",
            episode_id=episode.episode_id,
            marker=marker,
            incident_ref=current.incident_ref,
            reason="persisted incident_ref was not confirmed by readback",
        )

    retry_attempt = bool(
        exceptional_retry
        and (current.status in UNCERTAIN_STATUSES or current.incident_create_maybe_sent)
    )
    if (current.status in UNCERTAIN_STATUSES or current.incident_create_maybe_sent) and not retry_attempt:
        store.record_outcome_locked(
            episode.episode_id,
            "UNCERTAIN",
            {
                "reason": "previous uncertain create requires Human reconciliation",
                "marker": marker,
                "incident_create_maybe_sent": current.incident_create_maybe_sent,
            },
        )
        return IncidentAdapterResult(
            status="UNCERTAIN",
            episode_id=episode.episode_id,
            marker=marker,
            reason="previous uncertain create requires Human reconciliation",
        )

    fields = fields_or_error
    if not config.apply:
        return IncidentAdapterResult(
            status="DRY_RUN",
            episode_id=episode.episode_id,
            marker=marker,
            reason="apply disabled",
        )

    attempt_context: dict[str, Any] | None = None
    if retry_attempt and exceptional_retry is not None:
        expiry_conflict = _exceptional_retry_expiry_conflict(
            exceptional_retry,
            phase="during locked pre-create lookups",
        )
        if expiry_conflict:
            return IncidentAdapterResult(
                status="CONFLICT",
                episode_id=episode.episode_id,
                marker=marker,
                reason=expiry_conflict,
            )
        store.consume_exceptional_retry_locked(
            episode.episode_id,
            expected_audit_seq=exceptional_retry.expected_audit_seq,
            expected_audit_hash=exceptional_retry.expected_audit_hash,
            review_decision_id=exceptional_retry.review_decision_id,
            original_intent_hash=exceptional_retry.original_intent_hash,
            retry_decision_id=exceptional_retry.decision_id,
            payload_fingerprint=exceptional_retry.payload_fingerprint,
            mapping_fingerprint=exceptional_retry.mapping_fingerprint,
            resolved_ci_refs=list(exceptional_retry.resolved_ci_refs),
            code_revision=exceptional_retry.code_revision,
            image_digest=exceptional_retry.image_digest,
            reviewer=exceptional_retry.reviewer,
            evidence_refs=list(exceptional_retry.evidence_refs),
            expires_at=exceptional_retry.expires_at,
        )
        attempt_context = {
            "attempt_number": 2,
            "retry_decision_id": exceptional_retry.decision_id,
            "first_attempt_remains_uncertain": True,
        }
    store.record_intent_with_context_locked(
        episode.episode_id,
        CREATE_OPERATION,
        fields,
        intent_context=attempt_context,
    )
    outcome_context = attempt_context or {}
    try:
        response = client.call(
            {
                "operation": "core/create",
                "class": INCIDENT_CLASS,
                "fields": fields,
                "comment": "Path B ai-agent Incident create",
                "output_fields": "id,title,description,org_id,impact,urgency",
            }
        )
    except Exception as exc:
        diagnostic = _exception_diagnostic(exc)
        _record_post_create_outcome(
            store=store,
            episode_id=episode.episode_id,
            status="UNCERTAIN",
            fields={
                "reason": f"create exception: {type(exc).__name__}",
                "error": diagnostic,
                "marker": marker,
                "incident_create_maybe_sent": True,
                **outcome_context,
            },
        )
        return IncidentAdapterResult(
            status="UNCERTAIN",
            episode_id=episode.episode_id,
            marker=marker,
            reason=f"create exception ({_format_diagnostic(diagnostic)}); reconcile before retry",
            mutating_calls=1,
        )
    if response.get("code") not in (0, "0"):
        diagnostic = _application_error_diagnostic(response)
        _record_post_create_outcome(
            store=store,
            episode_id=episode.episode_id,
            status="UNCERTAIN",
            fields={
                "reason": "create returned error",
                "error": diagnostic,
                "marker": marker,
                "incident_create_maybe_sent": True,
                **outcome_context,
            },
        )
        return IncidentAdapterResult(
            status="UNCERTAIN",
            episode_id=episode.episode_id,
            marker=marker,
            reason=f"create returned error ({_format_diagnostic(diagnostic)}); reconcile before retry",
            mutating_calls=1,
        )

    ref = _single_response_ref(response)
    if not ref:
        diagnostic = _incomplete_response_diagnostic(response, "missing_object_ref")
        _record_post_create_outcome(
            store=store,
            episode_id=episode.episode_id,
            status="UNCERTAIN",
            fields={
                "reason": "create response missing object ref",
                "error": diagnostic,
                "marker": marker,
                "incident_create_maybe_sent": True,
                **outcome_context,
            },
        )
        return IncidentAdapterResult(
            status="UNCERTAIN",
            episode_id=episode.episode_id,
            marker=marker,
            reason=f"create response missing object ref ({_format_diagnostic(diagnostic)}); reconcile before retry",
            mutating_calls=1,
        )

    verified = _lookup_existing(client, marker, ref, config.org_id)
    if isinstance(verified, _IncidentMatch):
        _record_post_create_outcome(
            store=store,
            episode_id=episode.episode_id,
            status="INCIDENT_CONFIRMED",
            fields={
                "incident_ref": verified.ref,
                "marker": marker,
                "source": "post_create_reread",
                **outcome_context,
            },
            notification_opt_in=config.plan_notifications and not retry_attempt,
        )
        return IncidentAdapterResult(
            status="INCIDENT_CONFIRMED",
            episode_id=episode.episode_id,
            marker=marker,
            incident_ref=verified.ref,
            reason="created and reread",
            mutating_calls=1,
            newly_created=not retry_attempt,
        )

    reason = verified.reason if isinstance(verified, IncidentAdapterResult) else "post-create reread failed"
    _record_post_create_outcome(
        store=store,
        episode_id=episode.episode_id,
        status="UNCERTAIN",
        fields={
            "reason": reason,
            "marker": marker,
            "incident_ref": ref,
            "incident_create_maybe_sent": True,
            **outcome_context,
        },
    )
    return IncidentAdapterResult(
        status="UNCERTAIN",
        episode_id=episode.episode_id,
        marker=marker,
        incident_ref=ref,
        reason="post-create reread failed; reconcile before retry",
        mutating_calls=1,
    )


def incident_payload_fingerprint(fields: dict[str, Any]) -> str:
    """Return the canonical fingerprint pinned by a Human retry decision."""
    payload = json.dumps(fields, ensure_ascii=False, sort_keys=True, separators=(",", ":"))
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()


def incident_mapping_entries(ci_refs: list[FunctionalCIRef]) -> list[str]:
    """Return canonical, reviewable identities for the expected CI links."""
    return sorted(
        ref.ref or f"{ref.ci_class}:name:{ref.name}:source:{ref.source}"
        for ref in ci_refs
    )


def incident_mapping_fingerprint(ci_refs: list[FunctionalCIRef]) -> str:
    entries = incident_mapping_entries(ci_refs)
    payload = json.dumps(entries, ensure_ascii=False, separators=(",", ":"))
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()


def _exceptional_retry_conflict(
    *,
    client: ItopIncidentClient,
    store: IncidentEpisodeStore,
    episode_id: str,
    fields: dict[str, Any],
    ci_refs: list[FunctionalCIRef],
    config: IncidentAdapterConfig,
    authorization: ExceptionalRetryAuthorization | None,
) -> str | None:
    if authorization is None:
        return None
    if not config.apply:
        return "exceptional retry requires apply=true in this process"
    if str(config.org_id or "") != authorization.org_id:
        return "exceptional retry org_id changed after Human decision"
    if incident_payload_fingerprint(fields) != authorization.payload_fingerprint:
        return "exceptional retry payload changed after Human decision"
    if incident_mapping_fingerprint(ci_refs) != authorization.mapping_fingerprint:
        return "exceptional retry CI mapping changed after Human decision"
    expiry_conflict = _exceptional_retry_expiry_conflict(
        authorization,
        phase="before locked validation",
    )
    if expiry_conflict:
        return expiry_conflict
    try:
        store.validate_exceptional_retry_locked(
            episode_id,
            expected_audit_seq=authorization.expected_audit_seq,
            expected_audit_hash=authorization.expected_audit_hash,
            review_decision_id=authorization.review_decision_id,
            original_intent_hash=authorization.original_intent_hash,
        )
    except IncidentLedgerError as exc:
        return str(exc)
    resolved_refs: list[str] = []
    for ci_ref in ci_refs:
        verified = _verify_ci(client, ci_ref, config.org_id)
        if isinstance(verified, IncidentAdapterResult):
            return f"exceptional retry CI preflight failed: {verified.reason}"
        resolved_refs.append(verified.ref)
    if tuple(sorted(resolved_refs)) != tuple(sorted(authorization.resolved_ci_refs)):
        return "exceptional retry resolved CI refs changed after Human decision"
    return None


def _build_fields(
    marker: str,
    episode: EpisodeRecord,
    cluster: EventCluster,
    analysis: LLMAnalysis,
    config: IncidentAdapterConfig,
) -> dict[str, Any] | IncidentAdapterResult:
    if not config.org_id:
        return IncidentAdapterResult("PENDING", episode.episode_id, marker, reason="missing configured org_id")
    mapped = SEVERITY_TO_IMPACT_URGENCY.get((analysis.severity or "").lower())
    if mapped is None:
        return IncidentAdapterResult("PENDING", episode.episode_id, marker, reason="unmapped severity")
    impact, urgency = mapped
    if impact not in ALLOWED_IMPACTS or urgency not in ALLOWED_URGENCIES:
        return IncidentAdapterResult("PENDING", episode.episode_id, marker, reason="invalid impact/urgency mapping")
    title_tail = analysis.suggested_title or f"AI finding on {cluster.origin_host}"
    title = _fit(f"{marker} {title_tail}", 255)
    description = "\n".join(
        [
            marker,
            f"origin_host: {cluster.origin_host}",
            f"noise_class: {cluster.noise_class}",
            f"root_cause: {analysis.root_cause or 'unknown'}",
            f"summary: {analysis.summary or analysis.root_cause_description or 'n/a'}",
        ]
    )
    return {
        "title": title,
        "description": _fit(description, 4000),
        "org_id": str(config.org_id),
        "impact": impact,
        "urgency": urgency,
    }


def _lookup_existing(
    client: ItopIncidentClient,
    marker: str,
    incident_ref: str | None,
    org_id: str | None,
) -> _IncidentMatch | IncidentAdapterResult | None:
    try:
        if incident_ref:
            by_ref = client.call(
                {
                    "operation": "core/get",
                    "class": INCIDENT_CLASS,
                    "key": _object_id(incident_ref),
                    "output_fields": "id,title,description,org_id,impact,urgency",
                }
            )
            pinned = _match_from_response(
                by_ref,
                marker,
                org_id,
                exact_single=True,
                expected_ref=_normalize_ref(incident_ref),
            )
            if not isinstance(pinned, _IncidentMatch):
                return pinned
            by_marker = client.call(
                {
                    "operation": "core/get",
                    "class": INCIDENT_CLASS,
                    "key": _incident_marker_query(marker),
                    "output_fields": "id,title,description,org_id,impact,urgency",
                    "limit": 2,
                }
            )
            unique = _match_from_response(
                by_marker,
                marker,
                org_id,
                exact_single=False,
            )
            if isinstance(unique, IncidentAdapterResult):
                return unique
            if unique is None:
                return IncidentAdapterResult(
                    "CONFLICT",
                    "",
                    marker,
                    reason="pinned Incident is absent from marker lookup",
                )
            if unique.ref != pinned.ref:
                return IncidentAdapterResult(
                    "CONFLICT",
                    "",
                    marker,
                    reason="marker lookup returned a different Incident ref",
                )
            return pinned
        response = client.call(
            {
                "operation": "core/get",
                "class": INCIDENT_CLASS,
                "key": _incident_marker_query(marker),
                "output_fields": "id,title,description,org_id,impact,urgency",
                "limit": 2,
            }
        )
    except Exception as exc:
        return IncidentAdapterResult("PENDING", "", marker, reason=f"lookup exception: {type(exc).__name__}")
    return _match_from_response(response, marker, org_id, exact_single=False)


def _incident_marker_query(marker: str) -> str:
    return (
        f"SELECT Incident WHERE title LIKE '{_oql_quote(marker)}%' "
        f"OR description LIKE '%{_oql_quote(marker)}%'"
    )


def _ensure_links_locked(
    *,
    client: ItopIncidentClient,
    store: IncidentEpisodeStore,
    episode_id: str,
    incident_ref: str,
    marker: str,
    org_id: str | None,
    ci_refs: list[FunctionalCIRef],
    apply: bool,
) -> dict[str, Any]:
    current = store.get_episode_locked(episode_id)
    maybe_sent = set(current.link_create_maybe_sent)
    maybe_sent.update(current.pending_link_create_intent)
    mutating_calls = 0
    link_results: list[dict[str, Any]] = []
    confirmed_link_keys: set[str] = set()
    handled_uncertain_link_keys: set[str] = set()
    if not ci_refs:
        link_results.append({"status": "PENDING", "reason": "no allowlisted CI for finding"})
        store.record_outcome_locked(
            episode_id,
            "LINKS_PENDING",
            {"incident_ref": incident_ref, "marker": marker, "links": link_results},
        )
        return {
            "status": "LINKS_PENDING",
            "reason": "no allowlisted CI for finding",
            "mutating_calls": 0,
            "links": link_results,
        }

    incident_id = _object_id(incident_ref)
    for ci_ref in ci_refs:
        verified_ci = _verify_ci(client, ci_ref, org_id)
        if isinstance(verified_ci, IncidentAdapterResult):
            link_results.append(_link_detail(ci_ref, verified_ci.status, verified_ci.reason))
            continue

        link_key = _link_key(incident_ref, verified_ci.ref)
        existing = _lookup_link(client, incident_id, _object_id(verified_ci.ref))
        if isinstance(existing, IncidentAdapterResult):
            link_results.append(_link_detail(ci_ref, existing.status, existing.reason, verified_ci.ref))
            continue
        if isinstance(existing, _LinkMatch):
            link_results.append(_link_detail(ci_ref, "CONFIRMED", "existing link", verified_ci.ref, existing.ref))
            confirmed_link_keys.add(link_key)
            continue
        if link_key in maybe_sent:
            handled_uncertain_link_keys.add(link_key)
            link_results.append(
                _link_detail(
                    ci_ref,
                    "PENDING",
                    "previous uncertain link create requires Human reconciliation",
                    verified_ci.ref,
                )
            )
            continue
        if not apply:
            link_results.append(_link_detail(ci_ref, "PENDING", "apply disabled; link would be created", verified_ci.ref))
            continue

        fields = _link_create_fields(incident_ref, verified_ci.ref)
        store.record_intent_locked(
            episode_id,
            CREATE_LINK_OPERATION,
            {"incident_ref": incident_ref, "ci_ref": verified_ci.ref, "link_key": link_key},
        )
        mutating_calls += 1
        try:
            response = client.call(
                {
                    "operation": "core/create",
                    "class": LINK_CLASS,
                    "fields": fields,
                    "comment": "Path B ai-agent Incident FunctionalCI link",
                    "output_fields": "id,ticket_id,functionalci_id",
                }
            )
        except Exception as exc:
            diagnostic = _exception_diagnostic(exc)
            link_results.append(
                _link_detail(
                    ci_ref,
                    "PENDING",
                    f"link create exception ({_format_diagnostic(diagnostic)})",
                    verified_ci.ref,
                    error=diagnostic,
                )
            )
            maybe_sent.add(link_key)
            continue
        if response.get("code") not in (0, "0"):
            diagnostic = _application_error_diagnostic(response)
            link_results.append(
                _link_detail(
                    ci_ref,
                    "PENDING",
                    f"link create returned error ({_format_diagnostic(diagnostic)})",
                    verified_ci.ref,
                    error=diagnostic,
                )
            )
            maybe_sent.add(link_key)
            continue
        link_ref = _single_response_ref(response)
        if not link_ref:
            diagnostic = _incomplete_response_diagnostic(response, "missing_object_ref")
            link_results.append(
                _link_detail(
                    ci_ref,
                    "PENDING",
                    f"link create response missing object ref ({_format_diagnostic(diagnostic)})",
                    verified_ci.ref,
                    error=diagnostic,
                )
            )
            maybe_sent.add(link_key)
            continue
        verified_link = _verify_link_ref(client, link_ref, incident_id, _object_id(verified_ci.ref))
        if isinstance(verified_link, _LinkMatch):
            link_results.append(_link_detail(ci_ref, "CONFIRMED", "created and reread", verified_ci.ref, verified_link.ref))
            confirmed_link_keys.add(link_key)
        else:
            reason = verified_link.reason if isinstance(verified_link, IncidentAdapterResult) else "link reread failed"
            link_results.append(_link_detail(ci_ref, "PENDING", reason, verified_ci.ref, link_ref))
            maybe_sent.add(link_key)
            handled_uncertain_link_keys.add(link_key)

    for link_key in sorted(maybe_sent - confirmed_link_keys - handled_uncertain_link_keys):
        link_results.append(
            {
                "status": "PENDING",
                "reason": "previous uncertain link create requires Human reconciliation",
                "source": "ledger",
                "link_key": link_key,
            }
        )
    confirmed = [item for item in link_results if item.get("status") == "CONFIRMED"]
    pending = [item for item in link_results if item.get("status") != "CONFIRMED"]
    if pending:
        outcome_fields = {
            "incident_ref": incident_ref,
            "marker": marker,
            "links": link_results,
            "link_create_maybe_sent": sorted(maybe_sent),
            "link_create_confirmed": sorted(confirmed_link_keys),
        }
        if mutating_calls:
            _record_post_create_outcome(
                store=store,
                episode_id=episode_id,
                status="LINKS_PENDING",
                fields=outcome_fields,
                mutating_calls=mutating_calls,
            )
        else:
            store.record_outcome_locked(episode_id, "LINKS_PENDING", outcome_fields)
        return {
            "status": "LINKS_PENDING",
            "reason": f"{len(confirmed)} confirmed, {len(pending)} pending",
            "mutating_calls": mutating_calls,
            "links": link_results,
        }
    outcome_fields = {
        "incident_ref": incident_ref,
        "marker": marker,
        "links": link_results,
        "link_create_confirmed": sorted(confirmed_link_keys),
    }
    if mutating_calls:
        _record_post_create_outcome(
            store=store,
            episode_id=episode_id,
            status="COMPLETE",
            fields=outcome_fields,
            mutating_calls=mutating_calls,
        )
    else:
        store.record_outcome_locked(episode_id, "COMPLETE", outcome_fields)
    return {
        "status": "COMPLETE",
        "reason": "incident and all expected CI links confirmed",
        "mutating_calls": mutating_calls,
        "links": link_results,
    }


def _verify_ci(
    client: ItopIncidentClient,
    ci_ref: FunctionalCIRef,
    org_id: str | None,
) -> _IncidentMatch | IncidentAdapterResult:
    if ci_ref.ci_class not in {"MFHDockerStack", "MFHDockerService"}:
        return IncidentAdapterResult("CONFLICT", "", "", reason="CI class not allowlisted")
    try:
        if ci_ref.object_id:
            response = client.call(
                {
                    "operation": "core/get",
                    "class": ci_ref.ci_class,
                    "key": ci_ref.object_id,
                    "output_fields": "id,name,org_id",
                    "limit": 2,
                }
            )
        else:
            response = client.call(
                {
                    "operation": "core/get",
                    "class": ci_ref.ci_class,
                    "key": f"SELECT {ci_ref.ci_class} WHERE name = '{_oql_quote(ci_ref.name)}'",
                    "output_fields": "id,name,org_id",
                    "limit": 2,
                }
            )
    except Exception as exc:
        return IncidentAdapterResult("PENDING", "", "", reason=f"CI lookup exception: {type(exc).__name__}")
    return _match_ci_response(response, ci_ref, org_id)


def _match_ci_response(
    response: dict[str, Any],
    ci_ref: FunctionalCIRef,
    org_id: str | None,
) -> _IncidentMatch | IncidentAdapterResult:
    if response.get("code") not in (0, "0"):
        return IncidentAdapterResult("PENDING", "", "", reason="CI lookup returned error")
    if "objects" not in response or not isinstance(response.get("objects"), dict):
        return IncidentAdapterResult("PENDING", "", "", reason="CI lookup response missing objects")
    objects = response["objects"]
    if not objects:
        return IncidentAdapterResult("PENDING", "", "", reason="CI missing")
    if len(objects) > 1:
        return IncidentAdapterResult("CONFLICT", "", "", reason="CI lookup returned multiple objects")
    ref, obj = next(iter(objects.items()))
    normalized_ref = str(ref)
    if "::" not in normalized_ref:
        normalized_ref = f"{ci_ref.ci_class}::{normalized_ref}"
    if not normalized_ref.startswith(f"{ci_ref.ci_class}::"):
        return IncidentAdapterResult("CONFLICT", "", "", reason="CI lookup returned wrong class")
    if ci_ref.ref and normalized_ref != ci_ref.ref:
        return IncidentAdapterResult("CONFLICT", "", "", reason="CI lookup returned unexpected ref")
    if not isinstance(obj, dict) or not isinstance(obj.get("fields"), dict):
        return IncidentAdapterResult("PENDING", "", "", reason="CI lookup response missing fields")
    fields = obj["fields"]
    if "org_id" not in fields or "name" not in fields:
        return IncidentAdapterResult("PENDING", "", "", reason="CI lookup response missing required fields")
    if org_id is not None and str(_field_id(fields.get("org_id"))) != str(org_id):
        return IncidentAdapterResult("CONFLICT", "", "", reason="CI org mismatch")
    if str(fields.get("name") or "") != ci_ref.name:
        return IncidentAdapterResult("CONFLICT", "", "", reason="CI name mismatch")
    return _IncidentMatch(normalized_ref, fields)


def _lookup_link(
    client: ItopIncidentClient,
    ticket_id: str,
    functionalci_id: str,
) -> _LinkMatch | IncidentAdapterResult | None:
    if not ticket_id.isdigit() or not functionalci_id.isdigit():
        return IncidentAdapterResult("CONFLICT", "", "", reason="link lookup requires numeric ids")
    try:
        response = client.call(
            {
                "operation": "core/get",
                "class": LINK_CLASS,
                "key": (
                    "SELECT lnkFunctionalCIToTicket "
                    f"WHERE ticket_id = {int(ticket_id)} AND functionalci_id = {int(functionalci_id)}"
                ),
                "output_fields": "id,ticket_id,functionalci_id",
                "limit": 2,
            }
        )
    except Exception as exc:
        return IncidentAdapterResult("PENDING", "", "", reason=f"link lookup exception: {type(exc).__name__}")
    return _match_link_response(response, ticket_id, functionalci_id, exact_single=False)


def _verify_link_ref(
    client: ItopIncidentClient,
    link_ref: str,
    ticket_id: str,
    functionalci_id: str,
) -> _LinkMatch | IncidentAdapterResult:
    if not ticket_id.isdigit() or not functionalci_id.isdigit():
        return IncidentAdapterResult("CONFLICT", "", "", reason="link reread requires numeric ids")
    try:
        response = client.call(
            {
                "operation": "core/get",
                "class": LINK_CLASS,
                "key": _object_id(link_ref),
                "output_fields": "id,ticket_id,functionalci_id",
                "limit": 2,
            }
        )
    except Exception as exc:
        return IncidentAdapterResult("PENDING", "", "", reason=f"link reread exception: {type(exc).__name__}")
    return _match_link_response(response, ticket_id, functionalci_id, exact_single=True, expected_ref=_normalize_link_ref(link_ref))


def _match_link_response(
    response: dict[str, Any],
    ticket_id: str,
    functionalci_id: str,
    *,
    exact_single: bool,
    expected_ref: str | None = None,
) -> _LinkMatch | IncidentAdapterResult | None:
    if response.get("code") not in (0, "0"):
        return IncidentAdapterResult("PENDING", "", "", reason="link lookup returned error")
    objects_or_error = _objects_from_itop_response(response)
    if isinstance(objects_or_error, IncidentAdapterResult):
        return IncidentAdapterResult("PENDING", "", "", reason="link lookup response missing objects")
    objects = objects_or_error
    if objects is None:
        return None
    if not isinstance(objects, dict):
        return IncidentAdapterResult("PENDING", "", "", reason="link lookup response missing objects")
    if not objects:
        return None
    if len(objects) > 1:
        return IncidentAdapterResult("CONFLICT", "", "", reason="duplicate link objects")
    ref, obj = next(iter(objects.items()))
    normalized_ref = _normalize_link_ref(str(ref))
    if expected_ref is not None and normalized_ref != expected_ref:
        return IncidentAdapterResult("CONFLICT", "", "", reason="link reread returned unexpected ref")
    if not isinstance(obj, dict) or not isinstance(obj.get("fields"), dict):
        return IncidentAdapterResult("PENDING", "", "", reason="link lookup response missing fields")
    fields = obj["fields"]
    if "ticket_id" not in fields or "functionalci_id" not in fields:
        return IncidentAdapterResult("PENDING", "", "", reason="link lookup response missing required fields")
    if str(_field_id(fields.get("ticket_id"))) != str(ticket_id):
        return IncidentAdapterResult("CONFLICT", "", "", reason="link ticket mismatch")
    if str(_field_id(fields.get("functionalci_id"))) != str(functionalci_id):
        return IncidentAdapterResult("CONFLICT", "", "", reason="link CI mismatch")
    return _LinkMatch(normalized_ref, fields)


def _link_detail(
    ci_ref: FunctionalCIRef,
    status: str,
    reason: str,
    resolved_ci_ref: str | None = None,
    link_ref: str | None = None,
    *,
    error: dict[str, Any] | None = None,
) -> dict[str, Any]:
    detail: dict[str, Any] = {
        "status": status,
        "reason": reason,
        "ci_class": ci_ref.ci_class,
        "ci_name": ci_ref.name,
        "source": ci_ref.source,
    }
    if ci_ref.ref:
        detail["expected_ci_ref"] = ci_ref.ref
    if resolved_ci_ref:
        detail["ci_ref"] = resolved_ci_ref
    if link_ref:
        detail["link_ref"] = link_ref
    if error:
        detail["error"] = _bounded_diagnostic(error)
    return detail


def _match_from_response(
    response: dict[str, Any],
    marker: str,
    org_id: str | None,
    *,
    exact_single: bool,
    expected_ref: str | None = None,
) -> _IncidentMatch | IncidentAdapterResult | None:
    if response.get("code") not in (0, "0"):
        return IncidentAdapterResult("PENDING", "", marker, reason="lookup returned error")
    objects_or_error = _objects_from_itop_response(response)
    if isinstance(objects_or_error, IncidentAdapterResult):
        return IncidentAdapterResult("PENDING", "", marker, reason="lookup response missing objects")
    objects = objects_or_error
    if objects is None:
        return None
    if not isinstance(objects, dict):
        return IncidentAdapterResult("PENDING", "", marker, reason="lookup response missing objects")
    matches: list[_IncidentMatch] = []
    for ref, obj in objects.items():
        normalized_ref = _normalize_ref(str(ref))
        if expected_ref is not None and normalized_ref != expected_ref:
            return IncidentAdapterResult("CONFLICT", "", marker, reason="lookup returned unexpected Incident ref")
        if not isinstance(obj, dict) or not isinstance(obj.get("fields"), dict):
            return IncidentAdapterResult("PENDING", "", marker, reason="lookup response missing fields")
        fields = obj["fields"]
        required = ("title", "description", "org_id")
        if any(key not in fields for key in required):
            return IncidentAdapterResult("PENDING", "", marker, reason="lookup response missing required fields")
        title = str(fields.get("title") or "")
        description = str(fields.get("description") or "")
        title_has_marker = title.startswith(marker)
        description_has_marker = marker in description
        if title_has_marker != description_has_marker:
            return IncidentAdapterResult("CONFLICT", "", marker, reason="partial incident marker match")
        if not title_has_marker or not description_has_marker:
            continue
        if org_id is not None and str(fields.get("org_id")) != str(org_id):
            return IncidentAdapterResult("CONFLICT", "", marker, reason="incident marker found with unexpected org")
        matches.append(_IncidentMatch(normalized_ref, fields))
    if not matches:
        if exact_single and objects:
            return IncidentAdapterResult("CONFLICT", "", marker, reason="persisted incident_ref missing exact marker")
        return None
    if len(matches) > 1 and not exact_single:
        return IncidentAdapterResult("CONFLICT", "", marker, reason="multiple incidents with marker")
    return matches[0]


def _objects_from_itop_response(response: dict[str, Any]) -> dict[str, Any] | None | IncidentAdapterResult:
    """Return iTop objects, accepting the live API's explicit empty-result shape.

    iTop 3.2 returns ``{"code": 0, "message": "Found: 0", "objects": null}``
    for some zero-result ``core/get`` queries. Treat only that explicit shape
    as an empty result; missing ``objects`` or any other non-dict value remains
    ambiguous and fail-closed.
    """
    if "objects" not in response:
        return IncidentAdapterResult("PENDING", "", "", reason="lookup response missing objects")
    objects = response.get("objects")
    if isinstance(objects, dict):
        return objects
    if objects is None and str(response.get("message") or "").strip() == "Found: 0":
        return None
    return IncidentAdapterResult("PENDING", "", "", reason="lookup response missing objects")


def _single_response_ref(response: dict[str, Any]) -> str | None:
    objects = response.get("objects") or {}
    if len(objects) != 1:
        return None
    return str(next(iter(objects.keys())))


def _object_id(ref: str) -> str:
    return ref.rsplit("::", 1)[-1] if "::" in ref else ref


def _external_key_query(ref: str, *, allowed_classes: set[str]) -> str:
    """Build an unambiguous iTop REST external-key lookup for a concrete class.

    ``ticket_id`` and ``functionalci_id`` target abstract iTop classes. A bare
    numeric id is therefore resolved against ``Ticket``/``FunctionalCI`` and
    can be hidden even when the caller can read the concrete child object.
    Pinning the concrete allowlisted class in OQL preserves those grants and
    avoids broad read rights on the abstract parents.
    """
    if "::" not in ref:
        raise ValueError("external-key ref must include a concrete class")
    class_name, object_id = ref.rsplit("::", 1)
    if class_name not in allowed_classes or not object_id.isdigit() or int(object_id) < 1:
        raise ValueError("external-key ref is not allowlisted or numeric")
    return f"SELECT {class_name} WHERE id = {int(object_id)}"


def _link_create_fields(incident_ref: str, ci_ref: str) -> dict[str, str]:
    return {
        "ticket_id": _external_key_query(incident_ref, allowed_classes={INCIDENT_CLASS}),
        "functionalci_id": _external_key_query(
            ci_ref,
            allowed_classes={"MFHDockerStack", "MFHDockerService"},
        ),
    }


def _normalize_ref(ref: str) -> str:
    return ref if "::" in ref else f"{INCIDENT_CLASS}::{ref}"


def _normalize_link_ref(ref: str) -> str:
    return ref if "::" in ref else f"{LINK_CLASS}::{ref}"


def _application_error_diagnostic(response: dict[str, Any]) -> dict[str, Any]:
    message = str(response.get("message") or "")[:MAX_ITOP_MESSAGE_SCAN]
    lowered = message.lower()
    summary = "unclassified_application_error"
    classifiers = (
        (("not enough right", "permission", "not allowed", "access denied", "forbidden"), "permission_denied"),
        (("mandatory", "required", "missing"), "missing_required_field"),
        (("invalid", "not a valid", "bad value"), "invalid_field_value"),
        (("duplicate", "already exists", "uniqueness"), "duplicate_object"),
        (("not found", "unknown object", "does not exist"), "object_not_found"),
    )
    for fragments, candidate in classifiers:
        if any(fragment in lowered for fragment in fragments):
            summary = candidate
            break
    diagnostic: dict[str, Any] = {
        "category": "application_error",
        "code": _safe_scalar(response.get("code"), "unknown"),
        "summary": summary,
    }
    if message:
        diagnostic["message_fingerprint"] = hashlib.sha256(message.encode("utf-8")).hexdigest()[:16]
        fields = sorted(
            field
            for field in _SAFE_FIELD_NAMES
            if re.search(rf"(?<![A-Za-z0-9_]){re.escape(field)}(?![A-Za-z0-9_])", message, re.IGNORECASE)
        )
        if fields:
            diagnostic["field_names"] = fields
    return _bounded_diagnostic(diagnostic)


def _incomplete_response_diagnostic(response: dict[str, Any], summary: str) -> dict[str, Any]:
    safe_keys = sorted(str(key) for key in response if str(key) in {"code", "message", "objects"})
    return _bounded_diagnostic(
        {
            "category": "incomplete_response",
            "summary": summary,
            "response_keys": safe_keys,
        }
    )


def _exception_diagnostic(exc: Exception) -> dict[str, Any]:
    if isinstance(exc, ItopClientError):
        return _bounded_diagnostic(exc.diagnostic)
    name = re.sub(r"[^A-Za-z0-9_]", "", type(exc).__name__)[:64] or "Exception"
    category = "timeout" if isinstance(exc, (TimeoutError, socket.timeout)) else "client_exception"
    summary = "request_outcome_unknown" if category == "timeout" else "unclassified_client_exception"
    return _bounded_diagnostic(
        {"category": category, "summary": summary, "exception_type": name}
    )


def _bounded_diagnostic(value: dict[str, Any]) -> dict[str, Any]:
    allowed = {
        "category",
        "code",
        "exception_type",
        "field_names",
        "http_status",
        "message_fingerprint",
        "response_fingerprint",
        "response_keys",
        "response_type",
        "summary",
    }
    result: dict[str, Any] = {}
    for key in sorted(allowed.intersection(value)):
        item = value[key]
        if isinstance(item, list):
            result[key] = [str(part)[:64] for part in item[:16]]
        elif isinstance(item, (int, float, bool)) or item is None:
            result[key] = item
        else:
            result[key] = str(item)[:MAX_DIAGNOSTIC_TEXT]
    return result


def _format_diagnostic(diagnostic: dict[str, Any]) -> str:
    safe = _bounded_diagnostic(diagnostic)
    parts = [f"category={safe.get('category', 'unknown')}"]
    for key in ("code", "http_status", "summary", "exception_type"):
        if key in safe:
            parts.append(f"{key}={safe[key]}")
    return ",".join(parts)[:MAX_DIAGNOSTIC_TEXT]


def _safe_scalar(value: Any, default: str) -> str:
    if isinstance(value, (str, int, float, bool)):
        text = str(value)
        if re.fullmatch(r"[A-Za-z0-9_.:-]{1,32}", text):
            return text
    return default


def _link_key(incident_ref: str, ci_ref: str) -> str:
    return f"{_normalize_ref(incident_ref)}->{ci_ref}"


def _field_id(value: Any) -> str:
    if isinstance(value, dict):
        for key in ("id", "key", "value"):
            if value.get(key) is not None:
                return str(value[key])
        return ""
    text = str(value or "")
    return text.rsplit("::", 1)[-1] if "::" in text else text


def _oql_quote(value: str) -> str:
    return value.replace("\\", "\\\\").replace("'", "\\'")


def _fit(value: str, limit: int) -> str:
    return value if len(value) <= limit else value[: limit - 3] + "..."
