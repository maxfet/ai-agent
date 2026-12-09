"""Durable episode identity and write-intent ledger for Path B.

This module is intentionally independent from ``agent_verdicts.jsonl``:
verdicts are telemetry, while this state is the fail-closed source of truth
for Incident write intent. It performs no iTop calls.
"""

from __future__ import annotations

import fcntl
import hashlib
import json
import os
import re
import tempfile
import uuid
from contextlib import contextmanager
from dataclasses import dataclass, asdict
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterator

from .episode_fingerprint import episode_fingerprint
from .llm import LLMAnalysis
from .sift import EventCluster

SCHEMA_VERSION = 1
RECOVERY_CONCLUSIONS = {
    "object_found",
    "conflict",
    "insufficient_visibility",
    "absence_not_proven",
    "absence_proven",
}
RECOVERY_AUTHORITATIVE_EVIDENCE_KINDS = {
    "itop_rejection_before_commit",
    "itop_transaction_rollback",
    "authoritative_server_audit",
}
RECOVERY_SAFE_REF = re.compile(r"^[A-Za-z0-9._:/#@-]{1,200}$")
DEFAULT_ROOT = Path(os.environ.get("AI_AGENT_INCIDENT_LEDGER_ROOT", "/mnt/glusterfs/data/ai-agent"))
DEFAULT_STATE_PATH = Path(
    os.environ.get("AI_AGENT_INCIDENT_STATE_PATH", str(DEFAULT_ROOT / "incident_episodes.json"))
)
DEFAULT_LEDGER_PATH = Path(
    os.environ.get("AI_AGENT_INCIDENT_LEDGER_PATH", str(DEFAULT_ROOT / "incident_write_ledger.jsonl"))
)
DEFAULT_LOCK_PATH = Path(
    os.environ.get("AI_AGENT_INCIDENT_LOCK_PATH", str(DEFAULT_ROOT / "incident_write_ledger.lock"))
)
_TERMINAL_STATUSES = {"resolved", "closed"}


class IncidentLedgerError(RuntimeError):
    """Fail-closed persistence error."""


@dataclass(frozen=True)
class EpisodeRecord:
    episode_id: str
    pattern_fingerprint: str
    status: str
    created_at: str
    updated_at: str
    source_first_seen: str | None
    source_last_seen: str | None
    source_time_reliable: bool
    trigger: str
    origin_host: str
    noise_class: str
    stack_name: str | None
    service_name: str | None
    root_cause: str
    summary: str = ""
    severity: str = ""
    suggested_title: str = ""
    root_cause_description: str = ""
    incident_ref: str | None = None
    incident_create_maybe_sent: bool = False
    pending_link_create_intent: tuple[str, ...] = ()
    link_create_maybe_sent: tuple[str, ...] = ()


class IncidentEpisodeStore:
    def __init__(
        self,
        *,
        state_path: Path = DEFAULT_STATE_PATH,
        ledger_path: Path = DEFAULT_LEDGER_PATH,
        lock_path: Path = DEFAULT_LOCK_PATH,
    ) -> None:
        self.state_path = state_path
        self.ledger_path = ledger_path
        self.lock_path = lock_path

    @contextmanager
    def locked(self) -> Iterator[None]:
        try:
            self.lock_path.parent.mkdir(parents=True, exist_ok=True)
            fd = os.open(self.lock_path, os.O_CREAT | os.O_RDWR, 0o600)
        except OSError as exc:
            raise IncidentLedgerError(f"cannot acquire incident ledger lock: {exc}") from exc
        try:
            fcntl.flock(fd, fcntl.LOCK_EX)
            yield
        finally:
            fcntl.flock(fd, fcntl.LOCK_UN)
            os.close(fd)

    def record_classification_work(self, cluster, reason, trigger, *, pending):
        """Retain incomplete input for explicit recovery; never retries iTop."""
        key = episode_fingerprint(cluster)
        if not pending and not self.state_path.exists():
            return
        with self.locked():
            state = self._load_state()
            work = state.get("classification_backlog", {})
            if not isinstance(work, dict):
                raise IncidentLedgerError("invalid classification backlog")
            previous = work.get(key)
            if not pending and not previous:
                return
            if previous and not isinstance(previous, dict):
                raise IncidentLedgerError("invalid classification backlog entry")
            payload = asdict(cluster)
            for k, v in payload.items():
                if isinstance(v, datetime):
                    payload[k] = _dt_to_iso(v)
            state["classification_backlog"] = work
            work[key] = {
                "status": "PENDING" if pending else "RESOLVED",
                "reason": reason, "trigger": trigger, "cluster": _sanitize_value(payload),
                "first_recorded": (previous or {}).get("first_recorded", _utc_now()),
                "updated_at": _utc_now(),
                "observations": (previous or {}).get("observations", 0) + 1,
            }
            self._commit_work_state(state, {"event": "CLASSIFICATION_WORK_RECORDED",
                "work_key": key, "status": work[key]["status"], "reason": reason})

    def classification_backlog(self):
        """Explicit recovery input, not an automatically replayed work queue."""
        with self.locked():
            state = self._load_state()
            return {k: v for k, v in state.get("classification_backlog", {}).items()
                    if v.get("status") == "PENDING"}

    def record_acquisition(self, coverage):
        """Persist incomplete exact ranges and coverage without write intents.

        A later successful overlapping query does not erase older incomplete
        ranges: only explicit recovery may retire those records.
        """
        with self.locked():
            state = self._load_state()
            history = state.setdefault("acquisition_backlog", {})
            for item in coverage.get("incomplete_ranges", []):
                key = _hash_payload(item)
                history[key] = item
            state["last_acquisition"] = coverage
            self._commit_work_state(state, {"event": "ACQUISITION_RECORDED",
                "complete": coverage.get("complete", False),
                "incomplete_ranges": len(coverage.get("incomplete_ranges", []))})

    def propose_correlations(self, cluster, episode):
        """Same CI + overlapping source time is a review hint, never a merge.

        Legacy episodes lacking source identity/time remain independent. Names
        of LLM causes alone are not causal evidence. No Incident/link mutation.
        """
        if (not cluster.service_name or cluster.service_name.startswith("unknown")
                or not episode.source_time_reliable):
            return []
        family = _review_family(episode.root_cause)
        if family is None:
            return []
        related = []
        with self.locked():
            state = self._load_state()
            for other in state["episodes"].values():
                if (other["episode_id"] == episode.episode_id
                        or other.get("status") in _TERMINAL_STATUSES
                        or not other.get("source_time_reliable")
                        or other.get("origin_host") != cluster.origin_host
                        or other.get("service_name") != cluster.service_name
                        or other.get("stack_name") != cluster.stack_name
                        or other.get("source_type") != cluster.source_type
                        or other.get("app") != cluster.app
                        or other.get("component") != cluster.component
                        or _review_family(other.get("root_cause", "")) != family):
                    continue
                a, b = _parse_iso(other.get("source_first_seen")), _parse_iso(other.get("source_last_seen"))
                if a and b and cluster.source_first_seen <= b and a <= cluster.source_last_seen:
                    related.append(other["episode_id"])
            if related:
                state.setdefault("correlation_proposals", {})[episode.episode_id] = {
                    "related_episode_ids": sorted(related),
                    "reason": "same_ci_overlapping_source_time_causality_unproven",
                    "status": "REQUIRES_HUMAN_REVIEW",
                }
                # Not an episode outcome: keep original status and write-intent
                # audit chain intact, and do not claim remote confirmation.
                self._commit_work_state(state, {"event": "CORRELATION_PROPOSED",
                    "proposal_episode_id": episode.episode_id, "related_episode_ids": sorted(related)})
        return sorted(related)

    def get_or_create_episode(
        self,
        cluster: EventCluster,
        analysis: LLMAnalysis,
        *,
        trigger: str,
    ) -> EpisodeRecord:
        """Return the active episode for this pattern, or create one durably.

        A new recurrence is deliberately not inferred from a repeated pattern
        alone. If a previous episode is terminal, this method requires source
        event time to be available and newer than the terminal time; otherwise
        it records a pending Human decision and raises.
        """
        pattern = episode_fingerprint(cluster)
        now = _utc_now()
        source_first = _dt_to_iso(cluster.source_first_seen)
        source_last = _dt_to_iso(cluster.source_last_seen)
        source_time_reliable = bool(
            cluster.event_count > 0
            and cluster.source_first_seen
            and cluster.source_last_seen
            and cluster.source_timestamp_count == cluster.event_count
        )

        with self.locked():
            state = self._load_state()
            active_id = (state["patterns"].get(pattern) or {}).get("active_episode_id")
            if active_id:
                episode = state["episodes"].get(active_id)
                if not isinstance(episode, dict):
                    raise IncidentLedgerError(f"active episode {active_id} missing from ledger state")
                if str(episode.get("status")) not in _TERMINAL_STATUSES:
                    episode["updated_at"] = now
                    episode["source_last_seen"] = _max_iso(episode.get("source_last_seen"), source_last)
                    state["episodes"][active_id] = episode
                    self._commit_state_and_event(
                        state,
                        {
                            "event": "EPISODE_REUSED",
                            "episode_id": active_id,
                            "pattern_fingerprint": pattern,
                            "trigger": trigger,
                            "source_last_seen": episode.get("source_last_seen"),
                        },
                    )
                    return _record_from_dict(episode)
                terminal_at = episode.get("terminal_at") or episode.get("updated_at")
                if not source_time_reliable or not _is_after(source_first, terminal_at):
                    self._commit_state_and_event(
                        state,
                        {
                            "event": "RECURRENCE_PENDING",
                            "episode_id": active_id,
                            "pattern_fingerprint": pattern,
                            "trigger": trigger,
                            "reason": "missing_or_not_newer_source_timestamp",
                        }
                    )
                    raise IncidentLedgerError(
                        "recurrence requires terminal evidence and a source event newer than terminal_at"
                    )

            episode_id = str(uuid.uuid4())
            record = {
                "episode_id": episode_id,
                "pattern_fingerprint": pattern,
                "status": "NEW",
                "created_at": now,
                "updated_at": now,
                "source_first_seen": source_first,
                "source_last_seen": source_last,
                "source_time_reliable": source_time_reliable,
                "trigger": trigger,
                "origin_host": _clean(cluster.origin_host),
                "noise_class": _clean(cluster.noise_class),
                "stack_name": _clean_optional(cluster.stack_name),
                "service_name": _clean_optional(cluster.service_name),
                "source_type": cluster.source_type,
                "app": cluster.app,
                "component": cluster.component,
                "root_cause": _clean(analysis.root_cause),
                "summary": _clean(analysis.summary),
                "severity": _clean(analysis.severity),
                "suggested_title": _clean(analysis.suggested_title),
                "root_cause_description": _clean(analysis.root_cause_description),
                "incident_ref": None,
            }
            state["episodes"][episode_id] = record
            state["patterns"][pattern] = {"active_episode_id": episode_id}
            self._commit_state_and_event(
                state,
                {
                    "event": "EPISODE_CREATED",
                    "episode_id": episode_id,
                    "pattern_fingerprint": pattern,
                    "status": "NEW",
                    "trigger": trigger,
                    "source_time_reliable": source_time_reliable,
                },
            )
            return _record_from_dict(record)

    def record_intent(self, episode_id: str, operation: str, fields: dict[str, Any]) -> None:
        """Persist a sanitized write intent before any mutating iTop call."""
        with self.locked():
            self.record_intent_locked(episode_id, operation, fields)

    def get_episode(self, episode_id: str) -> EpisodeRecord:
        """Read one episode after validating JSON state and JSONL audit."""
        with self.locked():
            return self.get_episode_locked(episode_id)

    def audit_events(self, episode_id: str) -> list[dict[str, Any]]:
        """Return sanitized audit events for one episode after full validation."""
        with self.locked():
            state = self._load_state()
            if episode_id not in state["episodes"]:
                raise IncidentLedgerError(f"unknown episode_id {episode_id}")
            return [
                record
                for record in self._read_audit_records()
                if str(record.get("episode_id") or "") == episode_id
            ]

    def recovery_snapshot(self, episode_id: str) -> dict[str, Any]:
        """Return the immutable fields a Human recovery review must pin."""
        with self.locked():
            state = self._load_state()
            episode = state["episodes"].get(episode_id)
            if not isinstance(episode, dict):
                raise IncidentLedgerError(f"unknown episode_id {episode_id}")
            return {
                "episode_id": episode_id,
                "status": str(episode.get("status") or ""),
                "incident_ref": episode.get("incident_ref"),
                "incident_create_maybe_sent": bool(
                    episode.get("incident_create_maybe_sent")
                ),
                "pending_link_create_intent": _string_list(
                    episode.get("pending_link_create_intent")
                ),
                "link_create_maybe_sent": _string_list(
                    episode.get("link_create_maybe_sent")
                ),
                "last_audit_seq": episode.get("last_audit_seq"),
                "last_audit_hash": episode.get("last_audit_hash"),
            }

    def exceptional_retry_snapshot(self, episode_id: str) -> dict[str, Any]:
        """Return one consistent, read-only snapshot for retry preparation."""
        with self.locked():
            state = self._load_state()
            episode = state["episodes"].get(episode_id)
            if not isinstance(episode, dict):
                raise IncidentLedgerError(f"unknown episode_id {episode_id}")
            records = [
                record
                for record in self._read_audit_records()
                if str(record.get("episode_id") or "") == episode_id
            ]
            create_intents = [
                record
                for record in records
                if record.get("event") == "WRITE_INTENT"
                and record.get("operation") == "CREATE_INCIDENT"
            ]
            latest = records[-1] if records else {}
            return {
                "episode_id": episode_id,
                "status": str(episode.get("status") or ""),
                "incident_ref": episode.get("incident_ref"),
                "incident_create_maybe_sent": bool(
                    episode.get("incident_create_maybe_sent")
                ),
                "exceptional_retry_attempted": bool(
                    episode.get("exceptional_retry_attempted")
                ),
                "last_audit_seq": episode.get("last_audit_seq"),
                "last_audit_hash": episode.get("last_audit_hash"),
                "create_intent_count": len(create_intents),
                "original_intent_hash": (
                    create_intents[0].get("intent_hash")
                    if len(create_intents) == 1
                    else None
                ),
                "original_intent_fields": (
                    create_intents[0].get("intent_fields")
                    if len(create_intents) == 1
                    else None
                ),
                "latest_event": latest.get("event"),
                "review_decision_id": (
                    latest.get("decision_id")
                    if latest.get("event") == "RECOVERY_REVIEW"
                    else None
                ),
                "review_conclusion": (
                    latest.get("conclusion")
                    if latest.get("event") == "RECOVERY_REVIEW"
                    else None
                ),
            }

    def link_recovery_snapshot(self, episode_id: str) -> dict[str, Any]:
        """Return the pinned state for a Human-controlled link-only recovery."""
        with self.locked():
            state = self._load_state()
            episode = state["episodes"].get(episode_id)
            if not isinstance(episode, dict):
                raise IncidentLedgerError(f"unknown episode_id {episode_id}")
            records = [
                record
                for record in self._read_audit_records()
                if str(record.get("episode_id") or "") == episode_id
            ]
            intent_hashes: dict[str, list[str]] = {}
            for record in records:
                if (
                    record.get("event") != "WRITE_INTENT"
                    or record.get("operation") != "CREATE_CI_LINK"
                ):
                    continue
                fields = record.get("intent_fields")
                link_key = str(fields.get("link_key") or "") if isinstance(fields, dict) else ""
                intent_hash = str(record.get("intent_hash") or "")
                if link_key and intent_hash:
                    intent_hashes.setdefault(link_key, []).append(intent_hash)
            consumed = sorted(
                str(record.get("link_key"))
                for record in records
                if record.get("event") == "LINK_RECOVERY_AUTHORIZATION_CONSUMED"
                and record.get("link_key")
            )
            return {
                "episode_id": episode_id,
                "status": str(episode.get("status") or ""),
                "incident_ref": episode.get("incident_ref"),
                "incident_create_maybe_sent": bool(
                    episode.get("incident_create_maybe_sent")
                ),
                "pending_link_create_intent": _string_list(
                    episode.get("pending_link_create_intent")
                ),
                "link_create_maybe_sent": _string_list(
                    episode.get("link_create_maybe_sent")
                ),
                "link_intent_hashes": intent_hashes,
                "consumed_link_keys": consumed,
                "last_audit_seq": episode.get("last_audit_seq"),
                "last_audit_hash": episode.get("last_audit_hash"),
            }

    def validate_link_recovery_locked(
        self,
        episode_id: str,
        *,
        expected_audit_seq: int,
        expected_audit_hash: str,
        incident_ref: str,
        authorized_link_keys: list[str],
        original_intent_hashes: dict[str, str],
        decision_id: str,
    ) -> None:
        """Validate one exact link-only recovery while the ledger is locked."""
        state = self._load_state()
        episode = state["episodes"].get(episode_id)
        if not isinstance(episode, dict):
            raise IncidentLedgerError(f"unknown episode_id {episode_id}")
        if episode.get("last_audit_seq") != expected_audit_seq or episode.get(
            "last_audit_hash"
        ) != expected_audit_hash:
            raise IncidentLedgerError("link recovery decision is stale")
        if str(episode.get("status") or "") != "LINKS_PENDING":
            raise IncidentLedgerError("link recovery requires LINKS_PENDING")
        if str(episode.get("incident_ref") or "") != incident_ref:
            raise IncidentLedgerError("link recovery incident_ref changed")
        if bool(episode.get("incident_create_maybe_sent")):
            raise IncidentLedgerError("link recovery cannot reconcile an uncertain Incident")
        maybe_links = set(_string_list(episode.get("link_create_maybe_sent")))
        if not authorized_link_keys or not set(authorized_link_keys).issubset(maybe_links):
            raise IncidentLedgerError("link recovery uncertain link set changed")
        if _string_list(episode.get("pending_link_create_intent")):
            raise IncidentLedgerError("link recovery has a pending unclassified link intent")

        records = [
            record
            for record in self._read_audit_records()
            if str(record.get("episode_id") or "") == episode_id
        ]
        if any(
            record.get("event") == "LINK_RECOVERY_AUTHORIZATION_CONSUMED"
            and (
                record.get("decision_id") == decision_id
                or record.get("link_key") in authorized_link_keys
            )
            for record in records
        ):
            raise IncidentLedgerError("link recovery authorization was already consumed")
        observed: dict[str, list[str]] = {}
        for record in records:
            if (
                record.get("event") != "WRITE_INTENT"
                or record.get("operation") != "CREATE_CI_LINK"
            ):
                continue
            fields = record.get("intent_fields")
            link_key = str(fields.get("link_key") or "") if isinstance(fields, dict) else ""
            if link_key:
                observed.setdefault(link_key, []).append(str(record.get("intent_hash") or ""))
        if set(original_intent_hashes) != set(authorized_link_keys):
            raise IncidentLedgerError("link recovery original intent set changed")
        for link_key, intent_hash in original_intent_hashes.items():
            if observed.get(link_key) != [intent_hash]:
                raise IncidentLedgerError("link recovery original intent hash changed")

    def consume_link_recovery_authorizations_locked(
        self,
        episode_id: str,
        *,
        expected_audit_seq: int,
        expected_audit_hash: str,
        incident_ref: str,
        authorized_link_keys: list[str],
        original_intent_hashes: dict[str, str],
        decision_id: str,
        reviewer: str,
        evidence_refs: list[str],
        expires_at: str,
        payload_fingerprint: str,
        mapping_fingerprint: str,
        code_revision: str,
        image_digest: str,
        intent_fields_by_key: dict[str, dict[str, Any]],
    ) -> None:
        """Consume each link authorization immediately before its new intent."""
        self.validate_link_recovery_locked(
            episode_id,
            expected_audit_seq=expected_audit_seq,
            expected_audit_hash=expected_audit_hash,
            incident_ref=incident_ref,
            authorized_link_keys=authorized_link_keys,
            original_intent_hashes=original_intent_hashes,
            decision_id=decision_id,
        )
        if set(intent_fields_by_key) != set(authorized_link_keys):
            raise IncidentLedgerError("link recovery intent set changed")
        for link_key in sorted(authorized_link_keys):
            state = self._load_state()
            episode = state["episodes"][episode_id]
            consumed = _string_list(episode.get("link_recovery_consumed"))
            episode["link_recovery_consumed"] = sorted(set(consumed + [link_key]))
            episode["updated_at"] = _utc_now()
            state["episodes"][episode_id] = episode
            self._commit_state_and_event(
                state,
                {
                    "event": "LINK_RECOVERY_AUTHORIZATION_CONSUMED",
                    "episode_id": episode_id,
                    "decision_id": decision_id,
                    "link_key": link_key,
                    "original_intent_hash": original_intent_hashes[link_key],
                    "incident_ref": incident_ref,
                    "reviewer": reviewer,
                    "evidence_refs": sorted(evidence_refs),
                    "decision_expires_at": expires_at,
                    "payload_fingerprint": payload_fingerprint,
                    "mapping_fingerprint": mapping_fingerprint,
                    "code_revision": code_revision,
                    "image_digest": image_digest,
                },
            )
            self.record_intent_with_context_locked(
                episode_id,
                "CREATE_CI_LINK",
                intent_fields_by_key[link_key],
                intent_context={"recovery_decision_id": decision_id},
            )

    def record_recovery_review(
        self,
        episode_id: str,
        *,
        expected_audit_seq: int,
        expected_audit_hash: str,
        decision_id: str,
        conclusion: str,
        reviewer: str,
        evidence_refs: list[str],
        authoritative_evidence_kind: str | None = None,
        authoritative_evidence_ref: str | None = None,
    ) -> dict[str, Any]:
        """Append a Human review without clearing uncertainty or allowing retry."""
        if conclusion not in RECOVERY_CONCLUSIONS:
            raise IncidentLedgerError("recovery conclusion is not allowlisted")
        try:
            parsed_decision_id = uuid.UUID(decision_id)
        except ValueError as exc:
            raise IncidentLedgerError("recovery decision_id must be a UUID") from exc
        if str(parsed_decision_id) != decision_id:
            raise IncidentLedgerError("recovery decision_id must be a canonical UUID")
        if not RECOVERY_SAFE_REF.fullmatch(reviewer):
            raise IncidentLedgerError("recovery reviewer is invalid")
        if not 2 <= len(evidence_refs) <= 8 or any(
            not RECOVERY_SAFE_REF.fullmatch(item) for item in evidence_refs
        ):
            raise IncidentLedgerError("recovery evidence_refs are invalid")
        if conclusion == "absence_proven":
            if (
                authoritative_evidence_kind
                not in RECOVERY_AUTHORITATIVE_EVIDENCE_KINDS
                or not RECOVERY_SAFE_REF.fullmatch(authoritative_evidence_ref or "")
            ):
                raise IncidentLedgerError(
                    "absence_proven requires authoritative non-lookup evidence"
                )
        elif authoritative_evidence_kind is not None or authoritative_evidence_ref is not None:
            raise IncidentLedgerError(
                "authoritative evidence is accepted only for absence_proven"
            )
        with self.locked():
            state = self._load_state()
            episode = state["episodes"].get(episode_id)
            if not isinstance(episode, dict):
                raise IncidentLedgerError(f"unknown episode_id {episode_id}")
            if str(episode.get("status") or "") != "UNCERTAIN":
                raise IncidentLedgerError("recovery review requires status UNCERTAIN")
            if not bool(episode.get("incident_create_maybe_sent")):
                raise IncidentLedgerError(
                    "recovery review requires incident_create_maybe_sent=true"
                )
            if episode.get("last_audit_seq") != expected_audit_seq or episode.get(
                "last_audit_hash"
            ) != expected_audit_hash:
                raise IncidentLedgerError(
                    "recovery review is stale: audit revision changed"
                )
            records = self._read_audit_records()
            if any(
                record.get("event") == "RECOVERY_REVIEW"
                and record.get("decision_id") == decision_id
                for record in records
            ):
                raise IncidentLedgerError("recovery decision_id already recorded")
            event = {
                "event": "RECOVERY_REVIEW",
                "episode_id": episode_id,
                "decision_id": decision_id,
                "conclusion": conclusion,
                "reviewer": reviewer,
                "evidence_refs": evidence_refs,
                "authoritative_evidence_kind": authoritative_evidence_kind,
                "authoritative_evidence_ref": authoritative_evidence_ref,
                "retry_authorized": False,
                "incident_create_maybe_sent": True,
                "reviewed_audit_seq": expected_audit_seq,
                "reviewed_audit_hash": expected_audit_hash,
            }
            self._commit_state_and_event(state, event)
            updated = state["episodes"][episode_id]
            return {
                "episode_id": episode_id,
                "status": str(updated.get("status") or ""),
                "incident_create_maybe_sent": bool(
                    updated.get("incident_create_maybe_sent")
                ),
                "last_audit_seq": updated.get("last_audit_seq"),
                "last_audit_hash": updated.get("last_audit_hash"),
                "decision_id": decision_id,
                "conclusion": conclusion,
                "retry_authorized": False,
            }

    def record_intent_locked(self, episode_id: str, operation: str, fields: dict[str, Any]) -> None:
        """Persist a write intent while the caller holds ``locked()``."""
        self.record_intent_with_context_locked(episode_id, operation, fields)

    def record_intent_with_context_locked(
        self,
        episode_id: str,
        operation: str,
        fields: dict[str, Any],
        *,
        intent_context: dict[str, Any] | None = None,
    ) -> None:
        """Persist an intent plus bounded audit-only attempt metadata."""
        state = self._load_state()
        episode = state["episodes"].get(episode_id)
        if not isinstance(episode, dict):
            raise IncidentLedgerError(f"unknown episode_id {episode_id}")
        episode["status"] = f"{operation}_INTENT"
        episode["updated_at"] = _utc_now()
        clean_fields = _sanitize_value(fields)
        if operation == "CREATE_CI_LINK" and isinstance(clean_fields, dict):
            pending = _string_list(episode.get("pending_link_create_intent"))
            link_key = str(clean_fields.get("link_key") or "").strip()
            if link_key:
                episode["pending_link_create_intent"] = sorted(set(pending + [link_key]))
        state["episodes"][episode_id] = episode
        event = {
            "event": "WRITE_INTENT",
            "episode_id": episode_id,
            "operation": operation,
            "field_keys": sorted(fields.keys()),
            "intent_hash": _hash_payload(clean_fields),
            "intent_fields": clean_fields,
        }
        if intent_context:
            event["attempt"] = _sanitize_value(intent_context)
        self._commit_state_and_event(state, event)

    def validate_exceptional_retry_locked(
        self,
        episode_id: str,
        *,
        expected_audit_seq: int,
        expected_audit_hash: str,
        review_decision_id: str,
        original_intent_hash: str,
    ) -> None:
        """Validate a one-shot retry decision against the current ledger revision."""
        state = self._load_state()
        episode = state["episodes"].get(episode_id)
        if not isinstance(episode, dict):
            raise IncidentLedgerError(f"unknown episode_id {episode_id}")
        if episode.get("last_audit_seq") != expected_audit_seq or episode.get(
            "last_audit_hash"
        ) != expected_audit_hash:
            raise IncidentLedgerError("exceptional retry decision is stale")
        if str(episode.get("status") or "") != "UNCERTAIN" or not bool(
            episode.get("incident_create_maybe_sent")
        ):
            raise IncidentLedgerError(
                "exceptional retry requires UNCERTAIN with incident_create_maybe_sent=true"
            )
        if episode.get("incident_ref"):
            raise IncidentLedgerError("exceptional retry denied: incident_ref already present")
        if episode.get("exceptional_retry_attempted"):
            raise IncidentLedgerError("exceptional retry was already consumed for this episode")

        records = [
            record
            for record in self._read_audit_records()
            if str(record.get("episode_id") or "") == episode_id
        ]
        create_intents = [
            record
            for record in records
            if record.get("event") == "WRITE_INTENT"
            and record.get("operation") == "CREATE_INCIDENT"
        ]
        if len(create_intents) != 1:
            raise IncidentLedgerError(
                "exceptional retry requires exactly one original create intent"
            )
        if create_intents[0].get("intent_hash") != original_intent_hash:
            raise IncidentLedgerError("exceptional retry original intent hash mismatch")
        if not records or records[-1].get("event") != "RECOVERY_REVIEW":
            raise IncidentLedgerError(
                "exceptional retry requires the latest event to be a recovery review"
            )
        review = records[-1]
        if review.get("decision_id") != review_decision_id:
            raise IncidentLedgerError("exceptional retry recovery review mismatch")
        if review.get("conclusion") != "absence_not_proven":
            raise IncidentLedgerError(
                "exceptional retry requires conclusion absence_not_proven"
            )
        if review.get("retry_authorized") is not False:
            raise IncidentLedgerError("recovery review must not authorize retry")

    def consume_exceptional_retry_locked(
        self,
        episode_id: str,
        *,
        expected_audit_seq: int,
        expected_audit_hash: str,
        review_decision_id: str,
        original_intent_hash: str,
        retry_decision_id: str,
        payload_fingerprint: str,
        mapping_fingerprint: str,
        resolved_ci_refs: list[str],
        code_revision: str,
        image_digest: str,
        reviewer: str,
        evidence_refs: list[str],
        expires_at: str,
    ) -> None:
        """Durably consume the sole exceptional retry before any new create."""
        self.validate_exceptional_retry_locked(
            episode_id,
            expected_audit_seq=expected_audit_seq,
            expected_audit_hash=expected_audit_hash,
            review_decision_id=review_decision_id,
            original_intent_hash=original_intent_hash,
        )
        state = self._load_state()
        episode = state["episodes"][episode_id]
        episode["exceptional_retry_attempted"] = True
        episode["exceptional_retry_decision_id"] = retry_decision_id
        episode["original_incident_create_maybe_sent"] = True
        episode["updated_at"] = _utc_now()
        state["episodes"][episode_id] = episode
        self._commit_state_and_event(
            state,
            {
                "event": "EXCEPTIONAL_RETRY_AUTHORIZATION_CONSUMED",
                "episode_id": episode_id,
                "retry_decision_id": retry_decision_id,
                "review_decision_id": review_decision_id,
                "reviewer": reviewer,
                "evidence_refs": sorted(evidence_refs),
                "decision_expires_at": expires_at,
                "accepted_conclusion": "absence_not_proven",
                "residual_duplicate_risk_accepted": True,
                "original_intent_hash": original_intent_hash,
                "payload_fingerprint": payload_fingerprint,
                "mapping_fingerprint": mapping_fingerprint,
                "resolved_ci_refs": sorted(resolved_ci_refs),
                "code_revision": code_revision,
                "image_digest": image_digest,
                "attempt_number": 2,
            },
        )

    def record_outcome(self, episode_id: str, status: str, fields: dict[str, Any]) -> None:
        """Persist a sanitized episode outcome."""
        with self.locked():
            self.record_outcome_locked(episode_id, status, fields)

    def record_outcome_locked(
        self, episode_id: str, status: str, fields: dict[str, Any], *,
        notification_opt_in: bool = False,
    ) -> None:
        """Persist an outcome while the caller holds ``locked()``."""
        state = self._load_state()
        episode = state["episodes"].get(episode_id)
        if not isinstance(episode, dict):
            raise IncidentLedgerError(f"unknown episode_id {episode_id}")
        clean_fields = _sanitize_value(fields)
        episode["status"] = status
        episode["updated_at"] = _utc_now()
        if episode.get("incident_create_maybe_sent"):
            episode["incident_create_maybe_sent"] = True
        if isinstance(clean_fields, dict) and clean_fields.get("incident_ref"):
            episode["incident_ref"] = clean_fields["incident_ref"]
        if isinstance(clean_fields, dict) and clean_fields.get("incident_create_maybe_sent"):
            episode["incident_create_maybe_sent"] = True
        existing_link_maybe = _string_list(episode.get("link_create_maybe_sent"))
        pending_link_intent = _string_list(episode.get("pending_link_create_intent"))
        new_link_maybe = _string_list(
            clean_fields.get("link_create_maybe_sent") if isinstance(clean_fields, dict) else None
        )
        confirmed_links = _string_list(
            clean_fields.get("link_create_confirmed") if isinstance(clean_fields, dict) else None
        )
        maybe_links = set(existing_link_maybe + new_link_maybe)
        pending_links = set(pending_link_intent)
        if status == "COMPLETE":
            pending_links.clear()
            maybe_links.difference_update(confirmed_links)
        else:
            pending_links.difference_update(confirmed_links)
            maybe_links.difference_update(confirmed_links)
            if status == "LINKS_PENDING":
                maybe_links.update(pending_links)
                pending_links.clear()
        if pending_links:
            episode["pending_link_create_intent"] = sorted(pending_links)
        else:
            episode.pop("pending_link_create_intent", None)
        if maybe_links:
            episode["link_create_maybe_sent"] = sorted(maybe_links)
        else:
            episode.pop("link_create_maybe_sent", None)
        event = {
            "event": status,
            "episode_id": episode_id,
            **(clean_fields if isinstance(clean_fields, dict) else {"detail": clean_fields}),
        }
        if notification_opt_in:
            if (status != "INCIDENT_CONFIRMED" or not isinstance(clean_fields, dict)
                    or clean_fields.get("source") != "post_create_reread"
                    or clean_fields.get("attempt_number", 1) != 1):
                raise IncidentLedgerError("notification opt-in requires first create/readback")
            severity = episode.get("severity")
            if severity in {"critical", "warning"}:
                payload = {"incident_ref": episode["incident_ref"],
                           "event_type": "incident_created", "severity": severity}
                event_id = notification_event_id(episode_id, payload["incident_ref"])
                _enroll_notification(episode, event_id, payload)
                # One commit persists both confirmation and outbox eligibility.
                event["notification_plan"] = {"outbox_version": 1, "event_id": event_id, **payload}
        state["episodes"][episode_id] = episode
        self._commit_state_and_event(state, event)

    def plan_notification_locked(
        self, episode_id: str, incident_ref: str, event_id: str, severity: str
    ) -> bool:
        """Record an offline intent, preserving Incident status; caller holds lock.

        Require the latest confirmation to be a normal create/readback, never a
        lookup or exceptional retry. No historical scan/backfill is performed.
        """
        state = self._load_state()
        episode = state["episodes"].get(episode_id)
        if not isinstance(episode, dict):
            raise IncidentLedgerError("notification episode missing")
        if episode.get("incident_ref") != incident_ref or episode.get("status") not in {
            "INCIDENT_CONFIRMED", "LINKS_PENDING", "COMPLETE"
        }:
            raise IncidentLedgerError("notification confirmation does not match ledger")
        records = self._read_audit_records()
        confirmations = [
            record for record in records
            if record.get("episode_id") == episode_id
            and record.get("event") == "INCIDENT_CONFIRMED"
        ]
        if not confirmations:
            raise IncidentLedgerError("notification confirmation audit missing")
        confirmation = confirmations[-1]
        if (confirmation.get("source") != "post_create_reread"
                or confirmation.get("incident_ref") != incident_ref
                or confirmation.get("attempt_number", 1) != 1):
            raise IncidentLedgerError("notification requires first create/readback provenance")
        if event_id in episode.get("notification_intents", {}):
            return False
        payload = {"incident_ref": incident_ref, "severity": severity,
                   "event_type": "incident_created"}
        _enroll_notification(episode, event_id, payload)
        self._commit_state_and_event(state, {"event": "NOTIFICATION_PLANNED",
            "episode_id": episode_id, "outbox_version": 1, "event_id": event_id, **payload})
        return True

    def notification_locked(self, episode_id: str, event_id: str) -> dict[str, Any]:
        """Inspect exactly one enrolled event under the existing lock, no scan."""
        if not isinstance(event_id, str) or not re.fullmatch(r"[0-9a-f]{64}", event_id):
            raise IncidentLedgerError("invalid notification event selection")
        state = self._load_state()
        episode = state["episodes"].get(episode_id)
        if not isinstance(episode, dict):
            raise IncidentLedgerError("notification episode missing")
        outbox = episode.get("notification_outbox", {})
        if event_id not in outbox:
            raise IncidentLedgerError("notification not enrolled; no historical backfill")
        return {**outbox[event_id]}

    def transition_notification_locked(
        self, episode_id: str, event_id: str, *, expected_attempt: int,
        operation: str, outcome: str | None = None,
    ) -> dict[str, Any]:
        """CAS-like transition for one event; caller holds lock through fake I/O."""
        state = self._load_state()
        episode = state["episodes"].get(episode_id)
        if not isinstance(episode, dict):
            raise IncidentLedgerError("notification episode missing")
        current = episode.get("notification_outbox", {}).get(event_id)
        if not isinstance(current, dict) or current.get("attempt") != expected_attempt:
            raise IncidentLedgerError("notification selection missing or stale")
        updated = _notification_transition(current, operation, outcome)
        episode["notification_outbox"][event_id] = updated
        self._commit_state_and_event(state, {
            "event": "NOTIFICATION_STATE", "episode_id": episode_id, "event_id": event_id,
            "previous_state": current["state"], "previous_attempt": current["attempt"],
            "operation": operation, "outcome": outcome,
            "state": updated["state"], "attempt": updated["attempt"],
        })
        return {**updated}

    def _assert_notification_history(
        self, state: dict[str, Any], records: list[dict[str, Any]]
    ) -> None:
        """Replay only notification metadata; legacy intents remain unenrolled."""
        intents: dict[str, dict[str, Any]] = {}
        outboxes: dict[str, dict[str, Any]] = {}
        for record in records:
            kind = record.get("event")
            atomic = record.get("notification_plan")
            if kind not in {"NOTIFICATION_PLANNED", "NOTIFICATION_STATE"} and atomic is None:
                continue
            body = {k: v for k, v in record.items() if k not in {"timestamp", "audit_hash"}}
            if record.get("audit_hash") != _hash_payload(body):
                raise IncidentLedgerError("notification audit hash mismatch")
            episode_id = record.get("episode_id")
            if episode_id not in state["episodes"]:
                raise IncidentLedgerError("notification audit references unknown episode")
            episode_intents = intents.setdefault(episode_id, {})
            outbox = outboxes.setdefault(episode_id, {})
            plan = record if kind == "NOTIFICATION_PLANNED" else atomic
            if plan is not None:
                if atomic is not None and (kind != "INCIDENT_CONFIRMED"
                        or record.get("source") != "post_create_reread"
                        or record.get("attempt_number", 1) != 1
                        or not isinstance(atomic, dict)
                        or atomic.get("incident_ref") != record.get("incident_ref")):
                    raise IncidentLedgerError("invalid atomic notification confirmation")
                if not isinstance(plan, dict):
                    raise IncidentLedgerError("malformed notification plan")
                event_id = plan.get("event_id")
                payload = {k: plan.get(k) for k in ("incident_ref", "event_type", "severity")}
                _validate_notification_payload(episode_id, event_id, payload)
                if event_id in episode_intents:
                    raise IncidentLedgerError("duplicate notification plan in audit")
                episode_intents[event_id] = payload
                version = plan.get("outbox_version")
                if version is not None:
                    if type(version) is not int or version != 1:
                        raise IncidentLedgerError("unknown notification outbox version")
                    outbox[event_id] = {**payload, "state": "PENDING", "attempt": 0}
            elif kind == "NOTIFICATION_STATE":
                event_id = record.get("event_id")
                current = outbox.get(event_id)
                if (not current or record.get("previous_state") != current["state"]
                        or record.get("previous_attempt") != current["attempt"]):
                    raise IncidentLedgerError("notification audit transition mismatch")
                updated = _notification_transition(current, record.get("operation"), record.get("outcome"))
                if record.get("state") != updated["state"] or record.get("attempt") != updated["attempt"]:
                    raise IncidentLedgerError("notification audit outcome mismatch")
                outbox[event_id] = updated
        for episode_id, episode in state["episodes"].items():
            if (episode.get("notification_intents", {}) != intents.get(episode_id, {})
                    or episode.get("notification_outbox", {}) != outboxes.get(episode_id, {})):
                raise IncidentLedgerError("notification state/audit mismatch")

    def get_episode_locked(self, episode_id: str) -> EpisodeRecord:
        """Read an episode while the caller holds ``locked()``."""
        state = self._load_state()
        episode = state["episodes"].get(episode_id)
        if not isinstance(episode, dict):
            raise IncidentLedgerError(f"unknown episode_id {episode_id}")
        return _record_from_dict(episode)

    def _load_state(self) -> dict[str, Any]:
        if not self.state_path.exists():
            if self.ledger_path.exists() and self.ledger_path.stat().st_size > 0:
                raise IncidentLedgerError(
                    "incident ledger state missing while audit ledger exists; manual recovery required"
                )
            return {"schema_version": SCHEMA_VERSION, "patterns": {}, "episodes": {}}
        try:
            state = json.loads(self.state_path.read_text(encoding="utf-8"))
        except (OSError, ValueError) as exc:
            raise IncidentLedgerError(f"incident ledger state unreadable/corrupt: {exc}") from exc
        if not isinstance(state, dict):
            raise IncidentLedgerError("incident ledger state is not an object")
        if state.get("schema_version") != SCHEMA_VERSION:
            raise IncidentLedgerError("unsupported incident ledger schema_version")
        if not isinstance(state.get("patterns"), dict) or not isinstance(state.get("episodes"), dict):
            raise IncidentLedgerError("incident ledger state missing patterns/episodes")
        audit_records: list[dict[str, Any]] = []
        if state["episodes"] or any(k in state for k in _WORK_KEYS):
            audit_records = self._read_audit_records()
        pending = state.get("pending_audit_event")
        if pending is not None:
            if (
                not isinstance(pending, dict)
                or not isinstance(pending.get("audit_hash"), str)
                or not isinstance(pending.get("audit_seq"), int)
            ):
                raise IncidentLedgerError("incident ledger state has malformed pending audit event")
            if not self._ledger_contains_audit_event(
                pending["audit_hash"],
                pending["audit_seq"],
                audit_records,
            ):
                raise IncidentLedgerError(
                    "incident ledger state has pending audit event missing from JSONL; manual recovery required"
                )
            state.pop("pending_audit_event", None)
            self._write_state(state)
        if state["episodes"] or any(k in state for k in _WORK_KEYS):
            self._assert_state_matches_audit_ledger(state, audit_records)
            self._assert_notification_history(state, audit_records)
        return state

    def _read_audit_records(self) -> list[dict[str, Any]]:
        if not self.ledger_path.exists() or self.ledger_path.stat().st_size == 0:
            raise IncidentLedgerError(
                "incident ledger state exists but audit JSONL is missing or empty; manual recovery required"
            )
        records: list[dict[str, Any]] = []
        try:
            with self.ledger_path.open("r", encoding="utf-8") as handle:
                for line in handle:
                    if not line.strip():
                        continue
                    record = json.loads(line)
                    if not isinstance(record, dict):
                        raise IncidentLedgerError("incident ledger JSONL record is not an object")
                    if record.get("schema_version") != SCHEMA_VERSION:
                        raise IncidentLedgerError("incident ledger JSONL has unsupported schema_version")
                    records.append(record)
        except ValueError as exc:
            raise IncidentLedgerError(f"incident ledger JSONL unreadable/corrupt: {exc}") from exc
        except OSError as exc:
            raise IncidentLedgerError(f"cannot read incident ledger JSONL: {exc}") from exc
        if not records:
            raise IncidentLedgerError(
                "incident ledger state exists but audit JSONL has no readable records; manual recovery required"
            )
        return records

    def _assert_state_matches_audit_ledger(
        self,
        state: dict[str, Any],
        audit_records: list[dict[str, Any]],
    ) -> None:
        if any(k in state for k in _WORK_KEYS):
            digest = _hash_payload(_work_payload(state))
            if state.get("work_state_hash") != digest or not any(
                record.get("audit_hash") == state.get("work_audit_hash")
                and record.get("work_state_hash") == digest
                and _hash_payload({k: v for k, v in record.items() if k not in {"audit_hash", "timestamp"}}) == record.get("audit_hash")
                for record in audit_records
            ):
                raise IncidentLedgerError("classification/acquisition work state audit mismatch")
        created = {
            str(record.get("episode_id"))
            for record in audit_records
            if record.get("event") == "EPISODE_CREATED" and record.get("episode_id")
        }
        intents = {
            (str(record.get("episode_id")), str(record.get("operation")))
            for record in audit_records
            if record.get("event") == "WRITE_INTENT" and record.get("episode_id")
        }
        outcomes = {
            (str(record.get("episode_id")), str(record.get("event")))
            for record in audit_records
            if record.get("episode_id") and record.get("event")
        }
        last_audit_event_by_episode: dict[str, tuple[int, str]] = {}
        for record in audit_records:
            episode_id = record.get("episode_id")
            audit_hash = record.get("audit_hash")
            audit_seq = record.get("audit_seq")
            if episode_id and isinstance(audit_hash, str) and isinstance(audit_seq, int):
                last_audit_event_by_episode[str(episode_id)] = (audit_seq, audit_hash)
        required_outcome_statuses = {
            "INCIDENT_CONFIRMED",
            "LINKS_PENDING",
            "COMPLETE",
            "UNCERTAIN",
            "CONFLICT",
            "PENDING",
        }
        for episode_id, episode in state["episodes"].items():
            if str(episode_id) not in created:
                raise IncidentLedgerError(
                    f"incident ledger JSONL missing EPISODE_CREATED for episode {episode_id}; "
                    "manual recovery required"
                )
            last_audit_hash = episode.get("last_audit_hash")
            last_audit_seq = episode.get("last_audit_seq")
            if not isinstance(last_audit_hash, str):
                raise IncidentLedgerError(
                    f"incident ledger state missing last_audit_hash for episode {episode_id}; "
                    "manual recovery required"
                )
            if not isinstance(last_audit_seq, int):
                raise IncidentLedgerError(
                    f"incident ledger state missing last_audit_seq for episode {episode_id}; "
                    "legacy ledger requires manual migration"
                )
            if last_audit_event_by_episode.get(str(episode_id)) != (last_audit_seq, last_audit_hash):
                raise IncidentLedgerError(
                    f"incident ledger JSONL missing latest audit event for episode {episode_id}; "
                    "manual recovery required"
                )
            status = str(episode.get("status") or "")
            if status.endswith("_INTENT"):
                operation = status.removesuffix("_INTENT")
                if (str(episode_id), operation) not in intents:
                    raise IncidentLedgerError(
                        f"incident ledger JSONL missing WRITE_INTENT {operation} for episode {episode_id}; "
                        "manual recovery required"
                    )
            if status in required_outcome_statuses and (str(episode_id), status) not in outcomes:
                raise IncidentLedgerError(
                    f"incident ledger JSONL missing {status} outcome for episode {episode_id}; "
                    "manual recovery required"
                )

    def _commit_work_state(self, state, event):
        payload = _work_payload(state)
        digest = _hash_payload(payload)
        event = _sanitize_value({**event, "work_state_hash": digest, "audit_seq": 0})
        state["work_state_hash"] = digest
        state["work_audit_hash"] = _hash_payload({"schema_version": SCHEMA_VERSION, **event})
        self._commit_state_and_event(state, event)

    def _commit_state_and_event(self, state: dict[str, Any], event: dict[str, Any]) -> None:
        event_body = _sanitize_value(event)
        episode_id = event_body.get("episode_id")
        audit_seq = 0
        if episode_id is not None and isinstance(state.get("episodes"), dict):
            episode = state["episodes"].get(str(episode_id))
            if isinstance(episode, dict):
                audit_seq = int(episode.get("last_audit_seq") or 0) + 1
                event_body["audit_seq"] = audit_seq
                audit_hash = _hash_payload(
                    {"schema_version": SCHEMA_VERSION, "audit_seq": audit_seq, **event_body}
                )
                episode["last_audit_hash"] = audit_hash
                episode["last_audit_seq"] = audit_seq
                state["episodes"][str(episode_id)] = episode
            else:
                audit_hash = _hash_payload({"schema_version": SCHEMA_VERSION, **event_body})
        else:
            audit_hash = _hash_payload({"schema_version": SCHEMA_VERSION, **event_body})
        state["pending_audit_event"] = {
            "audit_hash": audit_hash,
            "audit_seq": audit_seq,
            "event": event_body.get("event"),
            "episode_id": event_body.get("episode_id"),
        }
        self._write_state(state)
        self._append_event(event_body, audit_hash=audit_hash)
        state.pop("pending_audit_event", None)
        self._write_state(state)

    def _write_state(self, state: dict[str, Any]) -> None:
        self.state_path.parent.mkdir(parents=True, exist_ok=True)
        payload = json.dumps(state, ensure_ascii=False, sort_keys=True, indent=2) + "\n"
        tmp_name = ""
        try:
            fd, tmp_name = tempfile.mkstemp(
                prefix=f".{self.state_path.name}.",
                suffix=".tmp",
                dir=str(self.state_path.parent),
                text=True,
            )
            with os.fdopen(fd, "w", encoding="utf-8") as handle:
                handle.write(payload)
                handle.flush()
                os.fsync(handle.fileno())
            os.replace(tmp_name, self.state_path)
            self._fsync_dir(self.state_path.parent)
        except OSError as exc:
            raise IncidentLedgerError(f"cannot write incident ledger state: {exc}") from exc
        finally:
            if tmp_name:
                try:
                    Path(tmp_name).unlink()
                except FileNotFoundError:
                    pass

    def _append_event(self, event: dict[str, Any], *, audit_hash: str | None = None) -> None:
        self.ledger_path.parent.mkdir(parents=True, exist_ok=True)
        record = {
            "schema_version": SCHEMA_VERSION,
            "timestamp": _utc_now(),
            **_sanitize_value(event),
        }
        if audit_hash is not None:
            record["audit_hash"] = audit_hash
        try:
            fd = os.open(self.ledger_path, os.O_CREAT | os.O_WRONLY | os.O_APPEND, 0o600)
            with os.fdopen(fd, "a", encoding="utf-8") as handle:
                handle.write(json.dumps(record, ensure_ascii=False, sort_keys=True) + "\n")
                handle.flush()
                os.fsync(handle.fileno())
            self._fsync_dir(self.ledger_path.parent)
        except OSError as exc:
            raise IncidentLedgerError(f"cannot append incident ledger event: {exc}") from exc

    def _ledger_contains_audit_event(
        self,
        audit_hash: str,
        audit_seq: int,
        audit_records: list[dict[str, Any]] | None = None,
    ) -> bool:
        records = audit_records if audit_records is not None else self._read_audit_records()
        for record in records:
            if record.get("audit_hash") == audit_hash and record.get("audit_seq") == audit_seq:
                return True
        return False

    @staticmethod
    def _fsync_dir(path: Path) -> None:
        fd = os.open(path, os.O_RDONLY)
        try:
            os.fsync(fd)
        finally:
            os.close(fd)


def notification_event_id(episode_id: str, incident_ref: str) -> str:
    identity = json.dumps([episode_id, "incident_created", incident_ref], separators=(",", ":"))
    return hashlib.sha256(identity.encode()).hexdigest()


def _validate_notification_payload(episode_id: str, event_id: str, payload: dict[str, Any]) -> None:
    if (not all(isinstance(value, str) for value in (episode_id, event_id, *payload.values()))
            or not re.fullmatch(r"Incident::[1-9][0-9]*", payload.get("incident_ref", ""))
            or payload.get("event_type") != "incident_created"
            or payload.get("severity") not in {"critical", "warning"}
            or event_id != notification_event_id(episode_id, payload["incident_ref"])):
        raise IncidentLedgerError("invalid notification identity/payload")


def _enroll_notification(episode: dict[str, Any], event_id: str, payload: dict[str, Any]) -> None:
    _validate_notification_payload(episode["episode_id"], event_id, payload)
    intents = episode.setdefault("notification_intents", {})
    outbox = episode.setdefault("notification_outbox", {})
    if event_id in intents or event_id in outbox:
        raise IncidentLedgerError("notification already planned")
    intents[event_id] = payload
    outbox[event_id] = {**payload, "state": "PENDING", "attempt": 0}


def _notification_transition(current: dict[str, Any], operation: str, outcome: str | None) -> dict[str, Any]:
    updated = {**current}
    if operation == "START" and current["state"] == "PENDING" and outcome is None:
        updated.update(state="SENDING_INTENT", attempt=current["attempt"] + 1)
    elif ((operation == "RESULT" and current["state"] == "SENDING_INTENT")
          or (operation == "RECONCILE" and current["state"] in {"SENDING_INTENT", "UNCERTAIN"})):
        states = {"ACCEPTED": "ACCEPTED_BY_TRANSPORT", "DEFINITELY_NOT_SENT": "PENDING", "UNKNOWN": "UNCERTAIN"}
        if outcome not in states:
            raise IncidentLedgerError("invalid notification transport outcome")
        updated["state"] = states[outcome]
    else:
        raise IncidentLedgerError("notification transition denied")
    return updated


def _record_from_dict(raw: dict[str, Any]) -> EpisodeRecord:
    return EpisodeRecord(
        episode_id=str(raw["episode_id"]),
        pattern_fingerprint=str(raw["pattern_fingerprint"]),
        status=str(raw["status"]),
        created_at=str(raw["created_at"]),
        updated_at=str(raw["updated_at"]),
        source_first_seen=raw.get("source_first_seen"),
        source_last_seen=raw.get("source_last_seen"),
        source_time_reliable=bool(raw.get("source_time_reliable")),
        trigger=str(raw.get("trigger") or "unknown"),
        origin_host=str(raw.get("origin_host") or "unknown"),
        noise_class=str(raw.get("noise_class") or "unknown"),
        stack_name=raw.get("stack_name"),
        service_name=raw.get("service_name"),
        root_cause=str(raw.get("root_cause") or "unknown"),
        summary=str(raw.get("summary") or raw.get("root_cause") or "unknown"),
        severity=str(raw.get("severity") or ""),
        suggested_title=str(raw.get("suggested_title") or raw.get("root_cause") or "AI finding"),
        root_cause_description=str(raw.get("root_cause_description") or raw.get("root_cause") or "unknown"),
        incident_ref=raw.get("incident_ref"),
        incident_create_maybe_sent=bool(raw.get("incident_create_maybe_sent")),
        pending_link_create_intent=tuple(_string_list(raw.get("pending_link_create_intent"))),
        link_create_maybe_sent=tuple(_string_list(raw.get("link_create_maybe_sent"))),
    )


def _utc_now() -> str:
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")


def _dt_to_iso(value: datetime | None) -> str | None:
    if value is None:
        return None
    return value.astimezone(timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")


def _is_after(left: str | None, right: str | None) -> bool:
    if not left or not right:
        return False
    return left > right


def _max_iso(left: str | None, right: str | None) -> str | None:
    if not left:
        return right
    if not right:
        return left
    return max(left, right)


def _clean_optional(value: object) -> str | None:
    text = _clean(value)
    return text or None


def _clean(value: object) -> str:
    text = str(value or "")
    text = re.sub(r"(?i)(token|password|secret|apikey|api_key)[=:][^\s]+", r"\1=<redacted>", text)
    text = re.sub(r"(?i)bearer\s+[a-z0-9._-]+", "bearer <redacted>", text)
    return text[:512]


def _sanitize_value(value: Any) -> Any:
    if isinstance(value, dict):
        return {str(k): _sanitize_value(v) for k, v in value.items()}
    if isinstance(value, list):
        return [_sanitize_value(v) for v in value]
    if isinstance(value, str):
        return _clean(value)
    return value


def _string_list(value: Any) -> list[str]:
    if not isinstance(value, list):
        return []
    return sorted({str(item) for item in value if str(item or "").strip()})


def _hash_payload(value: Any) -> str:
    raw = json.dumps(value, ensure_ascii=False, sort_keys=True)
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()[:16]


def _parse_iso(value):
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
        return parsed if parsed.tzinfo else None
    except (ValueError, TypeError, AttributeError):
        return None


def _review_family(cause):
    # Lexical families are REVIEW hints only, never automatic cause identity.
    families = {
        "apparmor": {"apparmor_denied_operation", "apparmor_denied_operations"},
        "zigbee_timeout": {"zigbee_timeout", "zigbee_device_timeout"},
        "grafana_missing": {"missing_resource", "missing_plugin"},
        "shelly": {"shelly_device_reconnection_issue", "shellyem_data_fetch_error", "shelly_device_unreachable"},
        "tunnel": {"context_canceled", "network_instability"},
    }
    return next((name for name, members in families.items() if cause in members), None)


_WORK_KEYS = ("classification_backlog", "acquisition_backlog", "last_acquisition", "correlation_proposals")


def _work_payload(state):
    return {k: state[k] for k in _WORK_KEYS if k in state}
