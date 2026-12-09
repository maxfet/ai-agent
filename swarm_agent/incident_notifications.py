"""Offline outbox APIs with an injected fake transport. No concrete sender or runtime hook."""
from __future__ import annotations

import re
from dataclasses import dataclass
from enum import Enum
from typing import Any, Protocol

from .incident_adapter import IncidentAdapterResult, episode_marker
from .incident_ledger import IncidentEpisodeStore, IncidentLedgerError, notification_event_id


@dataclass(frozen=True)
class IncidentNotificationCandidate:
    event_id: str
    episode_id: str
    event_type: str
    incident_ref: str
    severity: str


@dataclass(frozen=True)
class NotificationDecision:
    status: str
    candidate: IncidentNotificationCandidate | None = None


def plan_incident_notification(
    *, result: IncidentAdapterResult, store: IncidentEpisodeStore, dry_run: bool = True
) -> NotificationDecision:
    """Plan one local event only from a new, durably confirmed first create.

    ``dry_run`` describes the originating adapter invocation, not transport
    permission. Even with False this function only writes a local ledger intent.
    Call explicitly with a synthetic store during offline validation. It is not
    wired into cron/webhook. No result authorizes delivery or promises exactly once.
    """
    if dry_run or not result.newly_created:
        return NotificationDecision("INELIGIBLE")
    if (result.status not in {"INCIDENT_CONFIRMED", "LINKS_PENDING", "COMPLETE"}
            or result.marker != episode_marker(result.episode_id)
            or not re.fullmatch(r"Incident::[1-9][0-9]*", result.incident_ref or "")):
        return NotificationDecision("INELIGIBLE")
    try:
        with store.locked():
            episode = store.get_episode_locked(result.episode_id)
            if episode.incident_ref != result.incident_ref or episode.status not in {
                "INCIDENT_CONFIRMED", "LINKS_PENDING", "COMPLETE"
            }:
                return NotificationDecision("BLOCKED")
            # Severity is authoritative episode metadata, never arbitrary payload.
            if episode.severity == "info":
                return NotificationDecision("LOG_ONLY")
            if episode.severity not in {"critical", "warning"}:
                return NotificationDecision("BLOCKED")
            candidate = IncidentNotificationCandidate(
                notification_event_id(result.episode_id, result.incident_ref), result.episode_id,
                "incident_created", result.incident_ref, episode.severity,
            )
            created = store.plan_notification_locked(
                candidate.episode_id, candidate.incident_ref, candidate.event_id, candidate.severity
            )
        return NotificationDecision("PLANNED", candidate) if created else NotificationDecision("DUPLICATE")
    except (IncidentLedgerError, OSError):
        # Never expose a deliverable candidate when persistence is ambiguous.
        return NotificationDecision("BLOCKED")


class TransportOutcome(Enum):
    ACCEPTED = "ACCEPTED"
    DEFINITELY_NOT_SENT = "DEFINITELY_NOT_SENT"
    UNKNOWN = "UNKNOWN"


class NotificationTransport(Protocol):
    """Offline test seam; no HTTP/SMTP implementation is supplied by this WP.

    A definitive rejection/pre-send failure may return DEFINITELY_NOT_SENT;
    exceptions and ambiguous responses must never be treated as that evidence.
    Reconcile queries the exact idempotency key and attempt, it must not send.
    ACCEPTED acknowledges transport custody, never operator receipt.
    """

    def send(self, payload: dict[str, str], *, idempotency_key: str) -> TransportOutcome: ...

    def reconcile(
        self, payload: dict[str, str], *, idempotency_key: str, attempt: int
    ) -> TransportOutcome: ...


def inspect_notification(*, store: IncidentEpisodeStore, episode_id: str, event_id: str) -> dict[str, Any]:
    """Inspect one exact event; never enroll historical intents or contact I/O."""
    with store.locked():
        return store.notification_locked(episode_id, event_id)


def deliver_notification(
    *, store: IncidentEpisodeStore, episode_id: str, event_id: str,
    expected_attempt: int, transport: NotificationTransport,
) -> str:
    """Explicitly attempt ONE pending event using an injected offline fake.

    The ledger lock spans durable SENDING_INTENT, invocation and outcome. A
    process death leaves SENDING_INTENT and disallows send until reconciliation.
    Persistence failure never permits a call or retry without a fresh validation.
    """
    return _transport_operation(store=store, episode_id=episode_id, event_id=event_id,
        expected_attempt=expected_attempt, transport=transport, reconcile=False)


def reconcile_notification(
    *, store: IncidentEpisodeStore, episode_id: str, event_id: str,
    expected_attempt: int, transport: NotificationTransport,
) -> str:
    """Query exactly one uncertain attempt; never send, scan or retry here."""
    return _transport_operation(store=store, episode_id=episode_id, event_id=event_id,
        expected_attempt=expected_attempt, transport=transport, reconcile=True)


def _transport_operation(
    *, store: IncidentEpisodeStore, episode_id: str, event_id: str,
    expected_attempt: int, transport: NotificationTransport, reconcile: bool,
) -> str:
    if type(expected_attempt) is not int or expected_attempt < 0:
        return "BLOCKED"
    try:
        with store.locked():
            event = store.notification_locked(episode_id, event_id)
            if event["attempt"] != expected_attempt:
                return "BLOCKED"
            allowed = {"SENDING_INTENT", "UNCERTAIN"} if reconcile else {"PENDING"}
            if event["state"] not in allowed:
                return "BLOCKED"
            if not reconcile:
                event = store.transition_notification_locked(episode_id, event_id,
                    expected_attempt=expected_attempt, operation="START")
            # Allowlist excludes episode metadata, finding text and any receipts.
            payload = {key: event[key] for key in ("incident_ref", "event_type", "severity")}
            payload["event_id"] = event_id
            try:
                if reconcile:
                    outcome = transport.reconcile(payload, idempotency_key=event_id, attempt=event["attempt"])
                else:
                    outcome = transport.send(payload, idempotency_key=event_id)
            except Exception:
                outcome = TransportOutcome.UNKNOWN
            if not isinstance(outcome, TransportOutcome):
                outcome = TransportOutcome.UNKNOWN
            updated = store.transition_notification_locked(episode_id, event_id,
                expected_attempt=event["attempt"], operation="RECONCILE" if reconcile else "RESULT",
                outcome=outcome.value)
            return updated["state"]
    except (IncidentLedgerError, OSError):
        return "BLOCKED"
