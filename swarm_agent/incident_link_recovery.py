"""Human-controlled recovery for uncertain Path B CI links only.

The default command performs live reads with the dedicated reader token. The
apply path requires a protected, expiring Human decision and can only create
the exact missing links pinned by that preview. It never creates, updates or
transitions an Incident.
"""

from __future__ import annotations

import argparse
import html
import json
import os
import re
import uuid
from dataclasses import asdict, dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from .incident_adapter import (
    LINK_CLASS,
    IncidentAdapterConfig,
    IncidentAdapterResult,
    IncidentMutationOutcomeError,
    ItopIncidentClient,
    _application_error_diagnostic,
    _build_fields,
    _exception_diagnostic,
    _format_diagnostic,
    _link_create_fields,
    _link_detail,
    _link_key,
    _lookup_existing,
    _lookup_link,
    _object_id,
    _record_post_create_outcome,
    _single_response_ref,
    _verify_ci,
    _verify_link_ref,
    build_pathb_itop_client_from_env,
    episode_marker,
    incident_mapping_entries,
    incident_mapping_fingerprint,
    incident_payload_fingerprint,
)
from .incident_ci_mapping import FunctionalCIRef, functional_ci_refs_for_cluster
from .incident_ledger import IncidentEpisodeStore, IncidentLedgerError, RECOVERY_SAFE_REF
from .incident_recovery import load_approval
from .incident_replay import (
    _analysis_from_episode,
    _build_pathb_read_client_from_env,
    _cluster_from_episode,
    _config_from_env,
)
from .secrets_loader import load_required_secrets

try:
    from dotenv import load_dotenv
except ModuleNotFoundError:
    def load_dotenv(*_args: object, **_kwargs: object) -> bool:
        return False


AUTHORIZATION_STATEMENT = (
    "Autorizzazione a una sola create per ciascun link Path B mancante approvato"
)
MAX_DECISION_VALIDITY_SECONDS = 24 * 60 * 60
_SHA = re.compile(r"^[0-9a-f]{40}$")
_DIGEST = re.compile(r"^maxfet/swarm-ai-agent@sha256:[0-9a-f]{64}$")
_AUDIT_HASH = re.compile(r"^[0-9a-f]{16}$")
_INTENT_HASH = re.compile(r"^[0-9a-f]{16}$")
_FINGERPRINT = re.compile(r"^[0-9a-f]{64}$")
_LINK_KEY = re.compile(
    r"^Incident::[1-9][0-9]*->(?:MFHDockerStack|MFHDockerService)::[1-9][0-9]*$"
)


@dataclass(frozen=True)
class LinkRecoveryAuthorization:
    decision_id: str
    expected_audit_seq: int
    expected_audit_hash: str
    episode_id: str
    incident_ref: str
    marker: str
    org_id: str
    payload_fingerprint: str
    mapping_fingerprint: str
    resolved_ci_refs: tuple[str, ...]
    missing_link_keys: tuple[str, ...]
    original_intent_hashes: dict[str, str]
    link_observations: dict[str, str]
    incident_link_refs: tuple[str, ...]
    code_revision: str
    image_digest: str
    reviewer: str
    evidence_refs: tuple[str, ...]
    expires_at: str


def _utc_now() -> datetime:
    return datetime.now(timezone.utc)


def _parse_expiry(value: Any) -> datetime:
    if not isinstance(value, str):
        raise IncidentLedgerError("link recovery expires_at must be RFC3339")
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError as exc:
        raise IncidentLedgerError("link recovery expires_at is invalid") from exc
    if parsed.tzinfo is None:
        raise IncidentLedgerError("link recovery expires_at requires a timezone")
    return parsed.astimezone(timezone.utc)


def _normalized_description(value: object) -> str:
    text = str(value or "")
    if text.startswith("<p>") and text.endswith("</p>"):
        text = text[3:-4]
    return html.unescape(text)


def _incident_payload_matches(fields: dict[str, Any], expected: dict[str, Any]) -> bool:
    org = fields.get("org_id")
    if isinstance(org, dict):
        org = org.get("key") or org.get("id")
    actual = {
        "title": str(fields.get("title") or ""),
        "description": _normalized_description(fields.get("description")),
        "org_id": str(org or ""),
        "impact": str(fields.get("impact") or ""),
        "urgency": str(fields.get("urgency") or ""),
    }
    return actual == expected


def _resolved_ci_refs(
    expected: list[FunctionalCIRef], resolved: list[str]
) -> list[FunctionalCIRef]:
    by_class = {ref.split("::", 1)[0]: ref for ref in resolved}
    if len(by_class) != len(resolved):
        raise IncidentLedgerError("resolved CI refs contain duplicate classes")
    result: list[FunctionalCIRef] = []
    for item in expected:
        ref = item.ref or by_class.get(item.ci_class)
        if not ref or ref.split("::", 1)[0] != item.ci_class:
            raise IncidentLedgerError("resolved CI refs do not match expected mapping")
        if item.ref and item.ref != ref:
            raise IncidentLedgerError("pinned CI ref changed")
        result.append(FunctionalCIRef.from_ref(ref=ref, source=item.source, name=item.name))
    if sorted(by_class) != sorted(item.ci_class for item in expected):
        raise IncidentLedgerError("resolved CI classes do not match expected mapping")
    return result


def _observe_links(
    client: ItopIncidentClient,
    *,
    incident_ref: str,
    ci_refs: list[FunctionalCIRef],
    org_id: str,
) -> tuple[dict[str, str], list[str], list[str]]:
    observations: dict[str, str] = {}
    blockers: list[str] = []
    resolved: list[str] = []
    for ci_ref in ci_refs:
        verified = _verify_ci(client, ci_ref, org_id)
        if isinstance(verified, IncidentAdapterResult):
            blockers.append(f"CI {ci_ref.name}: {verified.reason}")
            continue
        resolved.append(verified.ref)
        key = _link_key(incident_ref, verified.ref)
        found = _lookup_link(client, _object_id(incident_ref), _object_id(verified.ref))
        if isinstance(found, IncidentAdapterResult):
            blockers.append(f"link {key}: {found.reason}")
        elif found is None:
            observations[key] = "missing"
        else:
            observations[key] = f"existing:{found.ref}"
    return observations, sorted(resolved), blockers


def _all_incident_link_refs(
    client: ItopIncidentClient,
    *,
    incident_ref: str,
) -> tuple[list[tuple[str, str]], str | None]:
    """Read every CI link for the Incident so extras and duplicates fail closed."""
    try:
        response = client.call({
            "operation": "core/get",
            "class": LINK_CLASS,
            "key": f"SELECT {LINK_CLASS} WHERE ticket_id = {_object_id(incident_ref)}",
            "output_fields": "id,ticket_id,functionalci_id",
        })
    except Exception as exc:
        return [], f"all-link lookup failed ({_format_diagnostic(_exception_diagnostic(exc))})"
    if response.get("code") not in (0, "0"):
        return [], f"all-link lookup failed ({_format_diagnostic(_application_error_diagnostic(response))})"
    objects = response.get("objects")
    if objects is None:
        message = str(response.get("message") or "").lower()
        if "found: 0" in message:
            return [], None
        return [], "all-link lookup returned an ambiguous empty response"
    if not isinstance(objects, dict):
        return [], "all-link lookup returned malformed objects"
    links: list[tuple[str, str]] = []
    for link_ref, item in objects.items():
        fields = item.get("fields") if isinstance(item, dict) else None
        if not isinstance(fields, dict):
            return [], "all-link lookup returned malformed fields"
        ci_value = fields.get("functionalci_id")
        if isinstance(ci_value, dict):
            ci_value = ci_value.get("key") or ci_value.get("id")
        ci_id = str(ci_value or "")
        if not ci_id.isdigit():
            return [], "all-link lookup returned an unresolved FunctionalCI"
        links.append((str(link_ref), ci_id))
    return sorted(links), None


def _validate_incident_link_set(
    client: ItopIncidentClient,
    *,
    incident_ref: str,
    ci_refs: list[FunctionalCIRef],
) -> tuple[list[str], list[str]]:
    links, error = _all_incident_link_refs(client, incident_ref=incident_ref)
    if error:
        return [], [error]
    expected_ids = {_object_id(ref.ref or "") for ref in ci_refs}
    observed_ids = [ci_id for _, ci_id in links]
    blockers: list[str] = []
    unexpected = sorted(set(observed_ids) - expected_ids)
    duplicates = sorted(ci_id for ci_id in expected_ids if observed_ids.count(ci_id) > 1)
    if unexpected:
        blockers.append(f"Incident has unexpected FunctionalCI links: {unexpected}")
    if duplicates:
        blockers.append(f"Incident has duplicate FunctionalCI links: {duplicates}")
    return [ref for ref, _ in links], blockers


def build_link_recovery_plan(
    *,
    store: IncidentEpisodeStore,
    client: ItopIncidentClient,
    episode_id: str,
    org_id: str,
    code_revision: str,
    image_digest: str,
    resolved_ci_refs: list[str],
) -> dict[str, Any]:
    """Build a live-read, non-mutating package for one exact link recovery."""
    if not _SHA.fullmatch(code_revision):
        raise IncidentLedgerError("runtime code revision must be a full lowercase SHA")
    if not _DIGEST.fullmatch(image_digest):
        raise IncidentLedgerError("runtime image must be the explicit ai-agent digest")
    before = store.link_recovery_snapshot(episode_id)
    episode = store.get_episode(episode_id)
    cluster = _cluster_from_episode(episode)
    analysis = _analysis_from_episode(episode)
    expected_refs = functional_ci_refs_for_cluster(cluster)
    concrete_refs = _resolved_ci_refs(expected_refs, sorted(set(resolved_ci_refs)))
    fields = _build_fields(
        episode_marker(episode_id),
        episode,
        cluster,
        analysis,
        IncidentAdapterConfig(org_id=org_id, apply=False),
    )
    if isinstance(fields, IncidentAdapterResult):
        raise IncidentLedgerError(f"cannot build link recovery payload: {fields.reason}")

    blockers: list[str] = []
    if before["status"] != "LINKS_PENDING":
        blockers.append("episode is not LINKS_PENDING")
    incident_ref = str(before.get("incident_ref") or "")
    if not re.fullmatch(r"Incident::[1-9][0-9]*", incident_ref):
        blockers.append("episode does not have one pinned Incident ref")
    if before["incident_create_maybe_sent"]:
        blockers.append("Incident outcome is uncertain")
    if before["pending_link_create_intent"]:
        blockers.append("ledger contains a pending unclassified link intent")
    if before["consumed_link_keys"]:
        blockers.append("a link recovery authorization was already consumed")

    existing = _lookup_existing(client, episode_marker(episode_id), incident_ref, org_id)
    if isinstance(existing, IncidentAdapterResult) or existing is None:
        blockers.append(
            f"Incident lookup failed: {existing.reason if isinstance(existing, IncidentAdapterResult) else 'not found'}"
        )
    elif not _incident_payload_matches(existing.fields, fields):
        blockers.append("Incident payload differs from reviewed episode payload")

    observations, live_resolved, lookup_blockers = _observe_links(
        client,
        incident_ref=incident_ref,
        ci_refs=concrete_refs,
        org_id=org_id,
    )
    blockers.extend(lookup_blockers)
    incident_link_refs, link_set_blockers = _validate_incident_link_set(
        client,
        incident_ref=incident_ref,
        ci_refs=concrete_refs,
    )
    blockers.extend(link_set_blockers)
    if live_resolved != sorted(resolved_ci_refs):
        blockers.append("live CI refs differ from pinned refs")
    uncertain = sorted(before["link_create_maybe_sent"])
    if sorted(observations) != uncertain:
        blockers.append("live mapping differs from uncertain ledger link set")
    missing = sorted(key for key, value in observations.items() if value == "missing")
    all_hashes: dict[str, str] = {}
    for key in uncertain:
        values = before["link_intent_hashes"].get(key, [])
        if len(values) != 1 or not _INTENT_HASH.fullmatch(values[0]):
            blockers.append(f"link {key} does not have exactly one original intent")
        else:
            all_hashes[key] = values[0]
    hashes = {key: all_hashes[key] for key in missing if key in all_hashes}
    after = store.link_recovery_snapshot(episode_id)
    if before != after:
        blockers.append("ledger changed during link recovery preview")

    return {
        "schema_version": 1,
        "action": "preview_only",
        "ready_for_human_link_recovery": not blockers and bool(missing),
        "blockers": blockers,
        "episode_id": episode_id,
        "marker": episode_marker(episode_id),
        "status": before["status"],
        "incident_ref": incident_ref,
        "org_id": str(org_id),
        "expected_audit_seq": before["last_audit_seq"],
        "expected_audit_hash": before["last_audit_hash"],
        "payload": fields,
        "payload_fingerprint": incident_payload_fingerprint(fields),
        "expected_ci_refs": incident_mapping_entries(expected_refs),
        "resolved_ci_refs": sorted(resolved_ci_refs),
        "mapping_fingerprint": incident_mapping_fingerprint(expected_refs),
        "link_observations": observations,
        "incident_link_refs": incident_link_refs,
        "missing_link_keys": missing,
        "original_intent_hashes": hashes,
        "code_revision": code_revision,
        "image_digest": image_digest,
        "authorization_statement": AUTHORIZATION_STATEMENT,
        "max_decision_validity_seconds": MAX_DECISION_VALIDITY_SECONDS,
        "apply": False,
        "mutating_calls": 0,
    }


def validate_link_recovery_approval(
    value: dict[str, Any],
    *,
    plan: dict[str, Any],
    now: datetime | None = None,
) -> LinkRecoveryAuthorization:
    allowed = {
        "schema_version", "decision_id", "episode_id", "incident_ref", "marker",
        "org_id", "expected_audit_seq", "expected_audit_hash", "payload_fingerprint",
        "mapping_fingerprint", "resolved_ci_refs", "missing_link_keys",
        "original_intent_hashes", "link_observations", "incident_link_refs",
        "code_revision", "image_digest",
        "reviewer", "evidence_refs", "authorize_missing_link_creates",
        "authorization_statement", "expires_at",
    }
    unknown = sorted(set(value) - allowed)
    if unknown:
        raise IncidentLedgerError(f"link recovery approval contains unsupported keys: {unknown}")
    if value.get("schema_version") != 1:
        raise IncidentLedgerError("link recovery approval schema_version must be 1")
    if not plan.get("ready_for_human_link_recovery"):
        raise IncidentLedgerError("link recovery plan is not ready for a Human decision")
    try:
        decision_id = str(uuid.UUID(str(value.get("decision_id") or "")))
    except ValueError as exc:
        raise IncidentLedgerError("link recovery decision_id must be a UUID") from exc
    if decision_id != value.get("decision_id"):
        raise IncidentLedgerError("link recovery decision_id must be canonical")
    if value.get("authorize_missing_link_creates") is not True:
        raise IncidentLedgerError("missing link creates were not explicitly authorized")
    if value.get("authorization_statement") != AUTHORIZATION_STATEMENT:
        raise IncidentLedgerError("link recovery authorization statement does not match")
    reviewer = str(value.get("reviewer") or "")
    refs = value.get("evidence_refs")
    if not RECOVERY_SAFE_REF.fullmatch(reviewer):
        raise IncidentLedgerError("link recovery reviewer is invalid")
    if not isinstance(refs, list) or not 3 <= len(refs) <= 8 or any(
        not RECOVERY_SAFE_REF.fullmatch(str(item)) for item in refs
    ):
        raise IncidentLedgerError("link recovery evidence_refs are invalid")
    pinned = (
        "episode_id", "incident_ref", "marker", "org_id", "expected_audit_seq",
        "expected_audit_hash", "payload_fingerprint", "mapping_fingerprint",
        "resolved_ci_refs", "missing_link_keys", "original_intent_hashes",
        "link_observations", "incident_link_refs", "code_revision", "image_digest",
    )
    for key in pinned:
        if value.get(key) != plan.get(key):
            raise IncidentLedgerError(f"link recovery approval {key} does not match preview")
    if not _AUDIT_HASH.fullmatch(str(value["expected_audit_hash"])):
        raise IncidentLedgerError("link recovery audit hash is invalid")
    if not _FINGERPRINT.fullmatch(str(value["payload_fingerprint"])) or not _FINGERPRINT.fullmatch(
        str(value["mapping_fingerprint"])
    ):
        raise IncidentLedgerError("link recovery fingerprint is invalid")
    if not isinstance(value.get("resolved_ci_refs"), list):
        raise IncidentLedgerError("link recovery resolved CI refs are invalid")
    if not isinstance(value.get("missing_link_keys"), list) or not value["missing_link_keys"] or any(
        not _LINK_KEY.fullmatch(str(key)) for key in value["missing_link_keys"]
    ):
        raise IncidentLedgerError("link recovery missing link keys are invalid")
    if not isinstance(value.get("incident_link_refs"), list) or any(
        not re.fullmatch(r"lnkFunctionalCIToTicket::[1-9][0-9]*", str(item))
        for item in value["incident_link_refs"]
    ):
        raise IncidentLedgerError("link recovery observed link refs are invalid")
    if not isinstance(value.get("original_intent_hashes"), dict):
        raise IncidentLedgerError("link recovery original intent hashes are invalid")
    if not isinstance(value.get("link_observations"), dict):
        raise IncidentLedgerError("link recovery link observations are invalid")
    if any(not _INTENT_HASH.fullmatch(str(item)) for item in value["original_intent_hashes"].values()):
        raise IncidentLedgerError("link recovery original intent hash is invalid")
    current = (now or _utc_now()).astimezone(timezone.utc)
    expires = _parse_expiry(value.get("expires_at"))
    remaining = (expires - current).total_seconds()
    if remaining <= 0:
        raise IncidentLedgerError("link recovery approval has expired")
    if remaining > MAX_DECISION_VALIDITY_SECONDS:
        raise IncidentLedgerError("link recovery approval validity exceeds 24 hours")
    return LinkRecoveryAuthorization(
        decision_id=decision_id,
        expected_audit_seq=int(value["expected_audit_seq"]),
        expected_audit_hash=str(value["expected_audit_hash"]),
        episode_id=str(value["episode_id"]),
        incident_ref=str(value["incident_ref"]),
        marker=str(value["marker"]),
        org_id=str(value["org_id"]),
        payload_fingerprint=str(value["payload_fingerprint"]),
        mapping_fingerprint=str(value["mapping_fingerprint"]),
        resolved_ci_refs=tuple(str(item) for item in value["resolved_ci_refs"]),
        missing_link_keys=tuple(str(item) for item in value["missing_link_keys"]),
        original_intent_hashes={str(k): str(v) for k, v in value["original_intent_hashes"].items()},
        link_observations={str(k): str(v) for k, v in value["link_observations"].items()},
        incident_link_refs=tuple(str(item) for item in value["incident_link_refs"]),
        code_revision=str(value["code_revision"]),
        image_digest=str(value["image_digest"]),
        reviewer=reviewer,
        evidence_refs=tuple(sorted(str(item) for item in refs)),
        expires_at=expires.isoformat(),
    )


def execute_link_recovery(
    *,
    store: IncidentEpisodeStore,
    client: ItopIncidentClient,
    authorization: LinkRecoveryAuthorization,
) -> IncidentAdapterResult:
    """Create only the authorized missing links; never create an Incident."""
    episode_id = authorization.episode_id
    mutating_calls = 0
    with store.locked():
        episode = store.get_episode_locked(episode_id)
        cluster = _cluster_from_episode(episode)
        expected_refs = functional_ci_refs_for_cluster(cluster)
        concrete_refs = _resolved_ci_refs(expected_refs, list(authorization.resolved_ci_refs))
        fields = _build_fields(
            authorization.marker,
            episode,
            cluster,
            _analysis_from_episode(episode),
            IncidentAdapterConfig(org_id=authorization.org_id, apply=False),
        )
        if isinstance(fields, IncidentAdapterResult):
            return fields
        if incident_payload_fingerprint(fields) != authorization.payload_fingerprint:
            return IncidentAdapterResult("CONFLICT", episode_id, authorization.marker, reason="payload changed")
        if incident_mapping_fingerprint(expected_refs) != authorization.mapping_fingerprint:
            return IncidentAdapterResult("CONFLICT", episode_id, authorization.marker, reason="mapping changed")
        store.validate_link_recovery_locked(
            episode_id,
            expected_audit_seq=authorization.expected_audit_seq,
            expected_audit_hash=authorization.expected_audit_hash,
            incident_ref=authorization.incident_ref,
            authorized_link_keys=list(authorization.missing_link_keys),
            original_intent_hashes=authorization.original_intent_hashes,
            decision_id=authorization.decision_id,
        )
        incident = _lookup_existing(
            client,
            authorization.marker,
            authorization.incident_ref,
            authorization.org_id,
        )
        if isinstance(incident, IncidentAdapterResult) or incident is None:
            reason = incident.reason if isinstance(incident, IncidentAdapterResult) else "Incident missing"
            return IncidentAdapterResult("CONFLICT", episode_id, authorization.marker, reason=reason)
        if not _incident_payload_matches(incident.fields, fields):
            return IncidentAdapterResult("CONFLICT", episode_id, authorization.marker, reason="Incident payload changed")

        observations, live_resolved, blockers = _observe_links(
            client,
            incident_ref=authorization.incident_ref,
            ci_refs=concrete_refs,
            org_id=authorization.org_id,
        )
        if blockers or tuple(live_resolved) != authorization.resolved_ci_refs:
            return IncidentAdapterResult("CONFLICT", episode_id, authorization.marker, reason="; ".join(blockers) or "CI refs changed")
        if observations != authorization.link_observations:
            return IncidentAdapterResult("CONFLICT", episode_id, authorization.marker, reason="link observations changed")
        incident_link_refs, link_set_blockers = _validate_incident_link_set(
            client,
            incident_ref=authorization.incident_ref,
            ci_refs=concrete_refs,
        )
        if link_set_blockers or tuple(incident_link_refs) != authorization.incident_link_refs:
            return IncidentAdapterResult(
                "CONFLICT",
                episode_id,
                authorization.marker,
                reason="; ".join(link_set_blockers) or "Incident link set changed",
            )
        if sorted(key for key, value in observations.items() if value == "missing") != sorted(
            authorization.missing_link_keys
        ):
            return IncidentAdapterResult("CONFLICT", episode_id, authorization.marker, reason="missing link set changed")
        if _utc_now() >= _parse_expiry(authorization.expires_at):
            return IncidentAdapterResult("CONFLICT", episode_id, authorization.marker, reason="link recovery approval expired during lookups")

        by_key = {_link_key(authorization.incident_ref, ref.ref or ""): ref for ref in concrete_refs}
        intent_fields_by_key = {
            link_key: {
                "incident_ref": authorization.incident_ref,
                "ci_ref": by_key[link_key].ref,
                "link_key": link_key,
            }
            for link_key in authorization.missing_link_keys
        }
        store.consume_link_recovery_authorizations_locked(
            episode_id,
            expected_audit_seq=authorization.expected_audit_seq,
            expected_audit_hash=authorization.expected_audit_hash,
            incident_ref=authorization.incident_ref,
            authorized_link_keys=list(authorization.missing_link_keys),
            original_intent_hashes=authorization.original_intent_hashes,
            decision_id=authorization.decision_id,
            reviewer=authorization.reviewer,
            evidence_refs=list(authorization.evidence_refs),
            expires_at=authorization.expires_at,
            payload_fingerprint=authorization.payload_fingerprint,
            mapping_fingerprint=authorization.mapping_fingerprint,
            code_revision=authorization.code_revision,
            image_digest=authorization.image_digest,
            intent_fields_by_key=intent_fields_by_key,
        )

        link_results: list[dict[str, Any]] = []
        confirmed: set[str] = {
            key for key, value in observations.items() if value.startswith("existing:")
        }
        uncertain: set[str] = set(authorization.missing_link_keys)
        attempted: set[str] = set()
        for link_key in authorization.missing_link_keys:
            ci_ref = by_key[link_key]
            attempted.add(link_key)
            mutating_calls += 1
            try:
                response = client.call({
                    "operation": "core/create",
                    "class": LINK_CLASS,
                    "fields": _link_create_fields(authorization.incident_ref, ci_ref.ref or ""),
                    "comment": "Path B Human-authorized uncertain link recovery",
                    "output_fields": "id,ticket_id,functionalci_id",
                })
            except Exception as exc:
                diagnostic = _exception_diagnostic(exc)
                link_results.append(_link_detail(ci_ref, "PENDING", f"link create exception ({_format_diagnostic(diagnostic)})", ci_ref.ref, error=diagnostic))
                break
            if response.get("code") not in (0, "0"):
                diagnostic = _application_error_diagnostic(response)
                link_results.append(_link_detail(ci_ref, "PENDING", f"link create returned error ({_format_diagnostic(diagnostic)})", ci_ref.ref, error=diagnostic))
                break
            link_ref = _single_response_ref(response)
            reread = _verify_link_ref(
                client,
                link_ref or "",
                _object_id(authorization.incident_ref),
                _object_id(ci_ref.ref or ""),
            ) if link_ref else None
            if reread is not None and not isinstance(reread, IncidentAdapterResult):
                confirmed.add(link_key); uncertain.discard(link_key)
                link_results.append(_link_detail(ci_ref, "CONFIRMED", "created and reread", ci_ref.ref, reread.ref))
            else:
                reason = reread.reason if isinstance(reread, IncidentAdapterResult) else "link create response missing object ref"
                link_results.append(_link_detail(ci_ref, "PENDING", reason, ci_ref.ref, link_ref))
                break

        for link_key in authorization.missing_link_keys:
            if link_key not in attempted:
                ci_ref = by_key[link_key]
                link_results.append(_link_detail(
                    ci_ref,
                    "PENDING",
                    "not attempted after an earlier ambiguous or failed link create",
                    ci_ref.ref,
                ))

        status = "COMPLETE" if not uncertain else "LINKS_PENDING"
        outcome = {
            "incident_ref": authorization.incident_ref,
            "marker": authorization.marker,
            "links": link_results,
            "link_create_confirmed": sorted(confirmed),
            "link_create_maybe_sent": sorted(uncertain),
            "link_recovery_decision_id": authorization.decision_id,
        }
        _record_post_create_outcome(
            store=store,
            episode_id=episode_id,
            status=status,
            fields=outcome,
            mutating_calls=mutating_calls,
        )
        return IncidentAdapterResult(
            status,
            episode_id,
            authorization.marker,
            incident_ref=authorization.incident_ref,
            reason="all authorized links confirmed" if status == "COMPLETE" else "one or more authorized links require reconciliation",
            mutating_calls=mutating_calls,
            link_results=link_results,
        )


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--episode-id", required=True)
    parser.add_argument("--code-revision", default=os.environ.get("AI_AGENT_RUNTIME_CODE_REVISION", ""))
    parser.add_argument("--image-digest", default=os.environ.get("AI_AGENT_RUNTIME_IMAGE_DIGEST", ""))
    parser.add_argument("--resolved-ci-ref", action="append", default=[])
    parser.add_argument("--approval-file")
    parser.add_argument("--apply", action="store_true")
    parser.add_argument("--confirm-link-recovery", action="store_true")
    parser.add_argument("--json", action="store_true")
    args = parser.parse_args(argv)
    try:
        load_dotenv("/app/.env", override=False)
        org_id = (os.environ.get("AI_AGENT_ITOP_ORG_ID") or "").strip()
        if not org_id:
            raise IncidentLedgerError("missing AI_AGENT_ITOP_ORG_ID")
        store = IncidentEpisodeStore()
        load_required_secrets(["AI_AGENT_PATHB_ITOP_READ_AUTH_TOKEN"] if not args.apply else [])
        client = _build_pathb_read_client_from_env(os.environ) if not args.apply else build_pathb_itop_client_from_env()
        if isinstance(client, str):
            raise IncidentLedgerError(client)
        plan = build_link_recovery_plan(
            store=store,
            client=client,
            episode_id=args.episode_id,
            org_id=org_id,
            code_revision=args.code_revision,
            image_digest=args.image_digest,
            resolved_ci_refs=args.resolved_ci_ref,
        )
        if not args.apply:
            if args.approval_file or args.confirm_link_recovery:
                raise IncidentLedgerError("approval options require --apply")
            output: dict[str, Any] = plan
            code = 0 if plan["ready_for_human_link_recovery"] else 3
        else:
            if not args.approval_file or not args.confirm_link_recovery:
                raise IncidentLedgerError("apply requires --approval-file and --confirm-link-recovery")
            approval = validate_link_recovery_approval(load_approval(Path(args.approval_file)), plan=plan)
            config = _config_from_env(apply=True, environ=os.environ)
            if isinstance(config, str):
                raise IncidentLedgerError(config)
            result = execute_link_recovery(store=store, client=client, authorization=approval)
            output = {**asdict(result), "apply": True, "decision_id": approval.decision_id}
            code = 0 if result.status == "COMPLETE" else 3
    except IncidentMutationOutcomeError as exc:
        output = {"status": "UNCERTAIN", "episode_id": exc.episode_id, "reason": str(exc), "apply": bool(args.apply), "mutating_calls": exc.mutating_calls, "reconciliation_required": True}
        code = 3
    except (IncidentLedgerError, OSError, ValueError) as exc:
        output = {"status": "CONFLICT", "episode_id": args.episode_id, "reason": str(exc), "apply": bool(args.apply), "mutating_calls": 0}
        code = 4
    print(json.dumps(output, ensure_ascii=False, sort_keys=True) if args.json else output)
    return code


if __name__ == "__main__":
    raise SystemExit(main())
