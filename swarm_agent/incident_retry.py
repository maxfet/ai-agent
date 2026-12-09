"""Human-authorized, one-shot exceptional retry for an uncertain Incident.

The default command only prepares a local decision package. The apply path is
separate from normal replay, consumes its authorization before the request and
still delegates lookup, create, reread and links to the existing adapter.
"""

from __future__ import annotations

import argparse
import json
import os
import re
import uuid
from dataclasses import asdict
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from .incident_adapter import (
    ExceptionalRetryAuthorization,
    IncidentAdapterConfig,
    IncidentAdapterResult,
    IncidentMutationOutcomeError,
    ItopIncidentClient,
    _build_fields,
    build_pathb_itop_client_from_env,
    ensure_incident_and_links,
    episode_marker,
    incident_mapping_entries,
    incident_mapping_fingerprint,
    incident_payload_fingerprint,
)
from .incident_ci_mapping import functional_ci_refs_for_cluster
from .incident_ledger import IncidentEpisodeStore, IncidentLedgerError, RECOVERY_SAFE_REF
from .incident_recovery import load_approval
from .incident_replay import (
    _analysis_from_episode,
    _cluster_from_episode,
    _config_from_env,
    _mapping_conflict_reason,
)
from .secrets_loader import load_required_secrets

try:
    from dotenv import load_dotenv
except ModuleNotFoundError:
    def load_dotenv(*_args: object, **_kwargs: object) -> bool:
        return False

RISK_ACCEPTANCE_STATEMENT = (
    "Autorizzazione a un solo retry nonostante l'assenza non sia provata"
)
_SHA = re.compile(r"^[0-9a-f]{40}$")
_DIGEST = re.compile(r"^maxfet/swarm-ai-agent@sha256:[0-9a-f]{64}$")
_FINGERPRINT = re.compile(r"^[0-9a-f]{64}$")
_INTENT_HASH = re.compile(r"^[0-9a-f]{16}$")
_AUDIT_HASH = re.compile(r"^[0-9a-f]{16}$")
_CI_REF = re.compile(r"^(MFHDockerStack|MFHDockerService)::[1-9][0-9]*$")
MAX_DECISION_VALIDITY_SECONDS = 24 * 60 * 60


def _utc_now() -> datetime:
    return datetime.now(timezone.utc)


def _parse_expiry(value: Any) -> datetime:
    if not isinstance(value, str):
        raise IncidentLedgerError("retry approval expires_at must be an RFC3339 string")
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError as exc:
        raise IncidentLedgerError("retry approval expires_at is invalid") from exc
    if parsed.tzinfo is None:
        raise IncidentLedgerError("retry approval expires_at must include a timezone")
    return parsed.astimezone(timezone.utc)


def build_retry_plan(
    *,
    store: IncidentEpisodeStore,
    episode_id: str,
    org_id: str,
    code_revision: str,
    image_digest: str,
    resolved_ci_refs: list[str] | None = None,
) -> dict[str, Any]:
    """Build a sanitized, offline package pinned to the current ledger."""
    if not _SHA.fullmatch(code_revision):
        raise IncidentLedgerError("runtime code revision must be a full lowercase SHA")
    if not _DIGEST.fullmatch(image_digest):
        raise IncidentLedgerError("runtime image must be the explicit ai-agent digest")
    episode = store.get_episode(episode_id)
    audit_events = store.audit_events(episode_id)
    snapshot = store.exceptional_retry_snapshot(episode_id)
    cluster = _cluster_from_episode(episode)
    analysis = _analysis_from_episode(episode)
    ci_refs = functional_ci_refs_for_cluster(cluster)
    mapping_conflict = _mapping_conflict_reason(audit_events, ci_refs)
    fields = _build_fields(
        episode_marker(episode_id),
        episode,
        cluster,
        analysis,
        IncidentAdapterConfig(org_id=org_id, apply=False),
    )
    if isinstance(fields, IncidentAdapterResult):
        raise IncidentLedgerError(f"cannot build retry payload: {fields.reason}")

    blockers: list[str] = []
    if snapshot["status"] != "UNCERTAIN" or not snapshot["incident_create_maybe_sent"]:
        blockers.append("episode is not UNCERTAIN with a possibly sent create")
    if snapshot["incident_ref"]:
        blockers.append("episode already has an incident_ref")
    if snapshot["exceptional_retry_attempted"]:
        blockers.append("the sole exceptional retry was already consumed")
    if snapshot["create_intent_count"] != 1 or not snapshot["original_intent_hash"]:
        blockers.append("ledger does not contain exactly one original create intent")
    if snapshot["original_intent_fields"] != fields:
        blockers.append("current Incident payload differs from the original create intent")
    if snapshot["latest_event"] != "RECOVERY_REVIEW":
        blockers.append("latest ledger event is not RECOVERY_REVIEW")
    if snapshot["review_conclusion"] != "absence_not_proven":
        blockers.append("recovery review conclusion is not absence_not_proven")
    if mapping_conflict:
        blockers.append(mapping_conflict)
    if not ci_refs:
        blockers.append("no allowlisted CI mapping for episode")
    resolved = sorted(set(resolved_ci_refs or []))
    if len(resolved) != len(ci_refs) or any(not _CI_REF.fullmatch(ref) for ref in resolved):
        blockers.append("exact resolved CI refs were not supplied")
    else:
        expected_classes = sorted(ref.ci_class for ref in ci_refs)
        resolved_classes = sorted(ref.split("::", 1)[0] for ref in resolved)
        if resolved_classes != expected_classes:
            blockers.append("resolved CI classes do not match the expected mapping")
        for ref in ci_refs:
            if ref.ref and ref.ref not in resolved:
                blockers.append(f"resolved CI refs do not include pinned {ref.ref}")

    return {
        "schema_version": 1,
        "action": "preview_only",
        "ready_for_human_retry_decision": not blockers,
        "blockers": blockers,
        "episode_id": episode_id,
        "marker": episode_marker(episode_id),
        "status": snapshot["status"],
        "first_attempt_remains_uncertain": True,
        "expected_audit_seq": snapshot["last_audit_seq"],
        "expected_audit_hash": snapshot["last_audit_hash"],
        "review_decision_id": snapshot["review_decision_id"],
        "review_conclusion": snapshot["review_conclusion"],
        "original_intent_hash": snapshot["original_intent_hash"],
        "payload": fields,
        "payload_fingerprint": incident_payload_fingerprint(fields),
        "org_id": str(org_id),
        "expected_ci_refs": incident_mapping_entries(ci_refs),
        "resolved_ci_refs": resolved,
        "mapping_fingerprint": incident_mapping_fingerprint(ci_refs),
        "code_revision": code_revision,
        "image_digest": image_digest,
        "authorization_statement": RISK_ACCEPTANCE_STATEMENT,
        "max_decision_validity_seconds": MAX_DECISION_VALIDITY_SECONDS,
        "apply": False,
        "mutating_calls": 0,
    }


def validate_retry_approval(
    value: dict[str, Any],
    *,
    plan: dict[str, Any],
    now: datetime | None = None,
) -> ExceptionalRetryAuthorization:
    """Validate a bounded Human risk decision against one exact preview."""
    allowed = {
        "schema_version",
        "decision_id",
        "episode_id",
        "marker",
        "review_decision_id",
        "expected_audit_seq",
        "expected_audit_hash",
        "original_intent_hash",
        "payload_fingerprint",
        "org_id",
        "expected_ci_refs",
        "resolved_ci_refs",
        "mapping_fingerprint",
        "code_revision",
        "image_digest",
        "reviewer",
        "evidence_refs",
        "conclusion",
        "residual_duplicate_risk_accepted",
        "authorize_single_retry",
        "authorization_statement",
        "expires_at",
    }
    unknown = sorted(set(value) - allowed)
    if unknown:
        raise IncidentLedgerError(f"retry approval contains unsupported keys: {unknown}")
    if value.get("schema_version") != 1:
        raise IncidentLedgerError("retry approval schema_version must be 1")
    if not plan.get("ready_for_human_retry_decision"):
        raise IncidentLedgerError("retry plan is not ready for a Human decision")
    decision_id = str(value.get("decision_id") or "")
    try:
        parsed = uuid.UUID(decision_id)
    except ValueError as exc:
        raise IncidentLedgerError("retry decision_id must be a UUID") from exc
    if str(parsed) != decision_id:
        raise IncidentLedgerError("retry decision_id must be a canonical UUID")
    reviewer = str(value.get("reviewer") or "")
    if not RECOVERY_SAFE_REF.fullmatch(reviewer):
        raise IncidentLedgerError("retry reviewer is invalid")
    evidence_refs = value.get("evidence_refs")
    if not isinstance(evidence_refs, list) or not 3 <= len(evidence_refs) <= 8:
        raise IncidentLedgerError("retry approval requires 3 to 8 evidence_refs")
    if any(not RECOVERY_SAFE_REF.fullmatch(str(item)) for item in evidence_refs):
        raise IncidentLedgerError("retry approval evidence_refs are invalid")
    if value.get("conclusion") != "absence_not_proven":
        raise IncidentLedgerError("retry approval conclusion must be absence_not_proven")
    if value.get("residual_duplicate_risk_accepted") is not True:
        raise IncidentLedgerError("residual duplicate risk was not explicitly accepted")
    if value.get("authorize_single_retry") is not True:
        raise IncidentLedgerError("single retry was not explicitly authorized")
    if value.get("authorization_statement") != RISK_ACCEPTANCE_STATEMENT:
        raise IncidentLedgerError("retry authorization statement does not match")

    pinned = {
        "episode_id": "episode_id",
        "marker": "marker",
        "review_decision_id": "review_decision_id",
        "expected_audit_seq": "expected_audit_seq",
        "expected_audit_hash": "expected_audit_hash",
        "original_intent_hash": "original_intent_hash",
        "payload_fingerprint": "payload_fingerprint",
        "org_id": "org_id",
        "expected_ci_refs": "expected_ci_refs",
        "resolved_ci_refs": "resolved_ci_refs",
        "mapping_fingerprint": "mapping_fingerprint",
        "code_revision": "code_revision",
        "image_digest": "image_digest",
    }
    for approval_key, plan_key in pinned.items():
        if value.get(approval_key) != plan.get(plan_key):
            raise IncidentLedgerError(f"retry approval {approval_key} does not match preview")
    if not _AUDIT_HASH.fullmatch(str(value["expected_audit_hash"])):
        raise IncidentLedgerError("retry approval audit hash is invalid")
    if not _INTENT_HASH.fullmatch(str(value["original_intent_hash"])):
        raise IncidentLedgerError("retry approval original_intent_hash is invalid")
    for key in ("payload_fingerprint", "mapping_fingerprint"):
        if not _FINGERPRINT.fullmatch(str(value[key])):
            raise IncidentLedgerError(f"retry approval {key} is invalid")

    current = (now or _utc_now()).astimezone(timezone.utc)
    expires = _parse_expiry(value.get("expires_at"))
    remaining = (expires - current).total_seconds()
    if remaining <= 0:
        raise IncidentLedgerError("retry approval has expired")
    if remaining > MAX_DECISION_VALIDITY_SECONDS:
        raise IncidentLedgerError("retry approval validity exceeds 24 hours")

    return ExceptionalRetryAuthorization(
        decision_id=decision_id,
        review_decision_id=str(value["review_decision_id"]),
        expected_audit_seq=int(value["expected_audit_seq"]),
        expected_audit_hash=str(value["expected_audit_hash"]),
        original_intent_hash=str(value["original_intent_hash"]),
        payload_fingerprint=str(value["payload_fingerprint"]),
        mapping_fingerprint=str(value["mapping_fingerprint"]),
        resolved_ci_refs=tuple(str(item) for item in value["resolved_ci_refs"]),
        org_id=str(value["org_id"]),
        code_revision=str(value["code_revision"]),
        image_digest=str(value["image_digest"]),
        reviewer=reviewer,
        evidence_refs=tuple(sorted(str(item) for item in evidence_refs)),
        expires_at=expires.isoformat(),
    )


def execute_exceptional_retry(
    *,
    store: IncidentEpisodeStore,
    client: ItopIncidentClient,
    episode_id: str,
    config: IncidentAdapterConfig,
    authorization: ExceptionalRetryAuthorization,
) -> IncidentAdapterResult:
    """Delegate the authorized attempt to the existing adapter."""
    episode = store.get_episode(episode_id)
    cluster = _cluster_from_episode(episode)
    return ensure_incident_and_links(
        client=client,
        store=store,
        episode=episode,
        cluster=cluster,
        analysis=_analysis_from_episode(episode),
        config=config,
        ci_refs=functional_ci_refs_for_cluster(cluster),
        exceptional_retry=authorization,
    )


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--episode-id", required=True)
    parser.add_argument("--code-revision", default=os.environ.get("AI_AGENT_RUNTIME_CODE_REVISION", ""))
    parser.add_argument("--image-digest", default=os.environ.get("AI_AGENT_RUNTIME_IMAGE_DIGEST", ""))
    parser.add_argument("--approval-file")
    parser.add_argument("--resolved-ci-ref", action="append", default=[])
    parser.add_argument("--apply", action="store_true")
    parser.add_argument("--confirm-single-retry", action="store_true")
    parser.add_argument("--json", action="store_true")
    args = parser.parse_args(argv)
    try:
        load_dotenv("/app/.env", override=False)
        org_id = (os.environ.get("AI_AGENT_ITOP_ORG_ID") or "").strip()
        if not org_id:
            raise IncidentLedgerError("missing AI_AGENT_ITOP_ORG_ID")
        store = IncidentEpisodeStore()
        plan = build_retry_plan(
            store=store,
            episode_id=args.episode_id,
            org_id=org_id,
            code_revision=args.code_revision,
            image_digest=args.image_digest,
            resolved_ci_refs=args.resolved_ci_ref,
        )
        if not args.apply:
            if args.confirm_single_retry or args.approval_file:
                raise IncidentLedgerError("approval options require --apply")
            output: dict[str, Any] = plan
            code = 0 if plan["ready_for_human_retry_decision"] else 3
        else:
            if not args.confirm_single_retry or not args.approval_file:
                raise IncidentLedgerError(
                    "apply requires --approval-file and --confirm-single-retry"
                )
            approval = validate_retry_approval(
                load_approval(Path(args.approval_file)),
                plan=plan,
            )
            config = _config_from_env(apply=True, environ=os.environ)
            if isinstance(config, str):
                raise IncidentLedgerError(config)
            load_required_secrets()
            client = build_pathb_itop_client_from_env()
            if isinstance(client, str):
                raise IncidentLedgerError(client)
            result = execute_exceptional_retry(
                store=store,
                client=client,
                episode_id=args.episode_id,
                config=config,
                authorization=approval,
            )
            output = {**asdict(result), "apply": True, "decision_id": approval.decision_id}
            code = 0 if result.status == "COMPLETE" else 3
    except IncidentMutationOutcomeError as exc:
        output = {
            "status": "UNCERTAIN",
            "episode_id": exc.episode_id,
            "reason": str(exc),
            "apply": bool(args.apply),
            "mutating_calls": exc.mutating_calls,
            "reconciliation_required": True,
        }
        code = 3
    except (IncidentLedgerError, OSError) as exc:
        output = {
            "status": "CONFLICT",
            "episode_id": args.episode_id,
            "reason": str(exc),
            "apply": bool(args.apply),
            "mutating_calls": 0,
        }
        code = 4
    print(json.dumps(output, ensure_ascii=False, sort_keys=True) if args.json else output)
    return code


if __name__ == "__main__":
    raise SystemExit(main())
