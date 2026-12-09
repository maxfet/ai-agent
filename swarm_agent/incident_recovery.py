"""Human-controlled review of an uncertain Path B create outcome.

This command can append review evidence to the ledger. It deliberately cannot
authorize or perform an iTop retry and never calls iTop.
"""

from __future__ import annotations

import argparse
import json
import os
import re
import stat
import uuid
from pathlib import Path
from typing import Any

from .incident_adapter import episode_marker
from .incident_ledger import (
    RECOVERY_AUTHORITATIVE_EVIDENCE_KINDS,
    RECOVERY_CONCLUSIONS,
    RECOVERY_SAFE_REF,
    IncidentEpisodeStore,
    IncidentLedgerError,
)

_AUDIT_HASH = re.compile(r"^[0-9a-f]{16}$")


def load_approval(path: Path, *, current_uid: int | None = None) -> dict[str, Any]:
    """Load a protected approval artifact without accepting loose permissions."""
    try:
        flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
        fd = os.open(path, flags)
        with os.fdopen(fd, "r", encoding="utf-8") as handle:
            info = os.fstat(handle.fileno())
            uid = os.geteuid() if current_uid is None else current_uid
            if not stat.S_ISREG(info.st_mode):
                raise IncidentLedgerError("approval file must be a regular file")
            if info.st_uid != uid:
                raise IncidentLedgerError(
                    "approval file must be owned by the current identity"
                )
            if stat.S_IMODE(info.st_mode) != 0o600:
                raise IncidentLedgerError("approval file mode must be exactly 600")
            value = json.load(handle)
    except (OSError, json.JSONDecodeError) as exc:
        raise IncidentLedgerError(f"approval file unreadable or invalid: {exc}") from exc
    if not isinstance(value, dict):
        raise IncidentLedgerError("approval file must contain one JSON object")
    return value


def validate_approval(value: dict[str, Any], *, episode_id: str) -> dict[str, Any]:
    """Validate only bounded references; raw payloads are never accepted."""
    allowed_keys = {
        "schema_version",
        "decision_id",
        "episode_id",
        "marker",
        "expected_audit_seq",
        "expected_audit_hash",
        "reviewer",
        "conclusion",
        "evidence_refs",
        "authoritative_evidence_kind",
        "authoritative_evidence_ref",
        "authorize_retry",
    }
    unknown = sorted(set(value) - allowed_keys)
    if unknown:
        raise IncidentLedgerError(f"approval file contains unsupported keys: {unknown}")
    if value.get("schema_version") != 1:
        raise IncidentLedgerError("approval schema_version must be 1")
    if value.get("episode_id") != episode_id:
        raise IncidentLedgerError("approval episode_id does not match target")
    if value.get("marker") != episode_marker(episode_id):
        raise IncidentLedgerError("approval marker does not match target episode")
    decision_id = str(value.get("decision_id") or "")
    try:
        parsed_decision_id = uuid.UUID(decision_id)
    except ValueError as exc:
        raise IncidentLedgerError("approval decision_id must be a UUID") from exc
    if str(parsed_decision_id) != decision_id:
        raise IncidentLedgerError("approval decision_id must be a canonical UUID")
    if not isinstance(value.get("expected_audit_seq"), int):
        raise IncidentLedgerError("approval expected_audit_seq must be an integer")
    if not _AUDIT_HASH.fullmatch(str(value.get("expected_audit_hash") or "")):
        raise IncidentLedgerError("approval expected_audit_hash is invalid")
    conclusion = str(value.get("conclusion") or "")
    if conclusion not in RECOVERY_CONCLUSIONS:
        raise IncidentLedgerError("approval conclusion is not allowlisted")
    reviewer = str(value.get("reviewer") or "")
    if not RECOVERY_SAFE_REF.fullmatch(reviewer):
        raise IncidentLedgerError("approval reviewer is invalid")
    refs = value.get("evidence_refs")
    if not isinstance(refs, list) or len(refs) < 2 or len(refs) > 8:
        raise IncidentLedgerError("approval requires 2 to 8 evidence_refs")
    if any(not RECOVERY_SAFE_REF.fullmatch(str(item)) for item in refs):
        raise IncidentLedgerError("approval evidence_refs contain an invalid reference")
    if value.get("authorize_retry") is not False:
        raise IncidentLedgerError("recovery review cannot authorize retry")
    kind = value.get("authoritative_evidence_kind")
    ref = value.get("authoritative_evidence_ref")
    if conclusion == "absence_proven":
        if kind not in RECOVERY_AUTHORITATIVE_EVIDENCE_KINDS or not RECOVERY_SAFE_REF.fullmatch(
            str(ref or "")
        ):
            raise IncidentLedgerError(
                "absence_proven requires authoritative non-lookup evidence"
            )
    elif kind is not None or ref is not None:
        raise IncidentLedgerError(
            "authoritative evidence is accepted only for absence_proven"
        )
    return {
        "expected_audit_seq": value["expected_audit_seq"],
        "expected_audit_hash": value["expected_audit_hash"],
        "decision_id": decision_id,
        "conclusion": conclusion,
        "reviewer": reviewer,
        "evidence_refs": sorted({str(item) for item in refs}),
        "authoritative_evidence_kind": kind,
        "authoritative_evidence_ref": ref,
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--episode-id", required=True)
    parser.add_argument("--approval-file")
    parser.add_argument("--record-review", action="store_true")
    parser.add_argument("--confirm-record-review", action="store_true")
    parser.add_argument("--json", action="store_true")
    args = parser.parse_args(argv)
    store = IncidentEpisodeStore()
    try:
        if not args.record_review:
            result = {
                **store.recovery_snapshot(args.episode_id),
                "marker": episode_marker(args.episode_id),
                "action": "preview_only",
                "retry_authorized": False,
            }
        else:
            if not args.confirm_record_review or not args.approval_file:
                raise IncidentLedgerError(
                    "recording requires --approval-file and --confirm-record-review"
                )
            approval = validate_approval(
                load_approval(Path(args.approval_file)), episode_id=args.episode_id
            )
            result = store.record_recovery_review(args.episode_id, **approval)
            result["action"] = "review_recorded"
        print(json.dumps(result, sort_keys=True) if args.json else result)
        return 0
    except (IncidentLedgerError, OSError) as exc:
        payload = {"status": "CONFLICT", "episode_id": args.episode_id, "reason": str(exc)}
        print(json.dumps(payload, sort_keys=True) if args.json else payload)
        return 4


if __name__ == "__main__":
    raise SystemExit(main())
