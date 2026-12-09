"""Operator replay for one Path B Incident episode.

Replay is intentionally separate from cron, webhook and CMDB drift reports. It
reuses ``incident_adapter.ensure_incident_and_links`` so every future write goes
through the same read-before-create, durable intent and reread gates.
"""

from __future__ import annotations

import argparse
import json
import os
from dataclasses import asdict, dataclass
from typing import Any

from .incident_adapter import (
    IncidentAdapterConfig,
    IncidentAdapterResult,
    ItopRestClient,
    ItopIncidentClient,
    UNCERTAIN_STATUSES,
    build_pathb_itop_client_from_env,
    ensure_incident_and_links,
)
from .incident_ci_mapping import FunctionalCIRef, functional_ci_refs_for_cluster
from .secrets_loader import resolve_optional_credential
from .incident_ledger import EpisodeRecord, IncidentEpisodeStore, IncidentLedgerError
from .llm import LLMAnalysis
from .sift import EventCluster


@dataclass(frozen=True)
class ReplayResult:
    status: str
    episode_id: str
    reason: str
    apply: bool
    expected_ci_refs: list[dict[str, Any]]
    adapter_status: str | None = None
    incident_ref: str | None = None
    mutating_calls: int = 0
    link_results: list[dict[str, Any]] | None = None
    live_verified: bool = False


def replay_episode(
    *,
    store: IncidentEpisodeStore,
    client: ItopIncidentClient,
    episode_id: str,
    config: IncidentAdapterConfig,
    ci_refs: list[FunctionalCIRef] | None = None,
) -> ReplayResult:
    """Replay exactly one episode after validating state and audit JSONL."""
    episode = store.get_episode(episode_id)
    audit_events = store.audit_events(episode_id)
    cluster = _cluster_from_episode(episode)
    expected_ci_refs = functional_ci_refs_for_cluster(cluster) if ci_refs is None else ci_refs
    mapping_conflict = _mapping_conflict_reason(audit_events, expected_ci_refs)
    if mapping_conflict:
        return ReplayResult(
            status="CONFLICT",
            episode_id=episode_id,
            reason=mapping_conflict,
            apply=config.apply,
            expected_ci_refs=[_ci_ref_dict(ref) for ref in expected_ci_refs],
        )
    result = ensure_incident_and_links(
        client=client,
        store=store,
        episode=episode,
        cluster=cluster,
        analysis=_analysis_from_episode(episode),
        config=config,
        ci_refs=expected_ci_refs,
    )
    return _replay_result(result, config.apply, expected_ci_refs)


def replay_episode_offline_plan(
    *,
    store: IncidentEpisodeStore,
    episode_id: str,
    ci_refs: list[FunctionalCIRef] | None = None,
) -> ReplayResult:
    """Validate local ledger/mapping and return a non-live replay plan.

    This performs no iTop REST calls and never declares the Incident/link state
    verified against iTop.
    """
    episode = store.get_episode(episode_id)
    audit_events = store.audit_events(episode_id)
    cluster = _cluster_from_episode(episode)
    expected_ci_refs = functional_ci_refs_for_cluster(cluster) if ci_refs is None else ci_refs
    mapping_conflict = _mapping_conflict_reason(audit_events, expected_ci_refs)
    if mapping_conflict:
        return ReplayResult(
            status="CONFLICT",
            episode_id=episode_id,
            reason=mapping_conflict,
            apply=False,
            expected_ci_refs=[_ci_ref_dict(ref) for ref in expected_ci_refs],
        )
    if (
        episode.status in UNCERTAIN_STATUSES
        or episode.incident_create_maybe_sent
        or episode.link_create_maybe_sent
        or episode.pending_link_create_intent
    ):
        return ReplayResult(
            status="UNCERTAIN",
            episode_id=episode_id,
            reason="ledger contains uncertain write intent; live read reconciliation required",
            apply=False,
            expected_ci_refs=[_ci_ref_dict(ref) for ref in expected_ci_refs],
            incident_ref=episode.incident_ref,
        )
    return ReplayResult(
        status="DRY_RUN_PLAN",
        episode_id=episode_id,
        reason="offline plan only; not verified against iTop",
        apply=False,
        expected_ci_refs=[_ci_ref_dict(ref) for ref in expected_ci_refs],
        adapter_status=None,
        incident_ref=episode.incident_ref,
        mutating_calls=0,
        live_verified=False,
    )


def _cluster_from_episode(episode: EpisodeRecord) -> EventCluster:
    return EventCluster(
        origin_host=episode.origin_host,
        noise_class=episode.noise_class,
        event_count=1,
        log_samples=[episode.summary or episode.root_cause],
        heuristic_priority=0.0,
        source_type="replay",
        stack_name=episode.stack_name,
        service_name=episode.service_name,
        message_signature=episode.root_cause,
    )


def _analysis_from_episode(episode: EpisodeRecord) -> LLMAnalysis:
    return LLMAnalysis(
        summary=episode.summary or episode.root_cause,
        severity=episode.severity,
        confidence=1.0,
        suggested_title=episode.suggested_title or episode.root_cause,
        suggested_labels=[],
        action="incident",
        raw_response="{}",
        root_cause=episode.root_cause,
        root_cause_description=episode.root_cause_description or episode.root_cause,
        impact_score=1,
        probability_score=1,
        priority=1.0,
        verdict="incident",
    )


def _mapping_conflict_reason(
    audit_events: list[dict[str, Any]],
    expected_ci_refs: list[FunctionalCIRef],
) -> str | None:
    previous = _last_link_expectations(audit_events)
    if previous is None:
        return None
    current = {_ci_signature(ref) for ref in expected_ci_refs}
    if previous != current:
        return (
            "stored link expectations differ from current CI mapping; "
            "manual reconciliation required"
        )
    return None


def _last_link_expectations(audit_events: list[dict[str, Any]]) -> set[str] | None:
    for event in reversed(audit_events):
        links = event.get("links")
        if not isinstance(links, list):
            continue
        expectations: set[str] = set()
        for item in links:
            if not isinstance(item, dict):
                return {"<malformed-link-detail>"}
            if item.get("expected_ci_ref"):
                expectations.add(f"ref:{item['expected_ci_ref']}")
            elif item.get("ci_class") and item.get("ci_name") and item.get("source"):
                expectations.add(
                    f"name:{item['ci_class']}:{item['source']}:{item['ci_name']}"
                )
            elif item.get("link_key"):
                expectations.add(f"ledger:{item['link_key']}")
            else:
                expectations.add("<unknown-link-detail>")
        return expectations
    return None


def _ci_signature(ref: FunctionalCIRef) -> str:
    if ref.ref:
        return f"ref:{ref.ref}"
    return f"name:{ref.ci_class}:{ref.source}:{ref.name}"


def _ci_ref_dict(ref: FunctionalCIRef) -> dict[str, Any]:
    data = {
        "ci_class": ref.ci_class,
        "source": ref.source,
        "name": ref.name,
    }
    if ref.ref:
        data["ref"] = ref.ref
    if ref.object_id:
        data["object_id"] = ref.object_id
    return data


def _replay_result(
    result: IncidentAdapterResult,
    apply: bool,
    expected_ci_refs: list[FunctionalCIRef],
) -> ReplayResult:
    status = result.status
    reason = result.reason
    if result.status == "DRY_RUN":
        status = "DRY_RUN"
        reason = "Incident would be created; apply disabled"
    return ReplayResult(
        status=status,
        episode_id=result.episode_id,
        reason=reason,
        apply=apply,
        expected_ci_refs=[_ci_ref_dict(ref) for ref in expected_ci_refs],
        adapter_status=result.status,
        incident_ref=result.incident_ref,
        mutating_calls=result.mutating_calls,
        link_results=result.link_results,
        live_verified=True,
    )


def _pathb_cli_apply_allowed(environ: dict[str, str]) -> bool:
    return (
        environ.get("DRY_RUN", "true").strip().lower() in {"0", "false", "no"}
        and environ.get("AI_AGENT_INCIDENT_MODE", "dry_run").strip().lower() == "apply"
    )


def _config_from_env(*, apply: bool, environ: dict[str, str]) -> IncidentAdapterConfig | str:
    if apply and not _pathb_cli_apply_allowed(environ):
        return "apply requires DRY_RUN=false and AI_AGENT_INCIDENT_MODE=apply"
    org_id = (environ.get("AI_AGENT_ITOP_ORG_ID") or environ.get("ITOP_ORG_ID") or "").strip()
    if not org_id:
        return "missing AI_AGENT_ITOP_ORG_ID/ITOP_ORG_ID"
    return IncidentAdapterConfig(org_id=org_id, apply=apply)


def _live_read_config_from_env(environ: dict[str, str]) -> IncidentAdapterConfig | str:
    org_id = (environ.get("AI_AGENT_ITOP_ORG_ID") or environ.get("ITOP_ORG_ID") or "").strip()
    if not org_id:
        return "missing AI_AGENT_ITOP_ORG_ID/ITOP_ORG_ID"
    return IncidentAdapterConfig(org_id=org_id, apply=False)


def _build_pathb_read_client_from_env(environ: dict[str, str]) -> ItopRestClient | str:
    base_url = (
        environ.get("AI_AGENT_ITOP_BASE_URL")
        or environ.get("ITOP_BASE_URL")
        or environ.get("ITOP_URL")
        or ""
    ).strip()
    token = resolve_optional_credential("AI_AGENT_PATHB_ITOP_READ_AUTH_TOKEN", environ=environ)
    if not base_url:
        return "missing AI_AGENT_ITOP_BASE_URL/ITOP_BASE_URL"
    if not token:
        return "missing dedicated AI_AGENT_PATHB_ITOP_READ_AUTH_TOKEN"
    try:
        timeout = int(environ.get("AI_AGENT_ITOP_TIMEOUT_SECONDS", "10"))
    except ValueError:
        timeout = 10
    return ItopRestClient(base_url=base_url, auth_token=token, timeout=max(1, timeout))


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Replay one Path B Incident episode")
    parser.add_argument("--episode-id", required=True)
    parser.add_argument("--apply", action="store_true", help="allow writes only with the explicit Path B env gates")
    parser.add_argument("--live-read", action="store_true", help="perform read-only iTop reconciliation with a dedicated read token")
    parser.add_argument("--json", action="store_true", help="emit machine-readable JSON")
    args = parser.parse_args(argv)

    try:
        if not args.apply and not args.live_read:
            result = replay_episode_offline_plan(
                store=IncidentEpisodeStore(),
                episode_id=args.episode_id,
            )
        else:
            if args.live_read and args.apply:
                payload = {
                    "status": "CONFLICT",
                    "episode_id": args.episode_id,
                    "reason": "--live-read and --apply are mutually exclusive",
                    "apply": bool(args.apply),
                }
                print(json.dumps(payload, sort_keys=True) if args.json else f"CONFLICT: {payload['reason']}")
                return _exit_code(payload["status"])
            client = _build_pathb_read_client_from_env(os.environ) if args.live_read else build_pathb_itop_client_from_env()
            config = _live_read_config_from_env(os.environ) if args.live_read else _config_from_env(apply=True, environ=os.environ)
            if isinstance(client, str) or isinstance(config, str):
                reason = client if isinstance(client, str) else config
                payload = {
                    "status": "PENDING",
                    "episode_id": args.episode_id,
                    "reason": reason,
                    "apply": bool(args.apply),
                }
                print(json.dumps(payload, sort_keys=True) if args.json else f"PENDING: {reason}")
                return _exit_code("PENDING")
            result = replay_episode(
                store=IncidentEpisodeStore(),
                client=client,
                episode_id=args.episode_id,
                config=config,
            )
    except IncidentLedgerError as exc:
        payload = {
            "status": "CONFLICT",
            "episode_id": args.episode_id,
            "reason": str(exc),
            "apply": bool(args.apply),
        }
        print(json.dumps(payload, sort_keys=True) if args.json else f"CONFLICT: {exc}")
        return _exit_code("CONFLICT")
    print(json.dumps(asdict(result), sort_keys=True) if args.json else _format_human(result))
    return _exit_code(result.status)


def _format_human(result: ReplayResult) -> str:
    return (
        f"{result.status}: episode={result.episode_id} "
        f"incident={result.incident_ref or '-'} reason={result.reason}"
    )


def _exit_code(status: str) -> int:
    if status in {"COMPLETE", "DRY_RUN_PLAN", "DRY_RUN"}:
        return 0
    if status in {"PENDING", "LINKS_PENDING"}:
        return 2
    if status == "UNCERTAIN":
        return 3
    if status == "CONFLICT":
        return 4
    return 5


if __name__ == "__main__":
    raise SystemExit(main())
