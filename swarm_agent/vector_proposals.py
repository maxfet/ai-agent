"""Review-only Vector riclassification proposal writer."""

from __future__ import annotations

import json
import logging
import os
from datetime import datetime, timezone
from pathlib import Path

logger = logging.getLogger(__name__)

_PROPOSALS_PATH = Path(
    os.environ.get(
        "VECTOR_PROPOSALS_PATH",
        "/mnt/glusterfs/data/ai-agent/vector_reclassification_proposals.md",
    )
)


def upsert_reclassification_proposal(entry: dict) -> None:
    """Scrive una proposta review-only per riclassificare un pattern benigno."""
    proposal = _proposal_for(entry)
    proposals = _load()
    proposals[proposal["pattern_id"]] = proposal
    _save(proposals)
    logger.info(
        "vector_proposals: proposta aggiornata pattern_id=%s target=%s",
        proposal["pattern_id"],
        proposal["target_file"],
    )


def load_proposals() -> list[dict]:
    return list(_load().values())


def _proposal_for(entry: dict) -> dict:
    source_type = entry.get("source_type") or "unknown"
    target_file = "vector-syslog.yaml" if source_type == "syslog" else "vector-agent.yaml"
    pattern = entry.get("message_signature") or entry.get("pattern") or ""
    return {
        "pattern_id": entry.get("pattern_id", ""),
        "created_at": datetime.now(timezone.utc).isoformat(),
        "target_file": target_file,
        "source_type": source_type,
        "origin_host": entry.get("origin_host", ""),
        "host_match": entry.get("host_match", ""),
        "app_match": entry.get("app_match", ""),
        "stack_name": entry.get("stack_name", ""),
        "service_name": entry.get("service_name", ""),
        "current_noise_class": entry.get("noise_class", ""),
        "suggested_noise_class": "normal_operation",
        "message_signature": pattern,
        "confirmed_count": entry.get("confirmed_count", entry.get("count", 0)),
        "confidence": entry.get("confidence", 0.0),
        "vrl_snippet": _vrl_snippet(pattern),
    }


def _vrl_snippet(pattern: str) -> str:
    escaped = pattern.replace("\\", "\\\\").replace('"', '\\"')
    return (
        f'if contains(downcase!(string!(.message)), "{escaped}") {{\n'
        '  .noise_class = "normal_operation"\n'
        "}"
    )


def _load() -> dict[str, dict]:
    if not _PROPOSALS_PATH.exists():
        return {}
    try:
        raw = _PROPOSALS_PATH.read_text(encoding="utf-8")
    except OSError as exc:
        logger.warning("vector_proposals: impossibile leggere report: %s", exc)
        return {}
    marker = "<!-- proposals-json:"
    if marker not in raw:
        return {}
    encoded = raw.split(marker, 1)[1].split("-->", 1)[0].strip()
    try:
        data = json.loads(encoded)
    except json.JSONDecodeError:
        logger.warning("vector_proposals: JSON embedded non valido")
        return {}
    return {item["pattern_id"]: item for item in data if item.get("pattern_id")}


def _save(proposals: dict[str, dict]) -> None:
    _PROPOSALS_PATH.parent.mkdir(parents=True, exist_ok=True)
    items = sorted(proposals.values(), key=lambda item: item["pattern_id"])
    lines = [
        "# AI agent — Proposte riclassificazione Vector",
        "",
        "Report review-only: non applica modifiche automatiche ai file Vector.",
        "",
    ]
    for item in items:
        lines.extend([
            f"## Pattern `{item['pattern_id']}`",
            "",
            f"- Target: `{item['target_file']}`",
            f"- Source: `{item['source_type']}`",
            f"- Host: `{item['host_match'] or item['origin_host']}`",
            f"- App/component: `{item['app_match'] or 'n/a'}`",
            f"- Stack/service: `{item['stack_name'] or 'n/a'}` / `{item['service_name'] or 'n/a'}`",
            f"- Noise class attuale: `{item['current_noise_class']}`",
            f"- Noise class suggerita: `{item['suggested_noise_class']}`",
            f"- Conferme: `{item['confirmed_count']}`",
            f"- Confidence: `{float(item['confidence']):.2f}`",
            "",
            "```vrl",
            item["vrl_snippet"],
            "```",
            "",
        ])
    lines.append(f"<!-- proposals-json: {json.dumps(items, ensure_ascii=False, sort_keys=True)} -->")
    tmp = _PROPOSALS_PATH.with_suffix(".tmp")
    tmp.write_text("\n".join(lines) + "\n", encoding="utf-8")
    tmp.replace(_PROPOSALS_PATH)
