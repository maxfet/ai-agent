"""Loki client per il cron giornaliero dell'agent.

Interroga Grafana Cloud Loki per tutti gli eventi gia' classificati come
``noise_class="investigate"`` dai collector Vector e restituisce raw_events
compatibili con ``sift.ingest()``.
"""

from __future__ import annotations

import json
import logging
import os
import re
import time
import math
from typing import Any

logger = logging.getLogger(__name__)

_LOKI_URL = os.environ.get(
    "GRAFANA_CLOUD_LOKI_URL",
    os.environ.get("GRAFANA_CLOUD_LOGS_URL", "https://logs-prod-eu-west-0.grafana.net"),
)
_LOKI_USER = os.environ.get(
    "GRAFANA_CLOUD_LOKI_USER",
    os.environ.get("GRAFANA_CLOUD_LOGS_USER", ""),
)
# Letto a runtime (non a livello di modulo) per evitare race con load_dotenv.
_LOKI_TOKEN: str = ""  # lazy — aggiornato da _get_token()


def _get_token() -> str:
    """Legge GRAFANA_CLOUD_LOGS_TOKEN dall'env al momento della chiamata."""
    return os.environ.get("GRAFANA_CLOUD_LOGS_TOKEN", "")

# Limite eventi per sorgente (evita token overflow LLM in orchestrator).
_MAX_EVENTS_PER_SOURCE = int(os.environ.get("LOKI_MAX_EVENTS_PER_SOURCE", "200"))

_DEFAULT_SWARM_NODE_HOSTS = {
    "jk6gimfdec5aobrdf659vk8pn": "ubntraspberrypi",
    "8rrd4a3vnpeqgqlg5vgxf8t76": "ubntraspberrypi2",
    # Historical worker2 node ID retained for older Loki records.
    "jp8tv0kagsk37vqj037kx4vnz": "ubntraspberrypi2",
}
_DEFAULT_ORIGIN_HOST_ALIASES = {
    "596416985a5e": "ubntraspberrypi",
    "fd7675bdb5b3": "ubntraspberrypi2",
}

# ---------------------------------------------------------------------------
# Query investigate per sorgente
# ---------------------------------------------------------------------------

_INVESTIGATE_QUERIES: list[tuple[str, str]] = [
    (
        "syslog",
        '{site="ciampino",collector="vector-syslog",source="syslog",noise_class="investigate"}',
    ),
    (
        "system",
        '{site="ciampino",collector="vector-agent",source="system",noise_class="investigate"}',
    ),
    (
        "docker",
        '{site="ciampino",collector="vector-agent",source="docker",noise_class="investigate"}',
    ),
]


# ---------------------------------------------------------------------------
# Funzione pubblica
# ---------------------------------------------------------------------------


class EventBatch(list):
    """List-compatible acquisition result with exact half-open coverage ranges."""
    def __init__(self):
        super().__init__()
        self.coverage = {"complete": False, "sources": {}, "incomplete_ranges": []}


class LokiCoverageError(ValueError):
    """Safe constant reason for incomplete source intervals."""


async def query_classified_events(window_hours: int = 24, *, recovery_ranges: list[dict] | None = None) -> list[dict]:
    """Bisect saturated [start,end) ranges; never advance past tied timestamps.

    Page size is a transport bound, not a cluster quota. Saturation at one
    nanosecond or resource/transport failure leaves an exact recoverable range.
    Only complete leaf responses are admitted, avoiding partial-parent bias.
    """
    batch = EventBatch()
    end_ns = time.time_ns()
    start_ns = end_ns - window_hours * 3600 * 1_000_000_000
    batch.coverage.update(start_ns=start_ns, end_ns=end_ns)
    token = _get_token()
    try:
        import httpx
    except ModuleNotFoundError:
        httpx = None
    try:
        budget = float(os.environ.get("LOKI_ACQUISITION_BUDGET_SECONDS", "120"))
        valid_budget = math.isfinite(budget) and budget >= 0
    except ValueError:
        budget, valid_budget = 0, False
    deadline = time.monotonic() + max(0, budget)
    if recovery_ranges is not None:
        allowed = set(_INVESTIGATE_QUERIES)
        if not recovery_ranges or any((item.get("source"), item.get("query")) not in allowed
                or type(item.get("start_ns")) is not int or type(item.get("end_ns")) is not int
                or item["start_ns"] >= item["end_ns"] for item in recovery_ranges):
            raise ValueError("invalid explicit recovery selection")
        batch.coverage["requested_recovery_ranges"] = recovery_ranges
        batch.coverage.update(start_ns=min(x["start_ns"] for x in recovery_ranges),
                              end_ns=max(x["end_ns"] for x in recovery_ranges))
    seen = set()
    for source, query in _INVESTIGATE_QUERIES:
        metric = {"requests": 0, "received": 0, "admitted": 0, "duplicates": 0,
                  "benign": 0, "complete_ranges": [], "complete": True}
        batch.coverage["sources"][source] = metric
        ranges = [(start_ns, end_ns)] if recovery_ranges is None else [
            (item["start_ns"], item["end_ns"]) for item in recovery_ranges
            if item["source"] == source and item["query"] == query]
        if any(type(lo) is not int or type(hi) is not int or lo >= hi for lo, hi in ranges):
            raise ValueError("invalid explicit recovery range")
        while ranges:
            lo, hi = ranges.pop()
            reason = None
            if not token or httpx is None:
                reason = "missing_credentials_or_client"
            elif not valid_budget:
                reason = "invalid_resource_budget"
            elif _MAX_EVENTS_PER_SOURCE <= 0:
                reason = "invalid_page_size"
            elif time.monotonic() >= deadline:
                reason = "resource_budget_exhausted"
            if reason:
                metric["complete"] = False
                batch.coverage["incomplete_ranges"].append(dict(source=source, query=query, start_ns=lo, end_ns=hi, reason=reason))
                continue
            try:
                async with httpx.AsyncClient(base_url=_LOKI_URL, auth=(_LOKI_USER, token), timeout=30.0) as client:
                    metric["requests"] += 1
                    response = await client.get("/loki/api/v1/query_range", params={
                        "query": query, "start": str(lo), "end": str(hi),
                        "limit": _MAX_EVENTS_PER_SOURCE, "direction": "backward"})
                    response.raise_for_status()
                    data = response.json()
                    if data.get("status") != "success" or data.get("data", {}).get("resultType") != "streams":
                        raise LokiCoverageError("unexpected_response_schema")
                    rows = [(stream.get("stream", {}), int(ts), line)
                            for stream in data["data"]["result"] for ts, line in stream.get("values", [])]
                    if any(not lo <= ts < hi for _, ts, _ in rows):
                        raise LokiCoverageError("range_boundary_violation")
                metric["received"] += len(rows)
                if len(rows) >= _MAX_EVENTS_PER_SOURCE:
                    if hi - lo <= 1:
                        raise LokiCoverageError("timestamp_density_exceeds_page")
                    mid = (lo + hi) // 2
                    ranges.extend([(lo, mid), (mid, hi)])
                    continue
                # The watermark consists of completed disjoint leaf ranges;
                # no global cursor moves over an unobserved gap.
                staged = []
                leaf_seen = set()
                for labels, ts, line in rows:
                    identity = (tuple(sorted(labels.items())), ts, line)
                    if identity in seen or identity in leaf_seen:
                        metric["duplicates"] += 1
                        continue
                    leaf_seen.add(identity)
                    event = _raw_event_from_loki_line(labels, line, source_ts_ns=str(ts))
                    if is_benign_investigate_event(event):
                        metric["benign"] += 1
                        continue
                    staged.append(event)
                seen.update(leaf_seen)
                batch.extend(staged)
                metric["admitted"] += len(staged)
                metric["complete_ranges"].append([lo, hi])
            except Exception as exc:
                metric["complete"] = False
                batch.coverage["incomplete_ranges"].append(dict(source=source, query=query, start_ns=lo, end_ns=hi, reason=str(exc) if isinstance(exc, LokiCoverageError) else type(exc).__name__))
                logger.warning("loki_acquisition_incomplete source=%s error_type=%s", source, type(exc).__name__)
    batch.coverage["complete"] = not batch.coverage["incomplete_ranges"]
    logger.info("loki_coverage complete=%s events=%d incomplete_ranges=%d",
                batch.coverage["complete"], len(batch), len(batch.coverage["incomplete_ranges"]))
    return batch


async def query_context_events(
    *,
    origin_host: str,
    noise_class: str,
    window_minutes: int = 60,
    limit: int = 50,
) -> list[dict]:
    """Recupera log reali Loki per un alert webhook.

    Il webhook usa Grafana solo come trigger: questa funzione cerca eventi gia'
    classificati da Vector con stesso host e noise_class nella finestra recente.
    """
    loki_token = _get_token()
    if not loki_token:
        logger.warning("GRAFANA_CLOUD_LOGS_TOKEN non configurato — context Loki skip")
        return []
    if not origin_host or origin_host == "unknown" or not noise_class:
        return []
    try:
        import httpx
    except ModuleNotFoundError:
        logger.warning("loki_client: pacchetto httpx non installato — context Loki skip")
        return []

    now_ns = int(time.time() * 1_000_000_000)
    start_ns = int((time.time() - window_minutes * 60) * 1_000_000_000)
    logql = (
        '{site="ciampino",noise_class="'
        + _escape_label_value(noise_class)
        + '",origin_host="'
        + _escape_label_value(origin_host)
        + '"}'
    )

    raw_events: list[dict] = []
    async with httpx.AsyncClient(
        base_url=_LOKI_URL,
        auth=(_LOKI_USER, loki_token),
        timeout=30.0,
    ) as client:
        try:
            resp = await client.get(
                "/loki/api/v1/query_range",
                params={
                    "query": logql,
                    "start": str(start_ns),
                    "end": str(now_ns),
                    "limit": str(limit),
                    "direction": "backward",
                },
            )
            resp.raise_for_status()
            data = resp.json()
        except httpx.HTTPStatusError as exc:
            logger.warning(
                "loki_client: HTTP %s per context host=%s noise_class=%s",
                exc.response.status_code,
                origin_host,
                noise_class,
            )
            return []
        except Exception as exc:
            logger.warning(
                "loki_client: errore context host=%s noise_class=%s: %s",
                origin_host,
                noise_class,
                exc,
            )
            return []

    for stream in data.get("data", {}).get("result", []):
        labels = stream.get("stream", {})
        for ts, line in stream.get("values", []):
            event = _raw_event_from_loki_line(labels, line, source_ts_ns=ts)
            if is_benign_investigate_event(event):
                continue
            raw_events.append(event)

    logger.info(
        "loki_client: context host=%s noise_class=%s window=%dm → %d eventi",
        origin_host,
        noise_class,
        window_minutes,
        len(raw_events),
    )
    return raw_events


def _raw_event_from_loki_line(
    labels: dict[str, str],
    line: str,
    source_ts_ns: str | int | None = None,
) -> dict[str, Any]:
    """Converte una riga Loki in raw_event per sift.

    I collector non espongono tutti gli stessi campi come label: syslog mantiene
    ``origin_host`` nel JSON, mentre docker/system lo espongono anche come label.
    Per questo facciamo merge label + payload JSON.
    """
    payload = _parse_json_line(line)
    source_type = _first_non_empty(
        labels.get("source"),
        labels.get("source_type"),
        payload.get("source_type"),
        "unknown",
    )
    message = _first_non_empty(payload.get("message"), line, "")
    raw_service_name = _first_non_empty(
        labels.get("service_name"),
        payload.get("service_name"),
        labels.get("container"),
        payload.get("container_name"),
        "",
    )
    node_host = _host_from_swarm_node(labels, payload, raw_service_name)
    origin_host = _normalize_origin_host(
        _first_non_empty(
            labels.get("origin_host"),
            payload.get("origin_host"),
            labels.get("host"),
            payload.get("host"),
            labels.get("hostname"),
            labels.get("instance"),
            "unknown",
        ),
        message,
        node_host,
    )
    service_name = normalize_service_name(raw_service_name)

    event = {
        "origin_host": origin_host,
        "noise_class": _first_non_empty(
            labels.get("noise_class"),
            payload.get("noise_class"),
            "investigate",
        ),
        "message": message,
        "severity": _first_non_empty(labels.get("severity"), payload.get("severity"), ""),
        "source_type": source_type,
        "collector": _first_non_empty(labels.get("collector"), payload.get("collector"), "unknown"),
        "stack_name": _empty_to_none(labels.get("stack_name") or payload.get("stack_name")),
        "service_name": _empty_to_none(service_name),
        "container_name": _empty_to_none(labels.get("container") or payload.get("container_name")),
        "app": _empty_to_none(payload.get("app")),
        "component": _empty_to_none(labels.get("component") or payload.get("component")),
    }
    if source_ts_ns not in (None, ""):
        event["source_ts_ns"] = str(source_ts_ns)
        event["source_event_id"] = f"loki:{source_ts_ns}"
    return event


def is_benign_investigate_event(event: dict[str, Any]) -> bool:
    """True for high-confidence benign events that should not reach triage."""
    message = str(event.get("message") or "").lower()
    stack_name = str(event.get("stack_name") or "").lower()
    service_name = str(event.get("service_name") or "").lower()
    if (
        "flag evaluation succeeded" in message
        and stack_name == "monitoring"
        and "grafana" in service_name
    ):
        return True
    return False


def normalize_service_name(raw: object) -> str:
    """Collapse Docker Swarm task/container names to stable service names."""
    service = str(raw or "").strip()
    if not service:
        return ""
    parts = service.split(".")
    if len(parts) >= 3 and parts[1].isdigit():
        return parts[0]
    if len(parts) >= 3 and _looks_like_task_suffix(parts[-1]):
        return parts[0]
    return service


def _normalize_origin_host(raw_host: object, message: str, node_host: str = "") -> str:
    host = str(raw_host or "").strip()
    if ":" in host:
        host = host.split(":", 1)[0]
    parsed_host = _host_from_message(message)
    if (not host or host == "unknown" or is_container_like_host(host)) and node_host:
        return node_host
    if (not host or host == "unknown" or is_container_like_host(host)) and parsed_host:
        return parsed_host
    if is_container_like_host(host):
        alias = _origin_host_alias_map().get(host.lower(), "")
        if alias:
            return alias
    return host or "unknown"


def is_container_like_host(host: object) -> bool:
    text = str(host or "").strip().lower()
    return bool(re.fullmatch(r"[0-9a-f]{12,64}", text))


def _host_from_message(message: str) -> str:
    text = message.strip()
    patterns = (
        # RFC3339/systemd style: 2026-05-25T23:40:57+02:00 host process[pid]:
        r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:[.,]\d+)?(?:Z|[+-]\d{2}:?\d{2})?\s+([A-Za-z0-9_.-]+)\s+",
        # Syslog style: May 26 08:45:47 host process[pid]:
        r"^[A-Z][a-z]{2}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2}\s+([A-Za-z0-9_.-]+)\s+",
    )
    for pattern in patterns:
        match = re.match(pattern, text)
        if match:
            candidate = match.group(1)
            if not is_container_like_host(candidate) and candidate.lower() not in {
                "dbg",
                "debug",
                "err",
                "error",
                "fatal",
                "ftl",
                "inf",
                "info",
                "trace",
                "warning",
                "wrn",
            }:
                return candidate
    return ""


def _looks_like_task_suffix(value: str) -> bool:
    return bool(re.fullmatch(r"[a-z0-9]{12,}", value))


def _host_from_swarm_node(
    labels: dict[str, Any],
    payload: dict[str, Any],
    service_or_container: str,
) -> str:
    node_id = _swarm_node_id_from_metadata(labels)
    if not node_id:
        node_id = _swarm_node_id_from_metadata(payload)
    if not node_id:
        node_id = _swarm_node_id_from_container_name(service_or_container)
    if not node_id:
        return ""
    return _swarm_node_host_map().get(node_id, "")


def _swarm_node_id_from_metadata(metadata: dict[str, Any]) -> str:
    nested_labels = metadata.get("label")
    if isinstance(nested_labels, dict):
        return str(nested_labels.get("com.docker.swarm.node.id") or "").strip().lower()
    for key in (
        "label.com.docker.swarm.node.id",
        "com.docker.swarm.node.id",
        "swarm_node_id",
    ):
        node_id = str(metadata.get(key) or "").strip().lower()
        if node_id:
            return node_id
    return ""


def _swarm_node_id_from_container_name(container_name: str) -> str:
    parts = str(container_name or "").split(".")
    if len(parts) >= 3 and not parts[1].isdigit() and _looks_like_task_suffix(parts[1]):
        return parts[1]
    return ""


def _swarm_node_host_map() -> dict[str, str]:
    mapping = dict(_DEFAULT_SWARM_NODE_HOSTS)
    raw = os.environ.get("SWARM_NODE_HOST_MAP", "").strip()
    return _parse_key_value_map(raw, mapping)


def _origin_host_alias_map() -> dict[str, str]:
    mapping = dict(_DEFAULT_ORIGIN_HOST_ALIASES)
    raw = os.environ.get("ORIGIN_HOST_ALIAS_MAP", "").strip()
    return _parse_key_value_map(raw, mapping)


def _parse_key_value_map(raw: str, defaults: dict[str, str]) -> dict[str, str]:
    mapping = dict(defaults)
    if not raw:
        return mapping
    try:
        parsed = json.loads(raw)
    except json.JSONDecodeError:
        parsed = None
    if isinstance(parsed, dict):
        mapping.update({str(key).strip().lower(): str(value).strip() for key, value in parsed.items() if value})
        return mapping
    for item in raw.split(","):
        if "=" not in item:
            continue
        node_id, hostname = item.split("=", 1)
        node_id = node_id.strip().lower()
        hostname = hostname.strip()
        if node_id and hostname:
            mapping[node_id] = hostname
    return mapping


def _parse_json_line(line: str) -> dict[str, Any]:
    try:
        parsed = json.loads(line)
    except json.JSONDecodeError:
        return {}
    return parsed if isinstance(parsed, dict) else {}


def _first_non_empty(*values: object) -> str:
    for value in values:
        if value is None:
            continue
        text = str(value)
        if text:
            return text
    return ""


def _empty_to_none(value: object) -> str | None:
    if value is None:
        return None
    text = str(value)
    return text or None


def _escape_label_value(value: str) -> str:
    return str(value).replace("\\", "\\\\").replace('"', '\\"')
