"""
sift.py — Intake, deduplicazione e pre-score degli eventi in ingresso.

Riceve una lista di raw events (da webhook Grafana o da query Loki),
li raggruppa in cluster omogenei (stessa origin_host + noise_class),
calcola la priorità euristica e prepara i payload per l'orchestrator.
"""

from __future__ import annotations

import logging
import re
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any

from .priority import heuristic_priority

logger = logging.getLogger(__name__)

# ---------------------------------------------------------------------------
# Costanti
# ---------------------------------------------------------------------------

_MAX_SAMPLES_PER_CLUSTER = 10
_MAX_SAMPLE_CHARS = 300  # tronca sample verbosi per evitare token overflow LLM
_EXCLUDED_NOISE_CLASSES = {"udm_internal"}
_EXCLUDED_NOISE_PREFIXES = ("wifi_",)

# Pattern di sistema noti come rumore benigno: tuple di sottostringhe che devono
# essere TUTTE presenti nella firma normalizzata perché il cluster venga scartato
# prima del triage LLM. Ogni entry è (substring1, substring2, ...).
_BENIGN_SIGNATURE_SUBSTRINGS: tuple[tuple[str, ...], ...] = (
    # fwupd non riesce a leggere FFU capability su eMMC BCM2711 (Raspberry Pi 4)
    # — il chip non supporta FFU, il messaggio è atteso ad ogni avvio fwupd
    ("fwupd", "ffu_"),
    # Docker Swarm emette rmServiceBinding warning durante reconciliazione task
    # — stato transitorio normale, non indica perdita di servizio
    ("rmservicebinding", "transient state"),
    # UniFi OS: udapi-server ha worker figli che inviano sd_notify; systemd
    # lo rifiuta perché non è il PID principale — quirk noto di UniFi OS
    ("udapi-server", "notification message from", "permitted for main pid"),
    # UniFi DPI: ubnt-dpi-util timeout socket su interfaccia/porta non attiva
    ("ubnt-dpi-util", "socket was closed", "timeout"),
    # Ubuntu Pro: esm_cache tenta lettura di /sys/firmware/devicetree/base/model
    # come utente non privilegiato su RPi4 — task background non critico
    ("ubuntupro", "esm_cache", "permission denied"),
    # apt-helper esegue nm-online come pre-check; i nodi usano systemd-networkd,
    # non NetworkManager — errore atteso e ininfluente
    ("nm-online", "returned an error code"),
    # fwupd su Raspberry senza sleep interface espone warning mem_sleep mancante
    # — comportamento atteso su piattaforme senza supporto sospensione
    ("fupluginlinuxsleep", "/sys/power/mem_sleep", "no such file or directory"),
    # unattended-upgrade con warning fork in processo multi-threaded su Python 3.12
    # — warning noto upstream, non evidenza di fault operativo cluster
    ("unattended-upgrade", "deprecationwarning", "use of fork"),
    # AppArmor nega chiamate D-Bus a /org/freedesktop/DBus su Ubuntu 24.04
    # — rumore noto del profilo di default, nessun impatto operativo
    ("apparmor", "dbus_method_call", "freedesktop"),
    # dbus-daemon: 'whoopsie' non installato ma referenziato in config D-Bus
    # — artifact del pacchetto base Ubuntu, assenza di whoopsie è volontaria
    ("whoopsie", "message bus configuration"),
    # UniFi UDM Pro: WAN2 geoinfo error quando WAN2 usa IP privato (err-code=4)
    ("wan_geoinfo_error_cb",),
)


# ---------------------------------------------------------------------------
# Dataclasses
# ---------------------------------------------------------------------------


@dataclass
class EventCluster:
    """Un cluster di eventi omogenei con stesso contesto e firma messaggio."""

    origin_host: str
    noise_class: str
    event_count: int
    log_samples: list[str]
    heuristic_priority: float
    window_hours: int = 24
    source_type: str = "unknown"
    collector: str = "unknown"
    app: str | None = None
    component: str | None = None
    stack_name: str | None = None       # da com_docker_stack_namespace
    service_name: str | None = None
    container_name: str | None = None
    message_signature: str = ""
    detector_type: str | None = None    # "dbscan" | "mad"
    source_first_seen: datetime | None = None
    source_last_seen: datetime | None = None
    source_event_ids: list[str] = field(default_factory=list)
    source_timestamp_count: int = 0
    upstream_critical: bool = False
    first_seen: datetime = field(
        default_factory=lambda: datetime.now(timezone.utc)
    )


def has_critical_signal(cluster: EventCluster) -> bool:
    """Recognizable upstream kernel evidence, not heuristic score or LLM severity.

    This is prioritization and a suppression guard, never authority to create an
    Incident. Unknown critical failures still require LLM classification.
    """
    if cluster.upstream_critical or cluster.noise_class == "critical_kernel":
        return True
    # Our own verdicts can quote kernel signatures. Those narratives are not a
    # second upstream fault: retain the existing self-observation loop filter.
    # Explicit upstream severity/class still wins, including for this service.
    if cluster.service_name == "ai-agent_swarm-ai-agent":
        return False
    text = "\n".join([cluster.message_signature, *cluster.log_samples]).lower()
    return bool(re.search(
        r"kernel panic|kernel oops|ext4-fs error|out of memory: kill|oom-kill|"
        r"invoked oom-killer|i/o error.*(?:dev|sector)|filesystem corruption", text,
    ))


# ---------------------------------------------------------------------------
# Funzioni pubbliche
# ---------------------------------------------------------------------------


def ingest(
    raw_events: list[dict],
    window_hours: int = 24,
) -> list[EventCluster]:
    """Raggruppa raw events in cluster, deduplica e calcola priorità euristica.

    Ogni raw_event deve contenere almeno:
        origin_host: str   — hostname sorgente
        noise_class: str   — classe di rumore (investigate, hw_warning, …)
        message: str       — testo del log

    Campi opzionali:
        source_type: str   — "syslog" | "system" | "docker"
        collector: str     — collector Vector
        app/component: str — contesto applicativo, quando disponibile
        stack_name: str    — stack Docker, quando disponibile
        message_signature: str — firma normalizzata del messaggio

    Restituisce la lista di EventCluster ordinata per heuristic_priority desc
    (i cluster più critici vengono processati per primi dall'orchestrator).
    """
    clusters: dict[tuple[str, str, str, str, str, str, str], dict] = {}
    skipped_excluded = 0

    for event in raw_events:
        host = event.get("origin_host", "unknown")
        nc = event.get("noise_class", "unknown")
        if is_excluded_noise_class(nc):
            skipped_excluded += 1
            continue

        source_type = event.get("source_type", "unknown")
        # Pre-compute signature per verificare benign filter prima di clusterizzare
        _presig = signature_for_message(
            event.get("message_signature") or event.get("message", "")
        )
        critical = str(event.get("severity", "")).lower() == "critical" or has_critical_signal(EventCluster(
            host, nc, 1, [event.get("message", "")], 0, message_signature=_presig,
            service_name=event.get("service_name"),
        ))
        if _is_benign_signature(_presig) and not critical:
            skipped_excluded += 1
            continue
        stack_name = event.get("stack_name") or ""
        service_name = event.get("service_name") or ""
        message_signature = signature_for_message(
            event.get("message_signature") or event.get("message", "")
        )
        app_or_component = _cluster_context_key(
            event.get("app"),
            event.get("component"),
            message_signature,
        )
        key = (
            host,
            source_type,
            nc,
            stack_name,
            app_or_component,
            service_name,
            message_signature,
        )

        if key not in clusters:
            clusters[key] = {
                "origin_host": host,
                "noise_class": nc,
                "event_count": 0,
                "upstream_critical": False,
                "log_samples": [],
                "source_type": source_type,
                "collector": event.get("collector", "unknown"),
                "app": event.get("app"),
                "component": event.get("component"),
                "stack_name": event.get("stack_name"),
                "service_name": event.get("service_name"),
                "container_name": event.get("container_name"),
                "message_signature": message_signature,
                "detector_type": event.get("detector_type"),
                "window_hours": window_hours,
                "source_first_seen": None,
                "source_last_seen": None,
                "source_event_ids": [],
                "source_timestamp_count": 0,
            }

        c = clusters[key]
        c["event_count"] += 1
        c["upstream_critical"] = c["upstream_critical"] or critical
        event_ts = source_timestamp_from_event(event)
        if event_ts is not None:
            c["source_timestamp_count"] += 1
            if c["source_first_seen"] is None or event_ts < c["source_first_seen"]:
                c["source_first_seen"] = event_ts
            if c["source_last_seen"] is None or event_ts > c["source_last_seen"]:
                c["source_last_seen"] = event_ts
        event_id = source_event_id(event)
        if event_id and event_id not in c["source_event_ids"] and len(c["source_event_ids"]) < 20:
            c["source_event_ids"].append(event_id)
        msg = event.get("message", "")
        if msg and len(c["log_samples"]) < _MAX_SAMPLES_PER_CLUSTER:
            c["log_samples"].append(_truncate(msg))

    result: list[EventCluster] = []
    for c in clusters.values():
        hp = heuristic_priority(
            event_count=c["event_count"],
            origin_host=c["origin_host"],
            noise_class=c["noise_class"],
        )
        hp = _adjust_priority_for_signal(hp, c)
        result.append(
            EventCluster(
                origin_host=c["origin_host"],
                noise_class=c["noise_class"],
                event_count=c["event_count"],
                log_samples=c["log_samples"],
                heuristic_priority=hp,
                window_hours=c["window_hours"],
                source_type=c["source_type"],
                collector=c["collector"],
                app=c["app"],
                component=c["component"],
                stack_name=c["stack_name"],
                service_name=c["service_name"],
                container_name=c["container_name"],
                message_signature=c["message_signature"],
                detector_type=c["detector_type"],
                source_first_seen=c["source_first_seen"],
                source_last_seen=c["source_last_seen"],
                source_event_ids=c["source_event_ids"],
                source_timestamp_count=c["source_timestamp_count"],
                upstream_critical=c["upstream_critical"],
            )
        )

    result.sort(key=lambda x: x.heuristic_priority, reverse=True)

    logger.info(
        "sift: %d raw events → %d cluster, skipped_excluded=%d (top: host=%s hp=%.1f)",
        len(raw_events),
        len(result),
        skipped_excluded,
        result[0].origin_host if result else "-",
        result[0].heuristic_priority if result else 0.0,
    )
    return result


# ---------------------------------------------------------------------------
# Internals
# ---------------------------------------------------------------------------


def _truncate(s: str) -> str:
    if len(s) <= _MAX_SAMPLE_CHARS:
        return s
    return s[:_MAX_SAMPLE_CHARS] + "…"


def is_excluded_noise_class(noise_class: object) -> bool:
    """True per classi note come rumore benigno da non inviare al triage."""
    nc = str(noise_class or "").strip().lower()
    return nc in _EXCLUDED_NOISE_CLASSES or nc.startswith(_EXCLUDED_NOISE_PREFIXES)


def source_timestamp_from_event(event: dict[str, Any]) -> datetime | None:
    """Best-effort extraction of the source event timestamp.

    Loki provides nanosecond timestamps out-of-band in the `values` array; the
    webhook provides `startsAt`/`endsAt`. These are source times and must stay
    distinct from EventCluster.first_seen, which is the analysis time fallback.
    """
    for key in ("source_ts_ns", "loki_ts_ns"):
        raw = event.get(key)
        if raw in (None, ""):
            continue
        try:
            return datetime.fromtimestamp(int(str(raw)) / 1_000_000_000, timezone.utc)
        except (TypeError, ValueError, OSError):
            continue
    for key in ("startsAt", "starts_at", "timestamp", "time"):
        raw = event.get(key)
        parsed = _parse_datetime(raw)
        if parsed is not None:
            return parsed
    return None


def source_event_id(event: dict[str, Any]) -> str:
    """Return a non-secret source event identifier when one is available."""
    for key in ("fingerprint", "alert_fingerprint", "event_id", "source_event_id"):
        raw = str(event.get(key) or "").strip()
        if raw:
            return raw[:128]
    raw_ts = event.get("source_ts_ns") or event.get("loki_ts_ns")
    if raw_ts:
        return f"loki:{raw_ts}"
    return ""


def _parse_datetime(raw: object) -> datetime | None:
    if raw in (None, ""):
        return None
    text = str(raw).strip()
    if not text:
        return None
    if text.endswith("Z"):
        text = text[:-1] + "+00:00"
    try:
        parsed = datetime.fromisoformat(text)
    except ValueError:
        return None
    if parsed.tzinfo is None:
        return parsed.replace(tzinfo=timezone.utc)
    return parsed.astimezone(timezone.utc)


def _is_benign_signature(signature: str) -> bool:
    """True se la firma normalizzata corrisponde a un pattern di sistema benigno.

    Controlla ogni entry di _BENIGN_SIGNATURE_SUBSTRINGS: se tutte le sottostringhe
    di un'entry sono presenti nella firma, il cluster viene scartato prima del LLM.
    """
    sig = signature.lower()
    return any(all(sub in sig for sub in subs) for subs in _BENIGN_SIGNATURE_SUBSTRINGS)


def signature_for_message(message: str) -> str:
    """Restituisce una firma stabile del messaggio per dedup/clustering."""
    text = message.lower()
    text = _normalize_known_system_signature(text)
    text = _normalize_dns_timeout_signature(text)
    text = _normalize_prometheus_tsdb_signature(text)
    text = re.sub(r"\b\d{4}-\d{2}-\d{2}[t\s]\d{2}:\d{2}:\d{2}(?:[.,]\d+)?(?:z|[+-]\d{2}:?\d{2})?\b", " <ts> ", text)
    text = re.sub(r"\b[a-z]{3}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2}\b", " <ts> ", text)
    text = re.sub(r"\b\d{1,3}(?:\.\d{1,3}){3}(?::\d+)?\b", " <ip> ", text)
    text = re.sub(r"\b[0-9a-f]{8,}\b", " <hex> ", text)
    text = re.sub(r"\[[0-9]+\]", "[<pid>]", text)
    text = re.sub(r"\bpid[=:\s]+[0-9]+\b", "pid=<num>", text)
    text = re.sub(r"\b\d+\b", "<num>", text)
    text = re.sub(r"[^a-z0-9_./:-]+", " ", text)
    text = re.sub(r"\s+", " ", text).strip()
    return text[:180] or "empty_message"


def _cluster_context_key(app: object, component: object, message_signature: str) -> str:
    """Restituisce il contesto stabile da usare nella chiave di clustering."""
    signature = str(message_signature or "").lower()
    if _is_known_contextless_signature(signature):
        return ""
    return str(app or component or "")


def _is_known_contextless_signature(signature: str) -> bool:
    """True per pattern in cui app/component e' rumore laterale o temporale."""
    return any(
        marker in signature
        for marker in (
            "prometheus tsdb meta.json missing",
            "networkd-dispatcher unknown interface index",
            "kernel rpc_check_timeout callbacks suppressed",
            "kex_exchange_identification: connection closed by remote host",
        )
    )


def _normalize_known_system_signature(text: str) -> str:
    """Aggrega varianti note della stessa root cause system."""
    if "rpc_check_timeout" in text and "callbacks suppressed" in text:
        return "kernel rpc_check_timeout callbacks suppressed"
    if (
        "networkd-dispatcher" in text
        and (
            "unknown interface index" in text
            or "unknown index" in text
            or "interface veth" in text and "not found" in text
        )
    ):
        return "networkd-dispatcher unknown interface index"
    if "rmservicebinding" in text and "transient state" in text:
        return "dockerd rmservicebinding possible transient state"
    if "wan_geoinfo_error_cb" in text:
        return "mcad wan geoinfo error wan2"
    return text


def _normalize_dns_timeout_signature(text: str) -> str:
    """Aggrega i timeout DNS UniFi per AP/finestra invece che per dominio."""
    if "sta_tracker" not in text or "dns request timed out" not in text:
        return text
    text = re.sub(r"\bquery:\s*\S+", "query:<domain>", text)
    text = re.sub(r"\btxn_id\s+[0-9a-fx]+", "txn_id <id>", text)
    text = re.sub(r"\bsrcport\s+\d+", "srcport <port>", text)
    return text


def _normalize_prometheus_tsdb_signature(text: str) -> str:
    """Aggrega errori TSDB Prometheus per causa, non per block-id."""
    if "meta.json" not in text or "/prometheus/" not in text:
        return text
    if (
        "failed to read meta.json" in text
        or "compaction failed" in text
        or "plan compaction" in text
    ):
        return "prometheus tsdb meta.json missing"
    text = re.sub(r"/prometheus/[a-z0-9]+/meta\.json", "/prometheus/block/meta.json", text)
    text = re.sub(r"\bdir\s*=?\s*/prometheus/[a-z0-9]+\b", "dir=/prometheus/block", text)
    return text


def _adjust_priority_for_signal(priority: float, cluster: dict) -> float:
    """Promuove segnali noti ad alto impatto prima del rate limit issue."""
    service_name = str(cluster.get("service_name") or "").lower()
    signature = str(cluster.get("message_signature") or "").lower()
    if service_name == "monitoring_prometheus" and "meta.json" in signature:
        return max(priority, 25.0)
    return priority
