"""
health.py — Moduli di health check infrastruttura pre-analisi (#9).

Verifica la raggiungibilità dei componenti critici (Swarm nodes, QNAP NAS,
Ubiquiti UDM Pro) prima di eseguire un run di analisi. Usato per:
  - Arricchire il context LLM con lo stato infrastruttura corrente
  - Gating: interrompere il run se il swarm manager è irraggiungibile
  - Evitare falsi positivi su host temporaneamente offline per manutenzione
"""

from __future__ import annotations

import logging
import os
import socket
import time
from dataclasses import dataclass, field

logger = logging.getLogger(__name__)

# ---------------------------------------------------------------------------
# Config da env
# ---------------------------------------------------------------------------

_SWARM_MANAGER_HOST = os.environ.get("SWARM_MANAGER_HOST", "192.168.3.3")
_SWARM_WORKER2_HOST = os.environ.get("SWARM_WORKER2_HOST", "192.168.3.6")
_QNAP_HOST = os.environ.get("QNAP_HOST", "192.168.3.4")
_QNAP_PORT = int(os.environ.get("QNAP_PORT", "11443"))
_UBIQUITI_HOST = os.environ.get("UBIQUITI_HOST", "192.168.3.1")
_UBIQUITI_PORT = int(os.environ.get("UBIQUITI_PORT", "443"))


# ---------------------------------------------------------------------------
# Dataclasses
# ---------------------------------------------------------------------------


@dataclass
class ComponentHealth:
    name: str
    reachable: bool
    latency_ms: float | None = None
    detail: str = ""


@dataclass
class InfraHealth:
    checks: list[ComponentHealth] = field(default_factory=list)

    @property
    def swarm_healthy(self) -> bool:
        """True se almeno il manager è raggiungibile."""
        return any(c.name == "swarm_manager" and c.reachable for c in self.checks)

    @property
    def all_healthy(self) -> bool:
        return all(c.reachable for c in self.checks)

    def is_host_reachable(self, hostname_fragment: str) -> bool:
        """Verifica se un host (per nome parziale) è reachable."""
        frag = hostname_fragment.lower()
        for c in self.checks:
            if frag in c.name.lower() and c.reachable:
                return True
        return False

    def summary(self) -> str:
        parts = []
        for c in self.checks:
            status = "ok" if c.reachable else "DOWN"
            lat = f"({c.latency_ms:.0f}ms)" if c.latency_ms is not None else ""
            parts.append(f"{c.name}={status}{lat}")
        return " | ".join(parts)


# ---------------------------------------------------------------------------
# Funzioni pubbliche
# ---------------------------------------------------------------------------


def run_all_checks(timeout_s: float = 3.0) -> InfraHealth:
    """Esegue tutti i check infrastruttura e restituisce InfraHealth."""
    checks = [
        check_tcp("swarm_manager", _SWARM_MANAGER_HOST, 22, timeout_s),
        check_tcp("swarm_worker2", _SWARM_WORKER2_HOST, 22, timeout_s),
        check_tcp("qnap_nas", _QNAP_HOST, _QNAP_PORT, timeout_s),
        check_tcp("ubiquiti_udm", _UBIQUITI_HOST, _UBIQUITI_PORT, timeout_s),
    ]
    health = InfraHealth(checks=checks)
    logger.info("infra health: %s", health.summary())

    if not health.swarm_healthy:
        logger.warning(
            "swarm_manager (%s:22) irraggiungibile — analisi potrebbe essere degradata",
            _SWARM_MANAGER_HOST,
        )
    return health


def check_tcp(name: str, host: str, port: int, timeout_s: float = 3.0) -> ComponentHealth:
    """TCP connect check su host:port. Non trasmette dati — solo verifica connettività."""
    t0 = time.monotonic()
    try:
        with socket.create_connection((host, port), timeout=timeout_s):
            latency_ms = (time.monotonic() - t0) * 1000
            return ComponentHealth(name=name, reachable=True, latency_ms=latency_ms)
    except (OSError, socket.timeout) as exc:
        latency_ms = (time.monotonic() - t0) * 1000
        return ComponentHealth(
            name=name,
            reachable=False,
            latency_ms=latency_ms,
            detail=str(exc),
        )
