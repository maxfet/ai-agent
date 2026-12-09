"""
priority.py — Pre-scorer euristico e tier di priorità.

Assegna uno score di priorità stimata PRIMA della chiamata LLM,
in modo che l'orchestrator possa ordinare i cluster e processare
prima quelli più probabilmente critici.
"""

from __future__ import annotations

# ---------------------------------------------------------------------------
# Costanti guardrail (usate da orchestrator.py)
# ---------------------------------------------------------------------------

MIN_PRIORITY_FOR_ISSUE = 6   # warning only; confirmed critical bypasses this threshold

# Tier labels Gitea (priority = impact_score * probability_score, range 1-25)
PRIORITY_TIERS: list[tuple[tuple[int, int], str]] = [
    ((20, 25), "priority/critical"),
    ((12, 19), "priority/high"),
    ((6, 11),  "priority/medium"),
    ((1, 5),   "priority/low"),
]

# ---------------------------------------------------------------------------
# Hint di impatto per host (1-5)
# ---------------------------------------------------------------------------

HOST_IMPACT_HINT: dict[str, int] = {
    "ubntraspberrypi":  5,   # swarm manager
    "ubntraspberrypi2": 5,   # swarm worker
    "mfh-nas02":        4,   # QNAP NAS
    "mf-udm-1":         4,   # gateway UDM Pro
    "mikrotik":         3,   # router LTE failover
    "mf-ap":            2,   # access point UniFi
}

_DEFAULT_HOST_IMPACT = 2  # host sconosciuto o AP generico

# ---------------------------------------------------------------------------
# Hint di probabilità per noise_class (1-5)
# ---------------------------------------------------------------------------

NOISE_CLASS_PROBABILITY_HINT: dict[str, int] = {
    "critical_kernel": 5,
    "hw_warning":      4,
    "ap_driver_loop":  4,
    "investigate":     3,
    "auth_failure":    3,
}

_DEFAULT_NOISE_PROBABILITY = 2


# ---------------------------------------------------------------------------
# Funzioni pubbliche
# ---------------------------------------------------------------------------


def host_impact_hint(origin_host: str) -> int:
    """Restituisce l'hint di impatto per un host (1-5), case-insensitive."""
    host_lower = origin_host.lower()
    for key, value in HOST_IMPACT_HINT.items():
        if key in host_lower:
            return value
    return _DEFAULT_HOST_IMPACT


def heuristic_priority(
    event_count: int,
    origin_host: str,
    noise_class: str,
) -> float:
    """Calcola una priorità euristica pre-LLM.

    Returns un valore float nel range ~1-25, compatibile con il range
    priority = impact_score * probability_score restituito dall'LLM.
    Usata per ordinare i cluster prima di inviare al layer LLM.
    """
    # Normalizza event_count in hint 1-5 (scala logaritmica)
    if event_count <= 5:
        count_hint = 1
    elif event_count <= 20:
        count_hint = 2
    elif event_count <= 100:
        count_hint = 3
    elif event_count <= 500:
        count_hint = 4
    else:
        count_hint = 5

    impact = host_impact_hint(origin_host)
    probability = NOISE_CLASS_PROBABILITY_HINT.get(noise_class, _DEFAULT_NOISE_PROBABILITY)

    # Media pesata: impact conta doppio (più determinante del volume)
    return round((impact * 2 + probability + count_hint) / 4 * 5, 2)


def priority_tier_label(priority: float) -> str:
    """Restituisce il label Gitea del tier corrispondente alla priorità."""
    p = int(priority)
    for (low, high), label in PRIORITY_TIERS:
        if low <= p <= high:
            return label
    return "priority/low"
