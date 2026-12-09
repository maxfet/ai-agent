"""episode_fingerprint.py — Stable fingerprint for Path B incident episode dedup.

Extracted from the legacy ``gitea_client.py`` (issue #11 — Gitea issue opening,
now removed, see #695). This fingerprint has nothing to do with Gitea: it is a
pure hash over cluster metadata used by ``incident_ledger.IncidentEpisodeStore``
to distinguish recurring event patterns from genuinely distinct incidents.
"""

from __future__ import annotations

import hashlib

from .sift import EventCluster


def episode_fingerprint(cluster: EventCluster) -> str:
    """Firma stabile per deduplicare episodi senza fondere incidenti distinti."""
    parts = [
        cluster.origin_host,
        cluster.source_type,
        cluster.noise_class,
        cluster.stack_name or "",
        cluster.app or cluster.component or "",
        cluster.service_name or "",
        cluster.message_signature or _signature_from_samples(cluster.log_samples),
    ]
    normalized = "|".join(str(part).strip().lower() for part in parts)
    return hashlib.sha256(normalized.encode("utf-8")).hexdigest()[:16]


def _signature_from_samples(samples: list[str]) -> str:
    if not samples:
        return "empty_message"
    from .sift import signature_for_message

    return signature_for_message(samples[0])
