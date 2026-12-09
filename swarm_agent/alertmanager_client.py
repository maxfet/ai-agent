"""Fail-closed auto-silence compatibility entrypoint (#830).

An LLM normal-operation verdict is not independent proof of benignity.
No observed Alertmanager label schema currently establishes safe host/service
scope. Disable only this side effect until separately reviewed, evidence-backed
matcher and benignity policies exist; catalog and email routes remain active.
"""
from __future__ import annotations

import logging
import os

logger = logging.getLogger(__name__)
# Preserve bootstrap observability; this flag cannot enable auto-silence.
_DRY_RUN = os.environ.get("DRY_RUN", "true").lower() in ("1", "true", "yes")


def create_silence(noise_class: str, origin_host: str, duration_hours: int = 48) -> list[str]:
    """Never submit a broad silence, including when global DRY_RUN is false."""
    logger.info("auto_silence_skipped reason=identity_and_benignity_not_proven")
    return []
