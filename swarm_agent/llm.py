"""
LLM client — Opzione B: OpenAI API diretta.
La API key viene letta da .env montato su GlusterFS, non dal repo.
"""

from __future__ import annotations

import logging
import os
import math
from dataclasses import dataclass

logger = logging.getLogger(__name__)

# ---------------------------------------------------------------------------
# Configurazione
# ---------------------------------------------------------------------------

_DEFAULT_MODEL = "gpt-4o-mini"
_MAX_TOKENS = 768
_TEMPERATURE = 0.2  # bassa per output deterministici e strutturati
_CONFIDENCE_THRESHOLD = 0.7  # incomplete classification, no Incident/silence
_REQUEST_TIMEOUT_SECONDS = 45.0


def _client():
    try:
        from openai import OpenAI
    except ModuleNotFoundError as exc:
        raise RuntimeError(
            "Pacchetto openai non installato. "
            "Installa le dipendenze da stacks/ai-agent/requirements.txt"
        ) from exc

    api_key = os.environ.get("OPENAI_API_KEY")
    if not api_key:
        raise RuntimeError(
            "OPENAI_API_KEY non trovata. "
            "Aggiungerla in /mnt/glusterfs/data/ai-agent/.env"
        )
    return OpenAI(api_key=api_key, timeout=_REQUEST_TIMEOUT_SECONDS, max_retries=0)


# ---------------------------------------------------------------------------
# Dataclasses output
# ---------------------------------------------------------------------------


@dataclass
class LLMAnalysis:
    # Campi originali (backward compat)
    summary: str          # descrizione human-readable del cluster
    severity: str         # "critical" | "warning" | "info"
    confidence: float     # 0.0 – 1.0 stimata dal modello
    suggested_title: str  # titolo issue Gitea suggerito
    suggested_labels: list[str]  # label Gitea da applicare
    action: str           # alias di verdict (backward compat)
    raw_response: str     # testo grezzo dal modello (per audit log)
    # Nuovi campi (issue #8)
    root_cause: str = ""              # slug machineable: "undervoltage", "wifi_channel_negotiation"
    root_cause_description: str = ""  # spiegazione human-readable 1-2 frasi
    impact_score: int = 1             # 1-5: impatto su swarm/NAS/networking
    probability_score: int = 1        # 1-5: probabilità ricorrenza 7gg
    priority: float = 1.0             # = impact_score * probability_score (calcolato)
    verdict: str = "log_only"         # "normal_operation" | "anomaly" | "incident" | "log_only"
    normal_op_pattern: str | None = None  # fingerprint se verdict=normal_operation
    classification_error: str | None = None
    prompt_tokens: int | None = None
    completion_tokens: int | None = None


# ---------------------------------------------------------------------------
# Prompt templates
# ---------------------------------------------------------------------------

_SYSTEM_PROMPT = """\
Sei un SRE esperto che analizza log di sistema di un cluster domestico (Docker Swarm su Raspberry Pi, \
router Ubiquiti, access point UniFi, NAS QNAP). Rispondi SEMPRE in JSON valido, senza markdown, \
senza testo fuori dal JSON.

Terminologia verdict:
- "normal_operation": comportamento atteso, ricorrente e benigno. Non richiede intervento. Fornisci normal_op_pattern.
- "anomaly": anomalia con root-cause identificabile che richiede una correzione concreta, ma senza urgenza immediata.
- "incident": problema attivo o ad alto impatto che richiede intervento urgente.
- "log_only": osservazione non azionabile. Non presentare una causa incerta come normale.
Non inventare guasti da metadata mancanti, listener opzionali, interfacce effimere o eventi isolati.
Distingui una conseguenza transitoria dallo stesso problema operativo; confidence non e prova di impatto.
"""

_INVESTIGATE_PROMPT = """\
Analizza il seguente cluster di eventi di log degli ultimi {window_hours}h.

Host: {origin_host}
Sorgente: {source_type}
Collector: {collector}
Stack Docker: {stack_name}
Servizio Docker: {service_name}
App/component: {app_component}
Tipo rilevamento ML: {detector_type}
noise_class: investigate
Message signature: {message_signature}
Numero eventi nel cluster: {event_count}
Campioni rappresentativi (max 10, troncati a 300 char):
{log_samples}

Produci un JSON con questa struttura esatta:
{{
  "summary": "<spiegazione in 2-3 frasi di cosa sta succedendo>",
  "severity": "<critical|warning|info>",
  "confidence": <float 0.0-1.0>,
  "root_cause": "<slug machineable snake_case, es. undervoltage, wifi_channel_negotiation, normal_dhcp_renewal>",
  "root_cause_description": "<spiegazione root cause in 1-2 frasi>",
  "impact_score": <int 1-5>,
  "probability_score": <int 1-5>,
  "suggested_title": "<titolo conciso per issue Gitea, max 80 caratteri>",
  "suggested_labels": ["<label1>", "<label2>"],
  "verdict": "<normal_operation|anomaly|incident|log_only>",
  "normal_op_pattern": "<fingerprint testuale del pattern se verdict=normal_operation, altrimenti null>"
}}

Scala impact_score (impatto se non risolto):
  5=swarm down o perdita dati, 4=servizio critico degradato (HA/MQTT/NAS), 3=servizio non critico degradato,
  2=impatto minimo, 1=cosmetic

Scala probability_score (probabilità ricorrenza 7gg):
  5=certo (causa sistemica), 4=molto probabile (già ricorrente), 3=possibile,
  2=improbabile (evento isolato), 1=molto improbabile

Regole:
- Non inventare problemi: se i log sembrano normali, verdict=normal_operation e fornisci normal_op_pattern
- verdict=anomaly solo se root_cause è chiara e richiede un intervento concreto non urgente
- verdict=incident solo se c'e' impatto attivo, rischio dati/sicurezza, servizio critico degradato o ripetizione pericolosa
- verdict=log_only se confidence<0.7 o root_cause incerta
- suggested_labels: scegli tra ["infrastructure", "bugfix", "incident", "stack/monitoring",
  "stack/homeassistant", "stack/zigbee", "stack/ai-agent", "stack/reverse-proxy-dmz"]
- se verdict=incident includi sempre "incident" in suggested_labels
"""

_HW_WARNING_PROMPT = """\
È stato rilevato un evento hardware critico.

Host: {origin_host}
noise_class: hw_warning
Evento: {log_sample}
Occorrenze nelle ultime 24h sullo stesso host: {event_count}

Produci un JSON con questa struttura esatta:
{{
  "summary": "<descrizione del problema hardware in 1-2 frasi>",
  "severity": "warning",
  "confidence": 0.9,
  "root_cause": "<slug machineable, es. undervoltage, overheating, disk_smart_error>",
  "root_cause_description": "<spiegazione root cause in 1-2 frasi>",
  "impact_score": <int 1-5>,
  "probability_score": <int 1-5>,
  "suggested_title": "<titolo conciso per issue Gitea, max 80 caratteri>",
  "suggested_labels": ["infrastructure", "incident"],
  "verdict": "incident",
  "normal_op_pattern": null
}}

Scala impact_score: 5=swarm down/perdita dati, 4=servizio critico, 3=degradato, 2=minimo, 1=cosmetic
Scala probability_score: 5=certo, 4=molto probabile, 3=possibile, 2=improbabile, 1=molto improbabile
"""

_AUTH_FAILURE_PROMPT = """\
È stato rilevato un tentativo di autenticazione fallito.

Host: {origin_host}
noise_class: auth_failure
Evento: {log_sample}

Produci un JSON con questa struttura esatta:
{{
  "summary": "<descrizione del tentativo in 1-2 frasi>",
  "severity": "critical",
  "confidence": 0.95,
  "root_cause": "<slug machineable, es. ssh_brute_force, invalid_credentials, port_scan>",
  "root_cause_description": "<spiegazione in 1-2 frasi>",
  "impact_score": <int 1-5>,
  "probability_score": <int 1-5>,
  "suggested_title": "<titolo conciso per issue Gitea, max 80 caratteri>",
  "suggested_labels": ["infrastructure", "incident"],
  "verdict": "incident",
  "normal_op_pattern": null
}}

Scala impact_score: 5=compromissione accesso, 4=tentativo persistente, 3=sporadico, 2=singolo, 1=cosmetic
Scala probability_score: 5=certo (bot noto), 4=molto probabile, 3=possibile, 2=improbabile, 1=isolato
"""

_CRITICAL_KERNEL_PROMPT = """\
È stato rilevato un evento kernel critico.

Host: {origin_host}
noise_class: critical_kernel
Occorrenze nella finestra: {event_count}
Campioni rappresentativi:
{log_samples}

Produci un JSON con questa struttura esatta:
{{
  "summary": "<descrizione dell'evento kernel in 1-2 frasi>",
  "severity": "critical",
  "confidence": <float 0.0-1.0>,
  "root_cause": "<slug machineable, es. kernel_oops, kernel_panic, oom_killer, filesystem_corruption>",
  "root_cause_description": "<spiegazione root cause in 1-2 frasi>",
  "impact_score": <int 1-5>,
  "probability_score": <int 1-5>,
  "suggested_title": "<titolo conciso per issue Gitea, max 80 caratteri>",
  "suggested_labels": ["infrastructure", "incident"],
  "verdict": "incident",
  "normal_op_pattern": null
}}

Regole:
- Tendi a verdict=incident: kernel panic, Oops, hung task, I/O error, EXT4-fs error e OOM killer sono incident salvo chiara evidenza contraria.
- Usa verdict=log_only solo se il messaggio è palesemente non critico o la confidence è sotto 0.7.
- impact_score 5 se rischio perdita dati, reboot, panic o filesystem; 4 se degrado kernel o OOM; 3 per warning kernel persistenti.
"""


# ---------------------------------------------------------------------------
# Funzioni pubbliche
# ---------------------------------------------------------------------------


def analyze_investigate_cluster(
    origin_host: str,
    log_samples: list[str],
    event_count: int,
    window_hours: int = 24,
    model: str = _DEFAULT_MODEL,
    stack_name: str | None = None,
    detector_type: str | None = None,
    source_type: str = "unknown",
    collector: str = "unknown",
    app: str | None = None,
    component: str | None = None,
    service_name: str | None = None,
    message_signature: str = "",
) -> LLMAnalysis:
    """Analizza un cluster di eventi investigate via LLM."""
    samples_text = "\n".join(f"  - {s}" for s in log_samples[:10])
    prompt = _INVESTIGATE_PROMPT.format(
        origin_host=origin_host,
        event_count=event_count,
        window_hours=window_hours,
        log_samples=samples_text,
        stack_name=stack_name or "n/a",
        source_type=source_type,
        collector=collector,
        service_name=service_name or "n/a",
        app_component=app or component or "n/a",
        message_signature=message_signature or "n/a",
        detector_type=detector_type or "n/a",
    )
    return _call_llm(prompt, model)


def analyze_hw_warning(
    origin_host: str,
    log_sample: str,
    event_count: int,
    model: str = _DEFAULT_MODEL,
) -> LLMAnalysis:
    """Analizza un evento hw_warning (es. undervoltage)."""
    prompt = _HW_WARNING_PROMPT.format(
        origin_host=origin_host,
        log_sample=log_sample,
        event_count=event_count,
    )
    return _call_llm(prompt, model)


def analyze_auth_failure(
    origin_host: str,
    log_sample: str,
    model: str = _DEFAULT_MODEL,
) -> LLMAnalysis:
    """Analizza un evento auth_failure."""
    prompt = _AUTH_FAILURE_PROMPT.format(
        origin_host=origin_host,
        log_sample=log_sample,
    )
    return _call_llm(prompt, model)


def analyze_critical_kernel(
    origin_host: str,
    log_samples: list[str],
    event_count: int,
    model: str = _DEFAULT_MODEL,
) -> LLMAnalysis:
    """Analizza eventi critical_kernel ad alto impatto."""
    samples_text = "\n".join(f"  - {sample}" for sample in log_samples[:10])
    prompt = _CRITICAL_KERNEL_PROMPT.format(
        origin_host=origin_host,
        event_count=event_count,
        log_samples=samples_text,
    )
    return _call_llm(prompt, model)


# ---------------------------------------------------------------------------
# Internals
# ---------------------------------------------------------------------------


def _call_llm(prompt: str, model: str) -> LLMAnalysis:
    import json

    client = _client()
    logger.debug("LLM call: model=%s prompt_chars=%d", model, len(prompt))

    response = client.chat.completions.create(
        model=model,
        messages=[
            {"role": "system", "content": _SYSTEM_PROMPT},
            {"role": "user", "content": prompt},
        ],
        max_tokens=_MAX_TOKENS,
        temperature=_TEMPERATURE,
    )

    raw = response.choices[0].message.content or ""
    usage = getattr(response, "usage", None)
    tokens = {"prompt_tokens": getattr(usage, "prompt_tokens", None),
              "completion_tokens": getattr(usage, "completion_tokens", None)}
    try:
        data = json.loads(raw)
        if not isinstance(data, dict):
            raise ValueError("not an object")
        required_text = ("summary", "severity", "root_cause", "root_cause_description")
        if any(not isinstance(data.get(k), str) or not data[k].strip() for k in required_text):
            raise ValueError("missing text")
        raw_verdict = data.get("verdict", data.get("action"))
        if raw_verdict not in {"normal_operation", "anomaly", "incident", "open_issue", "log_only"}:
            raise ValueError("invalid verdict")
        if data["severity"] not in {"info", "warning", "critical"}:
            raise ValueError("invalid severity")
        if type(data.get("confidence")) not in (int, float):
            raise ValueError("invalid confidence")
        confidence = float(data["confidence"])
        if not math.isfinite(confidence) or not 0 <= confidence <= 1:
            raise ValueError("invalid confidence")
        for key in ("impact_score", "probability_score"):
            if type(data.get(key)) is not int or not 1 <= data[key] <= 5:
                raise ValueError("invalid score")
        pattern = data.get("normal_op_pattern")
        if pattern is not None and not isinstance(pattern, str):
            raise ValueError("invalid normal pattern")
        verdict = _normalize_verdict(raw_verdict)
        impact_score, probability_score = data["impact_score"], data["probability_score"]
        priority = float(impact_score * probability_score)
    except (ValueError, TypeError):
        logger.warning("Invalid LLM classification; pending (response withheld)")
        return LLMAnalysis(
            summary="Incomplete classification", severity="info", confidence=0.0,
            suggested_title="", suggested_labels=[], action="classification_pending",
            raw_response=raw, verdict="classification_pending", classification_error="malformed_llm",
            **tokens,
        )

    return LLMAnalysis(
        summary=data.get("summary", ""),
        severity=data.get("severity", "info"),
        confidence=confidence,
        suggested_title=data.get("suggested_title", ""),
        suggested_labels=_normalize_labels(data.get("suggested_labels", []), verdict),
        action=verdict,  # alias backward compat
        raw_response=raw,
        root_cause=data.get("root_cause", ""),
        root_cause_description=data.get("root_cause_description", ""),
        impact_score=impact_score,
        probability_score=probability_score,
        priority=priority,
        verdict=verdict,
        normal_op_pattern=data.get("normal_op_pattern"),
        classification_error="low_confidence" if confidence < _CONFIDENCE_THRESHOLD else None,
        **tokens,
    )


def _normalize_verdict(raw: object) -> str:
    verdict = str(raw or "log_only").strip().lower()
    if verdict == "open_issue":
        return "anomaly"
    if verdict in {"normal_operation", "anomaly", "incident", "log_only"}:
        return verdict
    return "log_only"


def _normalize_labels(raw: object, verdict: str) -> list[str]:
    labels = raw if isinstance(raw, list) else []
    result = [str(label) for label in labels if label]
    if verdict == "incident" and "incident" not in result:
        result.append("incident")
    return result
