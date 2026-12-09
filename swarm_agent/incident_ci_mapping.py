"""Versioned CI allowlist for Path B Incident links.

The values come from ``cmdb/dependency-map.yml`` CI references. Runtime code
uses them as an allowlist only; apply still rereads every CI from iTop before
creating a link.
"""

from __future__ import annotations

from dataclasses import dataclass

from .sift import EventCluster

ALLOWED_FUNCTIONAL_CI_CLASSES = {"MFHDockerStack", "MFHDockerService"}
DEFAULT_ORG_NAME = "MFH-HOME"


@dataclass(frozen=True)
class FunctionalCIRef:
    ci_class: str
    source: str
    name: str
    ref: str | None = None
    object_id: str | None = None
    org_name: str = DEFAULT_ORG_NAME

    @classmethod
    def from_ref(cls, *, ref: str, source: str, name: str) -> "FunctionalCIRef":
        ci_class, object_id = ref.split("::", 1)
        if ci_class not in ALLOWED_FUNCTIONAL_CI_CLASSES:
            raise ValueError(f"CI class {ci_class} is not allowlisted")
        return cls(ref=ref, ci_class=ci_class, object_id=object_id, source=source, name=name)

    @classmethod
    def from_name(cls, *, ci_class: str, source: str, name: str) -> "FunctionalCIRef":
        if ci_class not in ALLOWED_FUNCTIONAL_CI_CLASSES:
            raise ValueError(f"CI class {ci_class} is not allowlisted")
        return cls(ci_class=ci_class, source=source, name=name)


STACK_CI_REFS: dict[str, FunctionalCIRef] = {
    "homeassistant": FunctionalCIRef.from_name(
        ci_class="MFHDockerStack", source="stack_name", name="Stack homeassistant"
    ),
    "monitoring": FunctionalCIRef.from_name(
        ci_class="MFHDockerStack", source="stack_name", name="Stack monitoring"
    ),
    "reverse-proxy-dmz": FunctionalCIRef.from_name(
        ci_class="MFHDockerStack", source="stack_name", name="Stack reverse-proxy-dmz"
    ),
    "grafana-cloud-logs": FunctionalCIRef.from_name(
        ci_class="MFHDockerStack", source="stack_name", name="Stack grafana-cloud-logs"
    ),
    "ai-agent": FunctionalCIRef.from_name(
        ci_class="MFHDockerStack", source="stack_name", name="Stack ai-agent"
    ),
    "bit_torrent": FunctionalCIRef.from_name(
        ci_class="MFHDockerStack", source="stack_name", name="Stack bit_torrent"
    ),
}


SERVICE_CI_REFS: dict[str, FunctionalCIRef] = {
    "homeassistant_homeassistant": FunctionalCIRef.from_ref(
        ref="MFHDockerService::82", source="service_name", name="homeassistant_homeassistant"
    ),
    "homeassistant_influxdb": FunctionalCIRef.from_ref(
        ref="MFHDockerService::83", source="service_name", name="homeassistant_influxdb"
    ),
    "homeassistant_mosquitto": FunctionalCIRef.from_ref(
        ref="MFHDockerService::84", source="service_name", name="homeassistant_mosquitto"
    ),
    "homeassistant_nodered": FunctionalCIRef.from_ref(
        ref="MFHDockerService::85", source="service_name", name="homeassistant_nodered"
    ),
    "homeassistant_zigbee2mqtt": FunctionalCIRef.from_ref(
        ref="MFHDockerService::86", source="service_name", name="homeassistant_zigbee2mqtt"
    ),
    "monitoring_agent": FunctionalCIRef.from_ref(
        ref="MFHDockerService::87", source="service_name", name="monitoring_agent"
    ),
    "monitoring_alertmanager": FunctionalCIRef.from_ref(
        ref="MFHDockerService::88", source="service_name", name="monitoring_alertmanager"
    ),
    "monitoring_cadvisor": FunctionalCIRef.from_ref(
        ref="MFHDockerService::89", source="service_name", name="monitoring_cadvisor"
    ),
    "monitoring_grafana": FunctionalCIRef.from_ref(
        ref="MFHDockerService::90", source="service_name", name="monitoring_grafana"
    ),
    "monitoring_node-exporter": FunctionalCIRef.from_ref(
        ref="MFHDockerService::91", source="service_name", name="monitoring_node-exporter"
    ),
    "monitoring_portainer": FunctionalCIRef.from_ref(
        ref="MFHDockerService::92", source="service_name", name="monitoring_portainer"
    ),
    "monitoring_prometheus": FunctionalCIRef.from_ref(
        ref="MFHDockerService::93", source="service_name", name="monitoring_prometheus"
    ),
    "monitoring_prometheus-gate": FunctionalCIRef.from_ref(
        ref="MFHDockerService::94", source="service_name", name="monitoring_prometheus-gate"
    ),
    "reverse-proxy-dmz_cloudflared": FunctionalCIRef.from_ref(
        ref="MFHDockerService::95", source="service_name", name="reverse-proxy-dmz_cloudflared"
    ),
    "reverse-proxy-dmz_dfds-proxy": FunctionalCIRef.from_ref(
        ref="MFHDockerService::96", source="service_name", name="reverse-proxy-dmz_dfds-proxy"
    ),
    "reverse-proxy-dmz_traefik": FunctionalCIRef.from_ref(
        ref="MFHDockerService::97", source="service_name", name="reverse-proxy-dmz_traefik"
    ),
    "reverse-proxy-dmz_whoami": FunctionalCIRef.from_ref(
        ref="MFHDockerService::98", source="service_name", name="reverse-proxy-dmz_whoami"
    ),
    "grafana-cloud-logs_vector-agent": FunctionalCIRef.from_ref(
        ref="MFHDockerService::80", source="service_name", name="grafana-cloud-logs_vector-agent"
    ),
    "grafana-cloud-logs_vector-syslog": FunctionalCIRef.from_ref(
        ref="MFHDockerService::81", source="service_name", name="grafana-cloud-logs_vector-syslog"
    ),
    "ai-agent_cloudflared": FunctionalCIRef.from_ref(
        ref="MFHDockerService::77", source="service_name", name="ai-agent_cloudflared"
    ),
    "ai-agent_swarm-ai-agent": FunctionalCIRef.from_ref(
        ref="MFHDockerService::78", source="service_name", name="ai-agent_swarm-ai-agent"
    ),
}


def functional_ci_refs_for_cluster(cluster: EventCluster) -> list[FunctionalCIRef]:
    """Return exact, allowlisted CIs for the cluster context.

    This intentionally uses only exact ``stack_name`` and ``service_name`` keys.
    It does not infer sibling services from the stack name and does not parse
    free-form LLM output.
    """
    refs: list[FunctionalCIRef] = []
    if cluster.stack_name:
        stack_ref = STACK_CI_REFS.get(cluster.stack_name)
        if stack_ref is not None:
            refs.append(stack_ref)
    if cluster.service_name:
        service_ref = SERVICE_CI_REFS.get(cluster.service_name)
        if service_ref is not None:
            refs.append(service_ref)
    return _dedupe_refs(refs)


def _dedupe_refs(refs: list[FunctionalCIRef]) -> list[FunctionalCIRef]:
    seen: set[str] = set()
    result: list[FunctionalCIRef] = []
    for ref in refs:
        key = ref.ref or f"{ref.ci_class}:{ref.name}"
        if key in seen:
            continue
        seen.add(key)
        result.append(ref)
    return result
