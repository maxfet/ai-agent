#!/usr/bin/env python3
"""
Test del modulo LLM e della pipeline Sprint 2 + Sprint 3.

Modalità:
  1. Unit test con mock OpenAI (no API key richiesta):
       python3 stacks/ai-agent/test_llm.py --unit

  2. Test live con OpenAI reale (richiede OPENAI_API_KEY):
       export OPENAI_API_KEY=sk-...
       python3 stacks/ai-agent/test_llm.py --live
"""

from __future__ import annotations

import json
import logging
import os
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import MagicMock, patch

# Aggiungi il path del package
sys.path.insert(0, os.path.join(os.path.dirname(__file__)))

logging.basicConfig(level=logging.INFO, format="%(levelname)s %(name)s: %(message)s")

from swarm_agent.llm import (
    LLMAnalysis,
    _normalize_labels,
    _normalize_verdict,
    analyze_critical_kernel,
    analyze_investigate_cluster,
)
from swarm_agent import orchestrator as orch
from swarm_agent.incident_adapter import IncidentAdapterResult
from swarm_agent.orchestrator import RunResult, run
from swarm_agent.priority import heuristic_priority, priority_tier_label
from swarm_agent.sift import EventCluster, ingest, signature_for_message
from swarm_agent.health import ComponentHealth, InfraHealth, check_tcp
from swarm_agent.episode_fingerprint import episode_fingerprint
from swarm_agent.incident_ledger import IncidentEpisodeStore
from swarm_agent.loki_client import (
    _INVESTIGATE_QUERIES,
    _raw_event_from_loki_line,
    is_benign_investigate_event,
    is_container_like_host,
    normalize_service_name,
)
from swarm_agent.email_client import InvestigateResult, _build_message
from swarm_agent.config_check import REQUIRED_ENV_KEYS, validate_environment
from swarm_agent import catalog_updater, verdict_exporter, vector_proposals


# ---------------------------------------------------------------------------
# Unit tests (no OpenAI)
# ---------------------------------------------------------------------------


class TestPriority(unittest.TestCase):
    def test_swarm_node_high_impact(self) -> None:
        hp = heuristic_priority(50, "ubntraspberrypi", "investigate")
        ap_hp = heuristic_priority(50, "MF-AP-Living", "investigate")
        self.assertGreater(hp, ap_hp, "swarm node deve avere priorità > AP")

    def test_tier_label_critical(self) -> None:
        self.assertEqual(priority_tier_label(20.0), "priority/critical")

    def test_tier_label_medium(self) -> None:
        self.assertEqual(priority_tier_label(8.0), "priority/medium")

    def test_tier_label_low(self) -> None:
        self.assertEqual(priority_tier_label(4.0), "priority/low")


class TestSift(unittest.TestCase):
    def _events(self, host: str, nc: str, n: int) -> list[dict]:
        return [{"origin_host": host, "noise_class": nc, "message": f"msg {i}"} for i in range(n)]

    def test_dedup_same_host_nc(self) -> None:
        events = self._events("ubntraspberrypi", "investigate", 10)
        clusters = ingest(events)
        self.assertEqual(len(clusters), 1)
        self.assertEqual(clusters[0].event_count, 10)

    def test_sorted_by_priority(self) -> None:
        events = (
            self._events("MF-AP-Living", "investigate", 5)
            + self._events("ubntraspberrypi", "hw_warning", 5)
        )
        clusters = ingest(events)
        self.assertGreater(
            clusters[0].heuristic_priority,
            clusters[1].heuristic_priority,
            "cluster più critico deve essere primo",
        )

    def test_max_samples_10(self) -> None:
        events = self._events("ubntraspberrypi", "investigate", 20)
        clusters = ingest(events)
        self.assertLessEqual(len(clusters[0].log_samples), 10)

    def test_optional_stack_name(self) -> None:
        events = [{"origin_host": "ubntraspberrypi", "noise_class": "investigate",
                   "message": "test", "source_type": "docker", "collector": "vector-agent",
                   "stack_name": "homeassistant", "service_name": "homeassistant_zigbee2mqtt",
                   "container_name": "homeassistant_zigbee2mqtt.1.abc", "detector_type": "dbscan"}]
        clusters = ingest(events)
        self.assertEqual(clusters[0].stack_name, "homeassistant")
        self.assertEqual(clusters[0].source_type, "docker")
        self.assertEqual(clusters[0].collector, "vector-agent")
        self.assertEqual(clusters[0].service_name, "homeassistant_zigbee2mqtt")
        self.assertEqual(clusters[0].container_name, "homeassistant_zigbee2mqtt.1.abc")
        self.assertEqual(clusters[0].detector_type, "dbscan")

    def test_message_signature_normalizes_variable_parts(self) -> None:
        sig1 = signature_for_message(
            "2026-05-25T10:01:02Z dockerd[1234]: back-off restarting container 192.168.3.6:8080"
        )
        sig2 = signature_for_message(
            "2026-05-25T10:09:59Z dockerd[5678]: back-off restarting container 192.168.3.99:9443"
        )
        self.assertEqual(sig1, sig2)
        self.assertIn("back-off restarting container", sig1)

    def test_cluster_split_by_signature(self) -> None:
        events = [
            {"origin_host": "ubntraspberrypi", "noise_class": "investigate", "source_type": "system",
             "message": "dockerd[123]: timeout connecting to registry"},
            {"origin_host": "ubntraspberrypi", "noise_class": "investigate", "source_type": "system",
             "message": "dockerd[456]: timeout connecting to registry"},
            {"origin_host": "ubntraspberrypi", "noise_class": "investigate", "source_type": "system",
             "message": "kernel: EXT4-fs error on sda1"},
        ]
        clusters = ingest(events)
        self.assertEqual(len(clusters), 2)
        counts = sorted(c.event_count for c in clusters)
        self.assertEqual(counts, [1, 2])

    def test_cluster_split_by_source_type(self) -> None:
        events = [
            {"origin_host": "ubntraspberrypi", "noise_class": "investigate", "source_type": "system",
             "message": "timeout connecting to backend"},
            {"origin_host": "ubntraspberrypi", "noise_class": "investigate", "source_type": "docker",
             "message": "timeout connecting to backend"},
        ]
        clusters = ingest(events)
        self.assertEqual(len(clusters), 2)
        self.assertEqual({c.source_type for c in clusters}, {"system", "docker"})

    def test_excludes_udm_internal_from_pipeline(self) -> None:
        events = [
            {"origin_host": "MF-UDM-1", "noise_class": "udm_internal", "message": "routine dpi stats"},
            {"origin_host": "MF-UDM-1", "noise_class": "investigate", "message": "unexpected timeout"},
        ]

        clusters = ingest(events)

        self.assertEqual(len(clusters), 1)
        self.assertEqual(clusters[0].noise_class, "investigate")

    def test_excludes_wifi_noise_classes_from_pipeline(self) -> None:
        events = [
            {"origin_host": "MF-AP6", "noise_class": "wifi_roaming", "message": "station roamed"},
            {"origin_host": "MF-AP6", "noise_class": "wifi_policy", "message": "policy applied"},
        ]

        clusters = ingest(events)

        self.assertEqual(clusters, [])

    def test_dns_request_timeouts_aggregate_by_ap_not_domain(self) -> None:
        events = [
            {
                "origin_host": "MF-AP6-Mansarda1",
                "noise_class": "investigate",
                "source_type": "syslog",
                "message": (
                    "kernel: sta_tracker dns request timed out sta: aa:bb:cc "
                    "query: teams.microsoft.com. dns_server 192.168.3.1 txn_id 1234 srcport 53001"
                ),
            },
            {
                "origin_host": "MF-AP6-Mansarda1",
                "noise_class": "investigate",
                "source_type": "syslog",
                "message": (
                    "kernel: sta_tracker dns request timed out sta: aa:bb:cc "
                    "query: outlook.office.com. dns_server 192.168.3.1 txn_id abcd srcport 53002"
                ),
            },
        ]

        clusters = ingest(events)

        self.assertEqual(len(clusters), 1)
        self.assertEqual(clusters[0].event_count, 2)
        self.assertIn("query: domain", clusters[0].message_signature)

    def test_prometheus_meta_json_gets_top_priority(self) -> None:
        clusters = ingest([
            {
                "origin_host": "ubntraspberrypi",
                "noise_class": "investigate",
                "source_type": "docker",
                "stack_name": "monitoring",
                "service_name": "monitoring_prometheus",
                "message": "tsdb compaction failed: read meta.json: no such file or directory",
            },
            {
                "origin_host": "ubntraspberrypi",
                "noise_class": "investigate",
                "source_type": "system",
                "message": "sshd: kex_exchange_identification: connection closed by remote host",
            },
        ])

        self.assertEqual(clusters[0].service_name, "monitoring_prometheus")
        self.assertEqual(clusters[0].heuristic_priority, 25.0)

    def test_existing_dns_signature_is_normalized(self) -> None:
        clusters = ingest([
            {
                "origin_host": "MF-AP6-Mansarda1",
                "noise_class": "investigate",
                "source_type": "syslog",
                "message": "raw",
                "message_signature": (
                    "kernel: sta_tracker dns request timed out query: teams.microsoft.com. "
                    "dns_server : ip txn_id 11b2 srcport num"
                ),
            },
            {
                "origin_host": "MF-AP6-Mansarda1",
                "noise_class": "investigate",
                "source_type": "syslog",
                "message": "raw",
                "message_signature": (
                    "kernel: sta_tracker dns request timed out query: outlook.office.com. "
                    "dns_server : ip txn_id cf9b srcport num"
                ),
            },
        ])

        self.assertEqual(len(clusters), 1)
        self.assertEqual(clusters[0].event_count, 2)

    def test_prometheus_meta_json_blocks_are_aggregated(self) -> None:
        events = []
        for block_id in ("01k686hcdh2we9ha02et0kv48p", "01k67znnjjsbzhtrp2hddzewcv"):
            events.append({
                "origin_host": "ubntraspberrypi",
                "noise_class": "investigate",
                "source_type": "docker",
                "stack_name": "monitoring",
                "service_name": "monitoring_prometheus",
                "message_signature": (
                    "time ts level error source db.go: num msg failed to read meta.json "
                    f"for a block during reloadblocks. skipping component tsdb dir /prometheus/{block_id} "
                    f"err open /prometheus/{block_id}/meta.json: no such file or directory"
                ),
            })

        clusters = ingest(events)

        self.assertEqual(len(clusters), 1)
        self.assertEqual(clusters[0].event_count, 2)
        self.assertEqual(clusters[0].message_signature, "prometheus tsdb meta.json missing")

    def test_real_unifi_dns_timeout_format_is_normalized(self) -> None:
        message_a = (
            "kernel: [2825971.688204] [STA_TRACKER] DNS request timed out; "
            "[STA: cc:15:31:35:b0:ba][QUERY: maxfet.sharepoint.com.] "
            "[DNS_SERVER :10.200.0.70] [TXN_ID 4616] [SRCPORT 64625]"
        )
        message_b = (
            "kernel: [2825972.688204] [STA_TRACKER] DNS request timed out; "
            "[STA: cc:15:31:35:b0:ba][QUERY: teams.microsoft.com.] "
            "[DNS_SERVER :10.200.0.70] [TXN_ID 85e1] [SRCPORT 64626]"
        )

        clusters = ingest([
            {
                "origin_host": "MF-AP6-Mansarda1",
                "noise_class": "investigate",
                "source_type": "syslog",
                "app": "9c05d6688305,U6-IW-6.8.2+15592",
                "message": message_a,
            },
            {
                "origin_host": "MF-AP6-Mansarda1",
                "noise_class": "investigate",
                "source_type": "syslog",
                "app": "9c05d6688305,U6-IW-6.8.2+15592",
                "message": message_b,
            },
        ])

        self.assertEqual(len(clusters), 1)
        self.assertEqual(clusters[0].event_count, 2)
        self.assertIn("query: domain", clusters[0].message_signature)

    def test_real_prometheus_reloadblocks_dir_equals_is_aggregated(self) -> None:
        events = []
        for block_id in ("01K686HCDH2WE9HA02ET0KV48P", "01K67ZNNJJSBZHTRP2HDDZEWCV"):
            events.append({
                "origin_host": "ubntraspberrypi",
                "noise_class": "investigate",
                "source_type": "docker",
                "stack_name": "monitoring",
                "service_name": "monitoring_prometheus",
                "message": (
                    "time=2026-05-27T09:44:23.904Z level=ERROR source=db.go:1899 "
                    "msg=\"Failed to read meta.json for a block during reloadBlocks. Skipping\" "
                    f"component=tsdb dir=/prometheus/{block_id} "
                    f"err=\"open /prometheus/{block_id}/meta.json: no such file or directory\""
                ),
            })

        clusters = ingest(events)

        self.assertEqual(len(clusters), 1)
        self.assertEqual(clusters[0].event_count, 2)
        self.assertEqual(clusters[0].message_signature, "prometheus tsdb meta.json missing")

    def test_prometheus_reloadblocks_and_compaction_are_one_cluster(self) -> None:
        clusters = ingest([
            {
                "origin_host": "ubntraspberrypi",
                "noise_class": "investigate",
                "source_type": "docker",
                "stack_name": "monitoring",
                "service_name": "monitoring_prometheus",
                "message": (
                    "time=2026-05-27T09:44:23.904Z level=ERROR source=db.go:1899 "
                    "msg=\"Failed to read meta.json for a block during reloadBlocks. Skipping\" "
                    "component=tsdb dir=/prometheus/01K686HCDH2WE9HA02ET0KV48P "
                    "err=\"open /prometheus/01K686HCDH2WE9HA02ET0KV48P/meta.json: no such file or directory\""
                ),
            },
            {
                "origin_host": "ubntraspberrypi",
                "noise_class": "investigate",
                "source_type": "docker",
                "stack_name": "monitoring",
                "service_name": "monitoring_prometheus",
                "message": (
                    "time=2026-05-27T09:45:27.287Z level=ERROR source=db.go:1219 "
                    "msg=\"compaction failed\" component=tsdb "
                    "err=\"plan compaction: open /prometheus/01K64RNSCY9TWTN97PCAS13Z6R/meta.json: "
                    "no such file or directory\""
                ),
            },
        ])

        self.assertEqual(len(clusters), 1)
        self.assertEqual(clusters[0].event_count, 2)
        self.assertEqual(clusters[0].message_signature, "prometheus tsdb meta.json missing")

    def test_system_hour_context_does_not_split_known_root_causes(self) -> None:
        clusters = ingest([
            {
                "origin_host": "ubntraspberrypi",
                "noise_class": "investigate",
                "source_type": "system",
                "app": "09",
                "component": "unknown",
                "service_name": "unknown",
                "message": (
                    "2026-05-27T09:00:00 ubntraspberrypi networkd-dispatcher[123]: "
                    "ERROR:Unknown interface index 150 seen even after reload"
                ),
            },
            {
                "origin_host": "ubntraspberrypi",
                "noise_class": "investigate",
                "source_type": "system",
                "app": "08",
                "component": "unknown",
                "service_name": "unknown",
                "message": (
                    "2026-05-27T08:00:00 ubntraspberrypi networkd-dispatcher[124]: "
                    "WARNING:Unknown index 150 seen, reloading interface list"
                ),
            },
            {
                "origin_host": "ubntraspberrypi2",
                "noise_class": "investigate",
                "source_type": "system",
                "app": "2026-05-27T12",
                "component": "unknown",
                "service_name": "unknown",
                "message": "2026-05-27T12:00:00 ubntraspberrypi2 kernel: rpc_check_timeout: 10 callbacks suppressed",
            },
            {
                "origin_host": "ubntraspberrypi2",
                "noise_class": "investigate",
                "source_type": "system",
                "app": "2026-05-27T11",
                "component": "unknown",
                "service_name": "unknown",
                "message": "2026-05-27T11:00:00 ubntraspberrypi2 kernel: rpc_check_timeout: 8 callbacks suppressed",
            },
        ])

        signatures = {cluster.message_signature: cluster.event_count for cluster in clusters}
        self.assertEqual(signatures["networkd-dispatcher unknown interface index"], 2)
        self.assertEqual(signatures["kernel rpc_check_timeout callbacks suppressed"], 2)


class TestLokiClient(unittest.TestCase):
    def test_investigate_queries_cover_all_sources(self) -> None:
        sources = {source for source, _query in _INVESTIGATE_QUERIES}
        self.assertEqual(sources, {"syslog", "system", "docker"})
        for _source, query in _INVESTIGATE_QUERIES:
            self.assertIn('noise_class="investigate"', query)

    def test_raw_event_from_syslog_json_payload(self) -> None:
        labels = {
            "site": "ciampino",
            "collector": "vector-syslog",
            "source": "syslog",
            "noise_class": "investigate",
        }
        line = json.dumps({
            "origin_host": "MF-UDM-1",
            "app": "dpi-flow-stats",
            "message": "socket was closed due to a timeout",
        })

        event = _raw_event_from_loki_line(labels, line)

        self.assertEqual(event["origin_host"], "MF-UDM-1")
        self.assertEqual(event["source_type"], "syslog")
        self.assertEqual(event["collector"], "vector-syslog")
        self.assertEqual(event["noise_class"], "investigate")
        self.assertEqual(event["app"], "dpi-flow-stats")
        self.assertIn("timeout", event["message"])

    def test_raw_event_from_docker_labels(self) -> None:
        labels = {
            "collector": "vector-agent",
            "source": "docker",
            "origin_host": "ubntraspberrypi2",
            "noise_class": "investigate",
            "stack_name": "homeassistant",
            "container": "homeassistant_zigbee2mqtt.1.abc",
        }
        line = json.dumps({"message": "Restarting container after back-off"})

        event = _raw_event_from_loki_line(labels, line)

        self.assertEqual(event["origin_host"], "ubntraspberrypi2")
        self.assertEqual(event["source_type"], "docker")
        self.assertEqual(event["stack_name"], "homeassistant")
        self.assertEqual(event["container_name"], "homeassistant_zigbee2mqtt.1.abc")
        self.assertIn("Restarting", event["message"])

    def test_container_like_system_host_uses_syslog_message_host(self) -> None:
        labels = {
            "collector": "vector-agent",
            "source": "system",
            "origin_host": "596416985a5e",
            "noise_class": "investigate",
        }
        line = json.dumps({
            "message": (
                "May 26 08:45:47 ubntraspberrypi networkd-dispatcher[794]: "
                "WARNING:Unknown index 826 seen, reloading interface list"
            ),
        })

        event = _raw_event_from_loki_line(labels, line)

        self.assertTrue(is_container_like_host("596416985a5e"))
        self.assertEqual(event["origin_host"], "ubntraspberrypi")

    def test_container_like_system_host_uses_rfc3339_message_host(self) -> None:
        labels = {
            "collector": "vector-agent",
            "source": "system",
            "origin_host": "fd7675bdb5b3",
            "noise_class": "investigate",
        }
        line = json.dumps({
            "message": (
                "2026-05-25T23:40:57.434274+02:00 ubntraspberrypi2 "
                "dockerd[1223]: level=warning msg=\"cleanup warning\""
            ),
        })

        event = _raw_event_from_loki_line(labels, line)

        self.assertEqual(event["origin_host"], "ubntraspberrypi2")

    def test_normalize_swarm_service_names(self) -> None:
        self.assertEqual(
            normalize_service_name("monitoring_prometheus.1.jgl2q1m14zfasy46ktw54mpn5"),
            "monitoring_prometheus",
        )
        self.assertEqual(
            normalize_service_name(
                "monitoring_cadvisor.jk6gimfdec5aobrdf659vk8pn.gzkzw8krx0a8yisk3s9r40bpn"
            ),
            "monitoring_cadvisor",
        )

    def test_raw_docker_event_normalizes_service_name(self) -> None:
        labels = {
            "collector": "vector-agent",
            "source": "docker",
            "origin_host": "ubntraspberrypi2",
            "noise_class": "investigate",
            "stack_name": "monitoring",
            "container": "monitoring_prometheus.1.jgl2q1m14zfasy46ktw54mpn5",
        }
        line = json.dumps({"message": "Opening storage failed"})

        event = _raw_event_from_loki_line(labels, line)

        self.assertEqual(event["service_name"], "monitoring_prometheus")
        self.assertEqual(
            event["container_name"],
            "monitoring_prometheus.1.jgl2q1m14zfasy46ktw54mpn5",
        )

    def test_docker_event_maps_swarm_node_id_to_origin_host(self) -> None:
        labels = {
            "collector": "vector-agent",
            "source": "docker",
            "origin_host": "596416985a5e",
            "noise_class": "investigate",
            "stack_name": "monitoring",
            "service_name": "monitoring_prometheus.1.jgl2q1m14zfasy46ktw54mpn5",
        }
        line = json.dumps({
            "host": "596416985a5e",
            "label": {"com.docker.swarm.node.id": "jk6gimfdec5aobrdf659vk8pn"},
            "message": "time=2026-05-26T12:04:58Z level=ERROR msg=\"compaction failed\"",
        })

        event = _raw_event_from_loki_line(labels, line)

        self.assertEqual(event["origin_host"], "ubntraspberrypi")

    def test_docker_event_maps_swarm_node_id_from_loki_label(self) -> None:
        labels = {
            "collector": "vector-agent",
            "source": "docker",
            "origin_host": "8959b1515c54",
            "noise_class": "investigate",
            "stack_name": "grafana-cloud-logs",
            "container": (
                "grafana-cloud-logs_vector-agent."
                "jp8tv0kagsk37vqj037kx4vnz.l83vl6s3jsw2lfp6jkikty9iq"
            ),
            "label.com.docker.swarm.node.id": "jp8tv0kagsk37vqj037kx4vnz",
        }
        line = json.dumps({
            "host": "8959b1515c54",
            "message": "2026-06-24T05:00:00Z level=ERROR msg=\"collector warning\"",
        })

        event = _raw_event_from_loki_line(labels, line)

        self.assertTrue(is_container_like_host("8959b1515c54"))
        self.assertEqual(event["origin_host"], "ubntraspberrypi2")

    def test_cloudflared_log_level_is_not_used_as_origin_host(self) -> None:
        labels = {
            "collector": "vector-agent",
            "source": "docker",
            "origin_host": "6baee157edbe",
            "noise_class": "investigate",
            "stack_name": "reverse-proxy-dmz",
            "container": (
                "reverse-proxy-dmz_cloudflared."
                "8rrd4a3vnpeqgqlg5vgxf8t76.vcuocm9qj0epunat5wjt6rmga"
            ),
        }
        line = json.dumps({
            "host": "6baee157edbe",
            "message": (
                "2026-10-14T03:14:15Z WRN Connection terminated "
                'error="context canceled" connIndex=2'
            ),
        })

        event = _raw_event_from_loki_line(labels, line)

        self.assertEqual(event["origin_host"], "ubntraspberrypi2")

    def test_cloudflared_log_levels_are_rejected_without_node_mapping(self) -> None:
        labels = {
            "collector": "vector-agent",
            "source": "docker",
            "origin_host": "6baee157edbe",
            "noise_class": "investigate",
            "stack_name": "reverse-proxy-dmz",
            "container": "reverse-proxy-dmz_cloudflared.unknownnode123.taskid123456",
        }
        for level in ("WRN", "INF", "ERR"):
            with self.subTest(level=level):
                line = json.dumps({
                    "host": "6baee157edbe",
                    "message": f"2026-10-14T03:14:15Z {level} Retrying connection",
                })

                event = _raw_event_from_loki_line(labels, line)

                self.assertEqual(event["origin_host"], "6baee157edbe")

    def test_global_service_container_name_maps_swarm_node_id_to_origin_host(self) -> None:
        labels = {
            "collector": "vector-agent",
            "source": "docker",
            "origin_host": "fd7675bdb5b3",
            "noise_class": "investigate",
            "stack_name": "monitoring",
            "container": "monitoring_cadvisor.jp8tv0kagsk37vqj037kx4vnz.vmbc4w65mjlqt6ewexi25gbwf",
        }
        line = json.dumps({"message": "Failed to get system UUID"})

        event = _raw_event_from_loki_line(labels, line)

        self.assertEqual(event["origin_host"], "ubntraspberrypi2")
        self.assertEqual(event["service_name"], "monitoring_cadvisor")

    def test_docker_event_maps_collector_host_alias_without_swarm_labels(self) -> None:
        labels = {
            "collector": "vector-agent",
            "source": "docker",
            "origin_host": "596416985a5e",
            "noise_class": "investigate",
            "container": "clever_euclid",
        }
        line = json.dumps({"message": "ModuleNotFoundError: No module named 'swarm_agent'"})

        event = _raw_event_from_loki_line(labels, line)

        self.assertEqual(event["origin_host"], "ubntraspberrypi")

    def test_grafana_feature_flag_investigate_is_benign(self) -> None:
        event = {
            "stack_name": "monitoring",
            "service_name": "monitoring_grafana",
            "message": "logger=featuremgmt level=info msg=\"Feature flag evaluation succeeded\"",
        }

        self.assertTrue(is_benign_investigate_event(event))

    def test_prometheus_tsdb_meta_json_is_not_benign(self) -> None:
        event = {
            "stack_name": "monitoring",
            "service_name": "monitoring_prometheus",
            "message": "create checkpoint: read meta.json: no such file or directory",
        }

        self.assertFalse(is_benign_investigate_event(event))


class _TempClassificationStore:
    def setUp(self):
        from swarm_agent import orchestrator
        from swarm_agent.incident_ledger import IncidentEpisodeStore
        self.classification_tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.classification_tmp.cleanup)
        root = Path(self.classification_tmp.name)
        patcher = patch.object(orchestrator, "_EPISODE_STORE", IncidentEpisodeStore(
            state_path=root / "state.json", ledger_path=root / "audit.jsonl", lock_path=root / "lock"))
        patcher.start()
        self.addCleanup(patcher.stop)


class TestOrchestratorMock(_TempClassificationStore, unittest.TestCase):
    """Testa l'orchestrator con LLM mockato (no OpenAI)."""

    def _temp_episode_store(self, root: Path) -> IncidentEpisodeStore:
        return IncidentEpisodeStore(
            state_path=root / "incident_episodes.json",
            ledger_path=root / "incident_write_ledger.jsonl",
            lock_path=root / "incident_write_ledger.lock",
        )

    def _make_cluster(self, host: str, nc: str = "investigate", count: int = 10) -> EventCluster:
        hp = heuristic_priority(count, host, nc)
        return EventCluster(
            origin_host=host, noise_class=nc, event_count=count,
            log_samples=["test log"], heuristic_priority=hp,
            source_type="docker", stack_name="monitoring", service_name="monitoring_prometheus",
        )

    def _make_analysis(self, verdict: str, priority: float = 15.0) -> LLMAnalysis:
        return LLMAnalysis(
            summary="test", severity="warning", confidence=0.9,
            suggested_title="[test] title", suggested_labels=[], action=verdict,
            raw_response="{}", root_cause="test_cause", root_cause_description="desc",
            impact_score=3, probability_score=5, priority=priority,
            verdict=verdict, normal_op_pattern="test pattern" if verdict == "normal_operation" else None,
        )

    def test_incident_first_does_not_open_gitea_issues_for_cron(self) -> None:
        """8 cluster actionable -> incident dry-run ledger, zero issue Gitea dirette."""
        clusters = [self._make_cluster(f"ubntraspberrypi{i % 2}") for i in range(8)]
        analysis = self._make_analysis("open_issue", priority=15.0)

        with tempfile.TemporaryDirectory() as tmp:
            store = self._temp_episode_store(Path(tmp))
            with (
                patch.object(orch, "_EPISODE_STORE", store),
                patch("swarm_agent.orchestrator._analyze", return_value=analysis) as mock_analyze,
                patch("swarm_agent.orchestrator.ensure_incident_and_links") as mock_apply,
            ):
                result = run(clusters)

        self.assertEqual(result.issues_opened, 0)
        self.assertEqual(result.skipped_guardrail, 0)
        self.assertEqual(mock_analyze.call_count, 8)
        mock_apply.assert_not_called()

    def test_webhook_incident_first_does_not_open_gitea_issues(self) -> None:
        """Il webhook conserva la route incident-first senza creare issue Gitea."""
        clusters = [self._make_cluster(f"ubntraspberrypi{i % 2}") for i in range(8)]
        analysis = self._make_analysis("open_issue", priority=15.0)

        with tempfile.TemporaryDirectory() as tmp:
            store = self._temp_episode_store(Path(tmp))
            with (
                patch.object(orch, "_EPISODE_STORE", store),
                patch("swarm_agent.orchestrator._analyze", return_value=analysis),
                patch("swarm_agent.orchestrator.ensure_incident_and_links") as mock_apply,
            ):
                result = run(clusters, trigger="webhook")

        self.assertEqual(result.issues_opened, 0)
        self.assertEqual(result.skipped_guardrail, 0)
        mock_apply.assert_not_called()

    def test_incident_apply_mode_still_dry_run_when_global_dry_run_true(self) -> None:
        clusters = [self._make_cluster("ubntraspberrypi")]
        analysis = self._make_analysis("incident", priority=15.0)

        with tempfile.TemporaryDirectory() as tmp:
            store = self._temp_episode_store(Path(tmp))
            with (
                patch.dict(os.environ, {"AI_AGENT_INCIDENT_MODE": "apply", "DRY_RUN": "true"}, clear=False),
                patch.object(orch, "_EPISODE_STORE", store),
                patch("swarm_agent.orchestrator._analyze", return_value=analysis),
                patch("swarm_agent.orchestrator.ensure_incident_and_links") as mock_apply,
            ):
                result = run(clusters, trigger="webhook")

        self.assertEqual(result.issues_opened, 0)
        self.assertEqual(result.log_only, 0)
        mock_apply.assert_not_called()

    def test_incident_apply_missing_dedicated_credentials_is_pending_without_mutation(self) -> None:
        clusters = [self._make_cluster("ubntraspberrypi")]
        analysis = self._make_analysis("incident", priority=15.0)

        with tempfile.TemporaryDirectory() as tmp:
            store = self._temp_episode_store(Path(tmp))
            with (
                patch.dict(
                    os.environ,
                    {
                        "AI_AGENT_INCIDENT_MODE": "apply",
                        "DRY_RUN": "false",
                        "AI_AGENT_ITOP_ORG_ID": "1",
                    },
                    clear=True,
                ),
                patch.object(orch, "_EPISODE_STORE", store),
                patch("swarm_agent.orchestrator._analyze", return_value=analysis),
                patch("swarm_agent.orchestrator.ensure_incident_and_links") as mock_apply,
            ):
                result = run(clusters, trigger="webhook")

        self.assertEqual(result.issues_opened, 0)
        self.assertEqual(result.log_only, 0)
        self.assertEqual(result.incident_pending, 1)
        mock_apply.assert_not_called()

    def test_pathb_tokens_do_not_enable_apply_without_incident_mode(self) -> None:
        clusters = [self._make_cluster("ubntraspberrypi")]
        analysis = self._make_analysis("incident", priority=15.0)

        with tempfile.TemporaryDirectory() as tmp:
            store = self._temp_episode_store(Path(tmp))
            with (
                patch.dict(
                    os.environ,
                    {
                        "DRY_RUN": "false",
                        "AI_AGENT_ITOP_ORG_ID": "1",
                        "AI_AGENT_ITOP_BASE_URL": "http://itop.test",
                        "AI_AGENT_PATHB_ITOP_AUTH_TOKEN": "test-token",
                    },
                    clear=True,
                ),
                patch.object(orch, "_EPISODE_STORE", store),
                patch("swarm_agent.orchestrator._analyze", return_value=analysis),
                patch("swarm_agent.orchestrator.ensure_incident_and_links") as mock_apply,
            ):
                result = run(clusters, trigger="webhook")

        self.assertEqual(result.issues_opened, 0)
        self.assertEqual(result.log_only, 0)
        mock_apply.assert_not_called()

    def test_incident_apply_requires_both_gates_and_calls_adapter_when_complete(self) -> None:
        clusters = [self._make_cluster("ubntraspberrypi")]
        analysis = self._make_analysis("incident", priority=15.0)
        adapter_result = IncidentAdapterResult(
            status="COMPLETE",
            episode_id="episode-1",
            marker="[mfh-episode:episode-1]",
            incident_ref="Incident::1",
            reason="ok",
            mutating_calls=2,
        )

        with tempfile.TemporaryDirectory() as tmp:
            store = self._temp_episode_store(Path(tmp))
            with (
                patch.dict(
                    os.environ,
                    {
                        "AI_AGENT_INCIDENT_MODE": "apply",
                        "DRY_RUN": "false",
                        "AI_AGENT_ITOP_ORG_ID": "1",
                        "AI_AGENT_ITOP_BASE_URL": "http://itop.test",
                        "AI_AGENT_PATHB_ITOP_AUTH_TOKEN": "test-token",
                    },
                    clear=True,
                ),
                patch.object(orch, "_EPISODE_STORE", store),
                patch("swarm_agent.orchestrator._analyze", return_value=analysis),
                patch("swarm_agent.orchestrator.ensure_incident_and_links", return_value=adapter_result) as mock_apply,
            ):
                result = run(clusters, trigger="webhook")

        self.assertEqual(result.issues_opened, 0)
        self.assertEqual(result.log_only, 0)
        self.assertEqual(result.incident_candidates, 1)
        self.assertEqual(result.incident_reused, 1)
        mock_apply.assert_called_once()

    def test_guardrail_low_priority(self) -> None:
        """verdict=open_issue ma priority < MIN_PRIORITY_FOR_ISSUE → log_only."""
        clusters = [self._make_cluster("ubntraspberrypi")]
        analysis = self._make_analysis("open_issue", priority=3.0)

        with patch("swarm_agent.orchestrator._analyze", return_value=analysis):
            result = run(clusters)

        self.assertEqual(result.issues_opened, 0)
        self.assertEqual(result.log_only, 1)

    def test_normal_operation_catalog(self) -> None:
        """verdict=normal_operation → catalog_updater.add_normal_op_pattern chiamato, no issue."""
        clusters = [self._make_cluster("ubntraspberrypi")]
        analysis = self._make_analysis("normal_operation")

        with (
            patch("swarm_agent.orchestrator._analyze", return_value=analysis),
            patch("swarm_agent.orchestrator.catalog_updater.add_normal_op_pattern") as mock_cat,
        ):
            result = run(clusters)

        mock_cat.assert_called_once()
        self.assertEqual(result.issues_opened, 0)
        self.assertEqual(result.normal_op_added, 1)

    def test_llm_error_remains_classification_pending(self) -> None:
        """LLM unavailable is incomplete, never a benign observation."""
        clusters = [self._make_cluster("ubntraspberrypi")]

        with patch("swarm_agent.orchestrator._analyze", return_value=None):
            result = run(clusters)

        self.assertEqual(result.log_only, 0)
        self.assertEqual(result.classification_pending, 1)
        self.assertEqual(result.issues_opened, 0)

    def test_critical_kernel_dispatches_to_dedicated_analyzer(self) -> None:
        cluster = self._make_cluster("ubntraspberrypi", nc="critical_kernel", count=2)
        analysis = self._make_analysis("incident", priority=20.0)

        with patch.object(orch, "analyze_critical_kernel", return_value=analysis) as mock_analyze:
            result = orch._analyze(cluster)

        self.assertIs(result, analysis)
        mock_analyze.assert_called_once_with(
            origin_host="ubntraspberrypi",
            log_samples=["test log"],
            event_count=2,
        )

    def test_agent_self_logs_are_declassified_without_llm(self) -> None:
        cluster = self._make_cluster("ubntraspberrypi")
        cluster.stack_name = "ai-agent"
        cluster.service_name = "ai-agent_swarm-ai-agent"
        cluster.log_samples = ["INFO swarm_agent.gitea_client DRY_RUN OPEN_ISSUE title='test'"]

        with patch("swarm_agent.orchestrator._analyze") as mock_analyze:
            result = run([cluster])

        mock_analyze.assert_not_called()
        self.assertEqual(result.log_only, 1)
        self.assertEqual(result.classification_pending, 0)
        self.assertEqual(result.issues_opened, 0)

    def test_known_ssh_kex_disconnect_is_declassified_without_llm(self) -> None:
        cluster = self._make_cluster("ubntraspberrypi")
        cluster.log_samples = [
            "sshd[123]: kex_exchange_identification: connection closed by remote host",
        ]

        with patch("swarm_agent.orchestrator._analyze") as mock_analyze:
            result = run([cluster])

        mock_analyze.assert_not_called()
        self.assertEqual(result.log_only, 1)

    def test_ssh_auth_failure_is_not_declassified(self) -> None:
        cluster = self._make_cluster("ubntraspberrypi")
        cluster.log_samples = [
            "sshd[123]: kex_exchange_identification: connection closed by remote host",
            "sshd[123]: Failed password for invalid user admin from 203.0.113.10",
        ]

        self.assertIsNone(orch._static_declassification(cluster))

    def test_cadvisor_host_metadata_noise_is_declassified_without_llm(self) -> None:
        cluster = self._make_cluster("ubntraspberrypi")
        cluster.stack_name = "monitoring"
        cluster.service_name = "monitoring_cadvisor"
        cluster.log_samples = [
            "gce.go: error while reading product_name: open /sys/class/dmi/id/product_name: "
            "no such file or directory",
            "info.go: failed to get system uuid: open /etc/machine-id: no such file or directory",
        ]

        with patch("swarm_agent.orchestrator._analyze") as mock_analyze:
            result = run([cluster])

        mock_analyze.assert_not_called()
        self.assertEqual(result.log_only, 1)
        self.assertEqual(result.classification_pending, 0)
        self.assertEqual(result.issues_opened, 0)

    def test_ephemeral_veth_interface_noise_is_declassified_without_llm(self) -> None:
        cluster = self._make_cluster("ubntraspberrypi")
        cluster.app = "networkctl"
        cluster.message_signature = "interface veth66f5382 not found."
        cluster.log_samples = [
            "interface veth66f5382 not found.",
        ]

        with patch("swarm_agent.orchestrator._analyze") as mock_analyze:
            result = run([cluster])

        mock_analyze.assert_not_called()
        self.assertEqual(result.log_only, 1)
        self.assertEqual(result.classification_pending, 0)
        self.assertEqual(result.issues_opened, 0)


class TestLLMAnalysisDefaults(unittest.TestCase):
    def test_new_fields_have_defaults(self) -> None:
        """LLMAnalysis si costruisce correttamente con i soli campi obbligatori."""
        a = LLMAnalysis(
            summary="s", severity="info", confidence=0.5,
            suggested_title="t", suggested_labels=[], action="log_only", raw_response="{}",
        )
        self.assertEqual(a.verdict, "log_only")
        self.assertEqual(a.priority, 1.0)
        self.assertIsNone(a.normal_op_pattern)

    def test_normalize_open_issue_to_anomaly(self) -> None:
        self.assertEqual(_normalize_verdict("open_issue"), "anomaly")

    def test_normalize_incident_label(self) -> None:
        self.assertIn("incident", _normalize_labels(["infrastructure"], "incident"))

    def test_unknown_verdict_becomes_log_only(self) -> None:
        self.assertEqual(_normalize_verdict("maybe"), "log_only")

    def test_analyze_critical_kernel_uses_incident_prompt(self) -> None:
        expected = LLMAnalysis(
            summary="kernel oops", severity="critical", confidence=0.95,
            suggested_title="Kernel Oops", suggested_labels=["incident"],
            action="incident", raw_response="{}", verdict="incident",
        )

        with patch("swarm_agent.llm._call_llm", return_value=expected) as mock_call:
            result = analyze_critical_kernel(
                origin_host="ubntraspberrypi",
                log_samples=["kernel: Oops: 0000 [#1]", "Out of memory: Killed process 123"],
                event_count=2,
            )

        self.assertIs(result, expected)
        prompt = mock_call.call_args.args[0]
        self.assertIn("noise_class: critical_kernel", prompt)
        self.assertIn("kernel: Oops", prompt)
        self.assertIn("Out of memory", prompt)


# ---------------------------------------------------------------------------
# Sprint 3: health + gitea_client tests
# ---------------------------------------------------------------------------


class TestHealth(unittest.TestCase):
    def test_reachable_localhost(self) -> None:
        """check_tcp su localhost deve riuscire su qualche porta aperta."""
        import subprocess
        result = check_tcp("test_local", "127.0.0.1", 22, timeout_s=1.0)
        # 127.0.0.1:22 potrebbe non essere aperto; testiamo solo la struttura
        self.assertIsInstance(result.reachable, bool)
        self.assertIsNotNone(result.latency_ms)
        self.assertGreaterEqual(result.latency_ms, 0.0)

    def test_unreachable_host(self) -> None:
        """Host irraggiungibile deve restituire reachable=False."""
        result = check_tcp("test_unreachable", "192.0.2.1", 22, timeout_s=0.5)
        self.assertFalse(result.reachable)
        self.assertNotEqual(result.detail, "")

    def test_infra_health_swarm_healthy(self) -> None:
        """swarm_healthy True se swarm_manager reachable."""
        health = InfraHealth(checks=[
            ComponentHealth(name="swarm_manager", reachable=True, latency_ms=5.0),
            ComponentHealth(name="swarm_worker2", reachable=False),
        ])
        self.assertTrue(health.swarm_healthy)

    def test_infra_health_swarm_down(self) -> None:
        health = InfraHealth(checks=[
            ComponentHealth(name="swarm_manager", reachable=False),
        ])
        self.assertFalse(health.swarm_healthy)

    def test_summary_format(self) -> None:
        health = InfraHealth(checks=[
            ComponentHealth(name="swarm_manager", reachable=True, latency_ms=3.5),
            ComponentHealth(name="qnap_nas", reachable=False, detail="timeout"),
        ])
        s = health.summary()
        self.assertIn("swarm_manager=ok", s)
        self.assertIn("qnap_nas=DOWN", s)


class TestEpisodeFingerprint(unittest.TestCase):
    def _make_cluster(self) -> EventCluster:
        return EventCluster(
            origin_host="ubntraspberrypi", noise_class="investigate",
            event_count=30, log_samples=["test log"], heuristic_priority=15.0,
        )

    def test_episode_fingerprint_uses_context_and_signature(self) -> None:
        first = self._make_cluster()
        first.source_type = "docker"
        first.stack_name = "monitoring"
        first.service_name = "monitoring_prometheus"
        first.message_signature = "read meta.json no such file"
        second = self._make_cluster()
        second.source_type = "docker"
        second.stack_name = "monitoring"
        second.service_name = "monitoring_grafana"
        second.message_signature = "read meta.json no such file"

        self.assertNotEqual(episode_fingerprint(first), episode_fingerprint(second))


class TestNoGiteaDependency(unittest.TestCase):
    """Garantisce che la rimozione del modulo Gitea (#695) non regredisca."""

    def test_gitea_client_module_does_not_exist(self) -> None:
        with self.assertRaises(ModuleNotFoundError):
            import swarm_agent.gitea_client  # noqa: F401

    def test_gitea_env_vars_not_required(self) -> None:
        for key in ("GITEA_TOKEN", "GITEA_BASE_URL", "GITEA_REPO"):
            self.assertNotIn(key, REQUIRED_ENV_KEYS)

    def test_cloudflare_tunnel_token_not_required_by_ai_agent_process(self) -> None:
        self.assertNotIn("CLOUDFLARE_TUNNEL_TOKEN", REQUIRED_ENV_KEYS)

    def test_orchestrator_has_no_gitea_client_attribute(self) -> None:
        self.assertFalse(hasattr(orch, "gitea_client"))
        self.assertFalse(hasattr(orch, "_open_issue"))

    def test_incident_apply_route_never_sets_issue_allowed(self) -> None:
        cluster = self._cluster()
        analysis = self._analysis()
        from swarm_agent.incident_router import route_ai_finding

        route = route_ai_finding(cluster, analysis)
        self.assertNotIn("issue_allowed", route)

    def _cluster(self) -> EventCluster:
        return EventCluster(
            origin_host="ubntraspberrypi", noise_class="investigate",
            event_count=30, log_samples=["test log"], heuristic_priority=15.0,
            source_type="docker", stack_name="monitoring", service_name="monitoring_prometheus",
        )

    def _analysis(self) -> LLMAnalysis:
        return LLMAnalysis(
            summary="disk errors detected", severity="warning", confidence=0.9,
            suggested_title="[ubntraspberrypi] ext4 errors on sda1",
            suggested_labels=["infrastructure"], action="incident", raw_response="{}",
            root_cause="ext4_error", root_cause_description="EXT4 errors on sda1",
            impact_score=4, probability_score=4, priority=16.0,
            verdict="incident", normal_op_pattern=None,
        )


class TestEmailClient(unittest.TestCase):
    def test_build_message_lists_current_issue_verdicts(self) -> None:
        _subject, body = _build_message([
            InvestigateResult(
                origin_host="ubntraspberrypi",
                noise_class="investigate",
                event_count=12,
                verdict="anomaly",
                root_cause="ext4_error",
                issue_number=42,
            ),
            InvestigateResult(
                origin_host="mfh-nas02",
                noise_class="investigate",
                event_count=3,
                verdict="incident",
                root_cause="disk_smart_error",
                issue_number=43,
            ),
        ])

        self.assertIn("Issue aperte in Gitea (2)", body)
        self.assertIn("#42 [ubntraspberrypi] anomaly", body)
        self.assertIn("#43 [mfh-nas02] incident", body)


class TestConfigCheck(unittest.TestCase):
    def test_validate_environment_reports_missing_keys(self) -> None:
        status = validate_environment({"OPENAI_API_KEY": "sk-test"})

        self.assertFalse(status.ready)
        self.assertIn("SMTP_HOST", status.missing)

    def test_validate_environment_ready_when_all_required_keys_are_set(self) -> None:
        env = {key: "value" for key in REQUIRED_ENV_KEYS}

        status = validate_environment(env)

        self.assertTrue(status.ready)
        self.assertEqual(status.missing, [])


class TestLearningLoop(_TempClassificationStore, unittest.TestCase):
    def _cluster(self) -> EventCluster:
        return EventCluster(
            origin_host="ubntraspberrypi",
            noise_class="investigate",
            event_count=3,
            log_samples=["logger=featuremgmt msg=\"Feature flag evaluation succeeded\""],
            heuristic_priority=10.0,
            source_type="docker",
            collector="vector-agent",
            stack_name="monitoring",
            service_name="monitoring_grafana",
            message_signature="logger featuremgmt msg feature flag evaluation succeeded",
        )

    def test_catalog_structured_entry_and_prefilter_match(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            catalog_path = Path(tmpdir) / "normal_op_catalog.json"
            proposals_path = Path(tmpdir) / "vector_proposals.md"
            cluster = self._cluster()
            with (
                patch.object(catalog_updater, "_CATALOG_PATH", catalog_path),
                patch.object(vector_proposals, "_PROPOSALS_PATH", proposals_path),
            ):
                catalog_updater.add_normal_op_pattern(
                    origin_host=cluster.origin_host,
                    root_cause="grafana_feature_flag",
                    pattern=cluster.message_signature,
                    noise_class=cluster.noise_class,
                    source_type=cluster.source_type,
                    service_name=cluster.service_name,
                    stack_name=cluster.stack_name,
                    message_signature=cluster.message_signature,
                    confidence=0.8,
                )
                catalog_updater.add_normal_op_pattern(
                    origin_host=cluster.origin_host,
                    root_cause="grafana_feature_flag",
                    pattern=cluster.message_signature,
                    noise_class=cluster.noise_class,
                    source_type=cluster.source_type,
                    service_name=cluster.service_name,
                    stack_name=cluster.stack_name,
                    message_signature=cluster.message_signature,
                    confidence=0.9,
                )

                entry = catalog_updater.match_known_normal(cluster)

            self.assertIsNotNone(entry)
            assert entry is not None
            self.assertIn("pattern_id", entry)
            self.assertEqual(entry["host_match"], "ubntraspberrypi")
            self.assertEqual(entry["source_type"], "docker")
            self.assertEqual(entry["message_signature"], cluster.message_signature)
            self.assertEqual(entry["confirmed_count"], 2)
            self.assertEqual(entry["confidence"], 0.9)
            self.assertTrue(proposals_path.exists())
            self.assertIn("vector-agent.yaml", proposals_path.read_text(encoding="utf-8"))

    def test_prefilter_exports_normal_operation_verdict(self) -> None:
        cluster = self._cluster()
        with tempfile.TemporaryDirectory() as tmpdir:
            catalog_path = Path(tmpdir) / "normal_op_catalog.json"
            verdict_path = Path(tmpdir) / "agent_verdicts.jsonl"
            proposal_path = Path(tmpdir) / "vector_proposals.md"
            with (
                patch.object(catalog_updater, "_CATALOG_PATH", catalog_path),
                patch.object(vector_proposals, "_PROPOSALS_PATH", proposal_path),
                patch.object(verdict_exporter, "_VERDICT_LOG_PATH", verdict_path),
                patch("swarm_agent.orchestrator._analyze") as mock_analyze,
            ):
                catalog_updater.add_normal_op_pattern(
                    origin_host=cluster.origin_host,
                    root_cause="grafana_feature_flag",
                    pattern=cluster.message_signature,
                    noise_class=cluster.noise_class,
                    source_type=cluster.source_type,
                    service_name=cluster.service_name,
                    stack_name=cluster.stack_name,
                    message_signature=cluster.message_signature,
                    confidence=0.9,
                )
                catalog_updater.add_normal_op_pattern(
                    origin_host=cluster.origin_host,
                    root_cause="grafana_feature_flag",
                    pattern=cluster.message_signature,
                    noise_class=cluster.noise_class,
                    source_type=cluster.source_type,
                    service_name=cluster.service_name,
                    stack_name=cluster.stack_name,
                    message_signature=cluster.message_signature,
                    confidence=0.9,
                )
                result = run([cluster], health=InfraHealth(checks=[
                    ComponentHealth(name="swarm_manager", reachable=True),
                ]))

            mock_analyze.assert_not_called()
            self.assertEqual(result.normal_op_added, 1)
            record = json.loads(verdict_path.read_text(encoding="utf-8").strip())
            self.assertEqual(record["record_class"], "agent_verdict")
            self.assertEqual(record["verdict"], "normal_operation")
            self.assertEqual(record["origin_host"], "ubntraspberrypi")
            self.assertEqual(record["source_type"], "docker")
            self.assertEqual(record["noise_class"], "investigate")
            self.assertEqual(record["message_signature"], cluster.message_signature)

    def test_verdict_export_contains_issue_number(self) -> None:
        cluster = self._cluster()
        analysis = LLMAnalysis(
            summary="s", severity="warning", confidence=0.8,
            suggested_title="t", suggested_labels=[], action="anomaly", raw_response="{}",
            root_cause="test", root_cause_description="d", priority=12.0, verdict="anomaly",
        )
        with tempfile.TemporaryDirectory() as tmpdir:
            verdict_path = Path(tmpdir) / "agent_verdicts.jsonl"
            with patch.object(verdict_exporter, "_VERDICT_LOG_PATH", verdict_path):
                verdict_exporter.export_verdict(
                    cluster,
                    "anomaly",
                    analysis,
                    issue_number=123,
                    trigger="webhook",
                )
            record = json.loads(verdict_path.read_text(encoding="utf-8").strip())

        self.assertEqual(record["issue_number"], 123)
        self.assertEqual(record["verdict"], "anomaly")
        self.assertEqual(record["trigger"], "webhook")


class TestWebhookContext(unittest.IsolatedAsyncioTestCase):
    def setUp(self) -> None:
        import swarm_agent.__main__ as app_main
        app_main._RECENT_WEBHOOKS.clear()

    async def test_webhook_uses_loki_context_events_when_available(self) -> None:
        import swarm_agent.__main__ as app_main

        class FakeRequest:
            async def json(self) -> dict:
                return {
                    "status": "firing",
                    "alerts": [
                        {
                            "status": "firing",
                            "labels": {
                                "alertname": "critical-kernel-any",
                                "origin_host": "ubntraspberrypi",
                            },
                            "annotations": {"summary": "synthetic grafana summary"},
                        }
                    ],
                }

        async def fake_context_events(**_kwargs: object) -> list[dict]:
            return [{
                "origin_host": "ubntraspberrypi",
                "noise_class": "critical_kernel",
                "message": "kernel: Oops: 0000 [#1]",
                "source_type": "system",
                "collector": "vector-agent",
            }]

        captured: dict[str, object] = {}

        def fake_run(clusters: list[EventCluster], **_kwargs: object) -> RunResult:
            captured["sample"] = clusters[0].log_samples[0]
            return RunResult(
                processed=1,
                issues_opened=0,
                normal_op_added=0,
                log_only=1,
                skipped_guardrail=0,
            )

        with (
            patch.object(app_main, "query_context_events", side_effect=fake_context_events) as mock_query,
            patch.object(app_main.orchestrator, "run", side_effect=fake_run),
        ):
            response = await app_main.handle_webhook(FakeRequest())

        body = json.loads(response.text)
        self.assertEqual(body["context_events"], 1)
        self.assertEqual(body["fallback_events"], 0)
        self.assertEqual(captured["sample"], "kernel: Oops: 0000 [#1]")
        mock_query.assert_called_once()
        self.assertEqual(mock_query.call_args.kwargs["noise_class"], "critical_kernel")

    async def test_webhook_falls_back_to_summary_without_loki_context(self) -> None:
        import swarm_agent.__main__ as app_main

        class FakeRequest:
            async def json(self) -> dict:
                return {
                    "status": "firing",
                    "alerts": [
                        {
                            "status": "firing",
                            "labels": {
                                "alertname": "auth-failure-burst",
                                "instance": "ubntraspberrypi:22",
                            },
                            "annotations": {"summary": "sshd failed password"},
                        }
                    ],
                }

        with (
            patch.object(app_main, "query_context_events", return_value=[]),
            patch.object(app_main.orchestrator, "run", return_value=RunResult(
                processed=1,
                issues_opened=0,
                normal_op_added=0,
                log_only=1,
                skipped_guardrail=0,
            )),
        ):
            response = await app_main.handle_webhook(FakeRequest())

        body = json.loads(response.text)
        self.assertEqual(body["context_events"], 0)
        self.assertEqual(body["fallback_events"], 1)

    def test_webhook_dedup_fingerprint(self) -> None:
        import swarm_agent.__main__ as app_main

        self.assertFalse(app_main._is_duplicate_webhook("alert|host|critical"))
        self.assertTrue(app_main._is_duplicate_webhook("alert|host|critical"))


class TestOrchestratorWithHealth(_TempClassificationStore, unittest.TestCase):
    """Testa che l'orchestrator passi health gating senza crash."""

    def _make_cluster(self) -> EventCluster:
        from swarm_agent.priority import heuristic_priority as hp
        return EventCluster(
            origin_host="ubntraspberrypi", noise_class="investigate",
            event_count=10, log_samples=["test"], heuristic_priority=hp(10, "ubntraspberrypi", "investigate"),
        )

    def test_run_with_degraded_swarm_continues(self) -> None:
        """run() continua anche se swarm_manager è down."""
        degraded = InfraHealth(checks=[
            ComponentHealth(name="swarm_manager", reachable=False),
        ])
        analysis = LLMAnalysis(
            summary="s", severity="info", confidence=0.5, suggested_title="t",
            suggested_labels=[], action="log_only", raw_response="{}",
            root_cause="test", root_cause_description="d", impact_score=1,
            probability_score=1, priority=1.0, verdict="log_only",
        )
        with patch("swarm_agent.orchestrator._analyze", return_value=analysis):
            result = run([self._make_cluster()], health=degraded)
        self.assertEqual(result.processed, 1)
        self.assertFalse(result.infra_health.swarm_healthy)


# ---------------------------------------------------------------------------
# Live test (richiede OPENAI_API_KEY)
# ---------------------------------------------------------------------------


def print_result(label: str, result: LLMAnalysis) -> None:
    print(f"\n{'='*60}")
    print(f"TEST: {label}")
    print(f"{'='*60}")
    print(f"  verdict:              {result.verdict}")
    print(f"  root_cause:           {result.root_cause}")
    print(f"  root_cause_desc:      {result.root_cause_description}")
    print(f"  impact/probability:   {result.impact_score}/{result.probability_score}")
    print(f"  priority:             {result.priority:.1f}")
    print(f"  severity:             {result.severity}")
    print(f"  confidence:           {result.confidence:.2f}")
    print(f"  suggested_title:      {result.suggested_title}")
    print(f"  suggested_labels:     {result.suggested_labels}")
    print(f"  normal_op_pattern:    {result.normal_op_pattern}")
    print(f"  summary:              {result.summary[:150]}")


def run_live_tests() -> None:
    if not os.environ.get("OPENAI_API_KEY"):
        print("ERROR: OPENAI_API_KEY non impostata. Usa --unit per test mock.")
        sys.exit(1)

    result1 = analyze_investigate_cluster(
        origin_host="ubntraspberrypi2",
        log_samples=[
            "kernel: [12345.678] EXT4-fs error (device sda1): ext4_find_entry:1455: inode #2",
            "dockerd[1234]: level=warning msg='container health check failed'",
            "kernel: [12346.123] EXT4-fs error (device sda1): ext4_find_entry:1455: inode #2",
        ],
        event_count=47,
        window_hours=24,
        stack_name="monitoring",
        detector_type="dbscan",
    )
    print_result("investigate cluster (ubntraspberrypi2, EXT4 errors)", result1)

    result2 = analyze_investigate_cluster(
        origin_host="MFH-NAS02",
        log_samples=[
            "systemd[1]: Started Daily apt upgrade and clean activities.",
            "systemd[1]: Finished Daily apt upgrade and clean activities.",
        ],
        event_count=3,
        window_hours=24,
    )
    print_result("investigate cluster NORMALE (atteso: normal_operation o log_only)", result2)

    print(f"\n{'='*60}")
    print("Live test completati.")


# ---------------------------------------------------------------------------
# Entry point
# ---------------------------------------------------------------------------

if __name__ == "__main__":
    if "--unit" in sys.argv or len(sys.argv) == 1:
        sys.argv = [sys.argv[0]]
        unittest.main(verbosity=2)
    elif "--live" in sys.argv:
        run_live_tests()
    else:
        print("Uso: test_llm.py --unit | --live")
        sys.exit(1)
