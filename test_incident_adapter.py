from __future__ import annotations

import json
import os
import re
import sys
import tempfile
import threading
import time
import unittest
import urllib.error
from pathlib import Path
from typing import Any
from unittest import mock

sys.path.insert(0, os.path.join(os.path.dirname(__file__)))

from swarm_agent.incident_adapter import (  # noqa: E402
    IncidentAdapterConfig,
    ItopClientError,
    ItopRestClient,
    ensure_incident,
    ensure_incident_and_links,
    episode_marker,
)
from swarm_agent.incident_ci_mapping import FunctionalCIRef  # noqa: E402
from swarm_agent.incident_ledger import IncidentEpisodeStore, IncidentLedgerError  # noqa: E402
from swarm_agent.llm import LLMAnalysis  # noqa: E402
from swarm_agent.sift import EventCluster, ingest  # noqa: E402


def _analysis(severity: str = "critical") -> LLMAnalysis:
    return LLMAnalysis(
        summary="Prometheus degraded",
        severity=severity,
        confidence=0.95,
        suggested_title="Prometheus degraded",
        suggested_labels=["incident", "stack/monitoring"],
        action="incident",
        raw_response="{}",
        root_cause="prometheus_degraded",
        root_cause_description="Prometheus is degraded",
        impact_score=4,
        probability_score=4,
        priority=16.0,
        verdict="incident",
    )


def _cluster() -> EventCluster:
    return ingest(
        [
            {
                "origin_host": "ubntraspberrypi",
                "noise_class": "investigate",
                "source_type": "docker",
                "stack_name": "monitoring",
                "service_name": "monitoring_prometheus",
                "message": "prometheus degraded",
                "source_ts_ns": "1791460800000000000",
            }
        ]
    )[0]


class FakeItopClient:
    def __init__(self) -> None:
        self.incidents: dict[str, dict[str, Any]] = {}
        self.cis: dict[str, dict[str, Any]] = {}
        self.links: dict[str, dict[str, Any]] = {}
        self.calls: list[dict[str, Any]] = []
        self.create_calls = 0
        self.link_create_calls = 0
        self.lock = threading.Lock()
        self.fail_lookup: Exception | None = None
        self.lookup_responses: list[dict[str, Any] | Exception] = []
        self.ci_lookup_responses: list[dict[str, Any] | Exception] = []
        self.link_lookup_responses: list[dict[str, Any] | Exception] = []
        self.create_response: dict[str, Any] | None = None
        self.link_create_response: dict[str, Any] | None = None
        self.create_exception_after_store: Exception | None = None
        self.link_create_exception_after_store: Exception | None = None
        self.reread_exception: Exception | None = None
        self._next_id = 1
        self._next_link_id = 100

    def add_incident(self, marker: str, org_id: str = "1") -> str:
        with self.lock:
            ref = f"Incident::{self._next_id}"
            self._next_id += 1
            self.incidents[ref] = {
                "title": f"{marker} existing",
                "description": f"{marker}\nexisting",
                "org_id": org_id,
                "impact": "1",
                "urgency": "1",
            }
            return ref

    def add_ci(
        self,
        ref: str,
        *,
        name: str = "monitoring_prometheus",
        org_id: str = "1",
    ) -> str:
        with self.lock:
            self.cis[ref] = {"name": name, "org_id": org_id}
            return ref

    def add_link(self, ticket_ref: str, ci_ref: str) -> str:
        with self.lock:
            ticket_class, ticket_id = ticket_ref.split("::", 1)
            ci_class, ci_id = ci_ref.split("::", 1)
            return self._store_link({
                "ticket_id": f"SELECT {ticket_class} WHERE id = {ticket_id}",
                "functionalci_id": f"SELECT {ci_class} WHERE id = {ci_id}",
            })

    def call(self, payload: dict[str, Any]) -> dict[str, Any]:
        with self.lock:
            self.calls.append(payload)
            operation = payload["operation"]
            if operation == "core/get":
                klass = payload.get("class")
                if klass in {"MFHDockerStack", "MFHDockerService"} and self.ci_lookup_responses:
                    response = self.ci_lookup_responses.pop(0)
                    if isinstance(response, Exception):
                        raise response
                    return response
                if klass == "lnkFunctionalCIToTicket" and self.link_lookup_responses:
                    response = self.link_lookup_responses.pop(0)
                    if isinstance(response, Exception):
                        raise response
                    return response
                if klass == "Incident" and self.lookup_responses:
                    response = self.lookup_responses.pop(0)
                    if isinstance(response, Exception):
                        raise response
                    return response
                if self.fail_lookup is not None:
                    raise self.fail_lookup
                if self.reread_exception is not None and not str(payload.get("key", "")).startswith("SELECT"):
                    raise self.reread_exception
                return self._get(payload)
            if operation == "core/create":
                klass = payload.get("class")
                fields = dict(payload["fields"])
                if klass == "lnkFunctionalCIToTicket":
                    self.link_create_calls += 1
                    if self.link_create_exception_after_store is not None:
                        self._store_link(fields)
                        raise self.link_create_exception_after_store
                    if self.link_create_response is not None:
                        return self.link_create_response
                    ref = self._store_link(fields)
                    return {"code": 0, "objects": {ref: {"fields": {"id": _id(ref), **fields}}}}
                self.create_calls += 1
                if self.create_exception_after_store is not None:
                    ref = self._store(fields)
                    _ = ref
                    raise self.create_exception_after_store
                if self.create_response is not None:
                    return self.create_response
                ref = self._store(fields)
                return {"code": 0, "objects": {ref: {"fields": {"id": ref.rsplit("::", 1)[1], **fields}}}}
            raise AssertionError(f"unexpected operation {operation}")

    def _store(self, fields: dict[str, Any]) -> str:
        ref = f"Incident::{self._next_id}"
        self._next_id += 1
        self.incidents[ref] = fields
        return ref

    def _store_link(self, fields: dict[str, Any]) -> str:
        ticket_id = self._resolve_external_key(fields.get("ticket_id"), {"Incident"})
        functionalci_id = self._resolve_external_key(
            fields.get("functionalci_id"),
            {"MFHDockerStack", "MFHDockerService"},
        )
        ref = f"lnkFunctionalCIToTicket::{self._next_link_id}"
        self._next_link_id += 1
        self.links[ref] = {
            "ticket_id": ticket_id,
            "functionalci_id": functionalci_id,
        }
        return ref

    def _resolve_external_key(self, value: Any, allowed_classes: set[str]) -> str:
        if not isinstance(value, str):
            raise ValueError("abstract external key requires concrete OQL")
        match = re.fullmatch(
            r"SELECT ([A-Za-z][A-Za-z0-9_]*) WHERE id = ([1-9][0-9]*)",
            value,
        )
        if match is None or match.group(1) not in allowed_classes:
            raise ValueError("invalid concrete external-key OQL")
        return match.group(2)

    def _get(self, payload: dict[str, Any]) -> dict[str, Any]:
        klass = str(payload.get("class") or "")
        key = str(payload.get("key") or "")
        if klass in {"MFHDockerStack", "MFHDockerService"}:
            return self._get_ci(klass, key)
        if klass == "lnkFunctionalCIToTicket":
            return self._get_link(key)
        if key.startswith("SELECT"):
            marker = _marker_from_oql(key)
            objects = {
                ref: {"fields": {"id": ref.rsplit("::", 1)[1], **fields}}
                for ref, fields in self.incidents.items()
                if marker in str(fields.get("title", "")) or marker in str(fields.get("description", ""))
            }
            return {"code": 0, "objects": objects}
        ref = key if key.startswith("Incident::") else f"Incident::{key}"
        fields = self.incidents.get(ref)
        if not fields:
            return {"code": 0, "objects": {}}
        return {"code": 0, "objects": {ref: {"fields": {"id": ref.rsplit("::", 1)[1], **fields}}}}

    def _get_ci(self, klass: str, key: str) -> dict[str, Any]:
        if key.startswith("SELECT"):
            name = _quoted_value(key)
            objects = {
                ref: {"fields": {"id": _id(ref), **fields}}
                for ref, fields in self.cis.items()
                if ref.startswith(f"{klass}::") and fields.get("name") == name
            }
            return {"code": 0, "objects": objects}
        ref = key if key.startswith(f"{klass}::") else f"{klass}::{key}"
        fields = self.cis.get(ref)
        if not fields:
            return {"code": 0, "objects": {}}
        return {"code": 0, "objects": {ref: {"fields": {"id": _id(ref), **fields}}}}

    def _get_link(self, key: str) -> dict[str, Any]:
        if key.startswith("SELECT"):
            ticket_id = _int_after(key, "ticket_id = ")
            ci_id = (
                _int_after(key, "functionalci_id = ")
                if "functionalci_id = " in key
                else None
            )
            objects = {
                ref: {"fields": {"id": _id(ref), **fields}}
                for ref, fields in self.links.items()
                if str(fields.get("ticket_id")) == ticket_id
                and (ci_id is None or str(fields.get("functionalci_id")) == ci_id)
            }
            return {"code": 0, "objects": objects}
        ref = key if key.startswith("lnkFunctionalCIToTicket::") else f"lnkFunctionalCIToTicket::{key}"
        fields = self.links.get(ref)
        if not fields:
            return {"code": 0, "objects": {}}
        return {"code": 0, "objects": {ref: {"fields": {"id": _id(ref), **fields}}}}


class FakeHTTPResponse:
    def __init__(self, body: bytes) -> None:
        self.body = body

    def __enter__(self) -> "FakeHTTPResponse":
        return self

    def __exit__(self, *_args: object) -> None:
        return None

    def read(self, _limit: int) -> bytes:
        return self.body


def _marker_from_oql(oql: str) -> str:
    start = oql.index("[mfh-episode:")
    end = oql.index("]", start)
    return oql[start : end + 1]


def _id(ref: str) -> str:
    return ref.rsplit("::", 1)[-1]


def _quoted_value(oql: str) -> str:
    marker = "name = '"
    start = oql.index(marker) + len(marker)
    end = oql.index("'", start)
    return oql[start:end]


def _int_after(oql: str, marker: str) -> str:
    start = oql.index(marker) + len(marker)
    end = start
    while end < len(oql) and oql[end].isdigit():
        end += 1
    return oql[start:end]


class IncidentAdapterTests(unittest.TestCase):
    def _store(self, root: Path) -> IncidentEpisodeStore:
        return IncidentEpisodeStore(
            state_path=root / "state.json",
            ledger_path=root / "ledger.jsonl",
            lock_path=root / "ledger.lock",
        )

    def _episode(self, store: IncidentEpisodeStore):
        return store.get_or_create_episode(_cluster(), _analysis(), trigger="webhook")

    def _config(self, apply: bool = True) -> IncidentAdapterConfig:
        return IncidentAdapterConfig(org_id="1", apply=apply)

    def test_absent_incident_create_reread_confirms_once(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            store = self._store(Path(tmp))
            episode = self._episode(store)
            client = FakeItopClient()

            result = ensure_incident(
                client=client,
                store=store,
                episode=episode,
                cluster=_cluster(),
                analysis=_analysis(),
                config=self._config(apply=True),
            )

            self.assertEqual(result.status, "INCIDENT_CONFIRMED")
            self.assertEqual(client.create_calls, 1)
            incident = next(iter(client.incidents.values()))
            self.assertTrue(incident["title"].startswith(episode_marker(episode.episode_id)))
            self.assertIn(episode_marker(episode.episode_id), incident["description"])

    def test_itop_null_objects_found_zero_allows_first_create(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            store = self._store(Path(tmp))
            episode = self._episode(store)
            client = FakeItopClient()
            client.lookup_responses = [{"code": 0, "message": "Found: 0", "objects": None}]

            result = ensure_incident(
                client=client,
                store=store,
                episode=episode,
                cluster=_cluster(),
                analysis=_analysis(),
                config=self._config(apply=True),
            )

            self.assertEqual(result.status, "INCIDENT_CONFIRMED")
            self.assertEqual(client.create_calls, 1)

    def test_existing_marker_reuses_incident_without_create(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            store = self._store(Path(tmp))
            episode = self._episode(store)
            client = FakeItopClient()
            ref = client.add_incident(episode_marker(episode.episode_id))

            result = ensure_incident(
                client=client,
                store=store,
                episode=episode,
                cluster=_cluster(),
                analysis=_analysis(),
                config=self._config(apply=True),
            )

            self.assertEqual(result.status, "INCIDENT_CONFIRMED")
            self.assertEqual(result.incident_ref, ref)
            self.assertEqual(client.create_calls, 0)

    def test_persisted_incident_ref_with_duplicate_marker_conflicts_before_links(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            store = self._store(Path(tmp))
            episode = self._episode(store)
            marker = episode_marker(episode.episode_id)
            client = FakeItopClient()
            pinned_ref = client.add_incident(marker)
            client.add_incident(marker)
            client.add_ci("MFHDockerService::93", name="monitoring_prometheus")
            store.record_outcome(
                episode.episode_id,
                "INCIDENT_CONFIRMED",
                {"incident_ref": pinned_ref},
            )

            result = ensure_incident_and_links(
                client=client,
                store=store,
                episode=episode,
                cluster=_cluster(),
                analysis=_analysis(),
                config=self._config(apply=True),
                ci_refs=[FunctionalCIRef.from_ref(
                    ref="MFHDockerService::93",
                    source="service_name",
                    name="monitoring_prometheus",
                )],
            )

            self.assertEqual(result.status, "CONFLICT")
            self.assertIn("multiple incidents", result.reason)
            self.assertEqual(client.create_calls, 0)
            self.assertEqual(client.link_create_calls, 0)

    def test_persisted_incident_ref_must_reread_cleanly_before_any_create(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            store = self._store(Path(tmp))
            episode = self._episode(store)
            store.record_outcome(episode.episode_id, "INCIDENT_CONFIRMED", {"incident_ref": "Incident::99"})
            client = FakeItopClient()

            missing = ensure_incident(
                client=client,
                store=store,
                episode=episode,
                cluster=_cluster(),
                analysis=_analysis(),
                config=self._config(apply=True),
            )

            self.assertEqual(missing.status, "UNCERTAIN")
            self.assertEqual(client.create_calls, 0)

        with tempfile.TemporaryDirectory() as tmp:
            store = self._store(Path(tmp))
            episode = self._episode(store)
            store.record_outcome(episode.episode_id, "INCIDENT_CONFIRMED", {"incident_ref": "Incident::1"})
            client = FakeItopClient()
            client.incidents["Incident::1"] = {
                "title": "human title without marker",
                "description": "missing marker",
                "org_id": "1",
                "impact": "1",
                "urgency": "1",
            }

            conflict = ensure_incident(
                client=client,
                store=store,
                episode=episode,
                cluster=_cluster(),
                analysis=_analysis(),
                config=self._config(apply=True),
            )

            self.assertEqual(conflict.status, "CONFLICT")
            self.assertEqual(client.create_calls, 0)

        with tempfile.TemporaryDirectory() as tmp:
            store = self._store(Path(tmp))
            episode = self._episode(store)
            store.record_outcome(episode.episode_id, "INCIDENT_CONFIRMED", {"incident_ref": "Incident::123"})
            marker = episode_marker(episode.episode_id)
            client = FakeItopClient()
            client.lookup_responses = [
                {
                    "code": 0,
                    "objects": {
                        "Incident::456": {
                            "fields": {
                                "title": f"{marker} wrong id",
                                "description": marker,
                                "org_id": "1",
                                "impact": "1",
                                "urgency": "1",
                            }
                        }
                    },
                }
            ]

            wrong_id = ensure_incident(
                client=client,
                store=store,
                episode=episode,
                cluster=_cluster(),
                analysis=_analysis(),
                config=self._config(apply=True),
            )

            self.assertEqual(wrong_id.status, "CONFLICT")
            self.assertEqual(client.create_calls, 0)

    def test_duplicate_markers_conflict_without_create(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            store = self._store(Path(tmp))
            episode = self._episode(store)
            client = FakeItopClient()
            marker = episode_marker(episode.episode_id)
            client.add_incident(marker)
            client.add_incident(marker)

            result = ensure_incident(
                client=client,
                store=store,
                episode=episode,
                cluster=_cluster(),
                analysis=_analysis(),
                config=self._config(apply=True),
            )

            self.assertEqual(result.status, "CONFLICT")
            self.assertEqual(client.create_calls, 0)

    def test_incomplete_create_response_is_uncertain_and_not_recreated(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            store = self._store(root)
            episode = self._episode(store)
            client = FakeItopClient()
            client.create_response = {"code": 0, "objects": {}}

            first = ensure_incident(
                client=client,
                store=store,
                episode=episode,
                cluster=_cluster(),
                analysis=_analysis(),
                config=self._config(apply=True),
            )
            second = ensure_incident(
                client=client,
                store=self._store(root),
                episode=episode,
                cluster=_cluster(),
                analysis=_analysis(),
                config=self._config(apply=True),
            )

            self.assertEqual(first.status, "UNCERTAIN")
            self.assertEqual(second.status, "UNCERTAIN")
            self.assertEqual(client.create_calls, 1)

    def test_rest_error_and_lookup_timeout_do_not_duplicate_create(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            store = self._store(Path(tmp))
            episode = self._episode(store)
            client = FakeItopClient()
            client.create_response = {"code": 1, "message": "invalid login"}

            result = ensure_incident(
                client=client,
                store=store,
                episode=episode,
                cluster=_cluster(),
                analysis=_analysis(),
                config=self._config(apply=True),
            )

            self.assertEqual(result.status, "UNCERTAIN")
            self.assertEqual(client.create_calls, 1)

        with tempfile.TemporaryDirectory() as tmp:
            store = self._store(Path(tmp))
            episode = self._episode(store)
            client = FakeItopClient()
            client.fail_lookup = TimeoutError("lookup timeout")

            result = ensure_incident(
                client=client,
                store=store,
                episode=episode,
                cluster=_cluster(),
                analysis=_analysis(),
                config=self._config(apply=True),
            )

            self.assertEqual(result.status, "PENDING")
            self.assertEqual(client.create_calls, 0)

    def test_application_error_diagnostic_is_bounded_and_never_stores_raw_message(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            store = self._store(root)
            episode = self._episode(store)
            client = FakeItopClient()
            client.create_response = {
                "code": 100,
                "message": (
                    "Permission denied for org_id; auth_token=super-secret-token "
                    "person@example.invalid " + "x" * 5000
                ),
            }

            first = ensure_incident(
                client=client,
                store=store,
                episode=episode,
                cluster=_cluster(),
                analysis=_analysis(),
                config=self._config(apply=True),
            )
            second = ensure_incident(
                client=client,
                store=self._store(root),
                episode=episode,
                cluster=_cluster(),
                analysis=_analysis(),
                config=self._config(apply=True),
            )

            events = store.audit_events(episode.episode_id)
            persisted = json.dumps(events, sort_keys=True)
            error = events[-2]["error"]
            self.assertEqual(first.status, "UNCERTAIN")
            self.assertEqual(second.status, "UNCERTAIN")
            self.assertEqual(client.create_calls, 1)
            self.assertEqual(error["category"], "application_error")
            self.assertEqual(error["code"], "100")
            self.assertEqual(error["summary"], "permission_denied")
            self.assertEqual(error["field_names"], ["org_id"])
            self.assertLessEqual(len(first.reason), 512)
            self.assertNotIn("super-secret-token", persisted)
            self.assertNotIn("person@example.invalid", persisted)
            self.assertNotIn("Permission denied", persisted)

    def test_application_error_without_message_uses_safe_unknown_diagnostic(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            store = self._store(Path(tmp))
            episode = self._episode(store)
            client = FakeItopClient()
            client.create_response = {"code": 100}

            result = ensure_incident(
                client=client,
                store=store,
                episode=episode,
                cluster=_cluster(),
                analysis=_analysis(),
                config=self._config(apply=True),
            )

            error = store.audit_events(episode.episode_id)[-1]["error"]
            self.assertEqual(result.status, "UNCERTAIN")
            self.assertEqual(error, {
                "category": "application_error",
                "code": "100",
                "summary": "unclassified_application_error",
            })

    def test_itop_client_classifies_malformed_http_and_timeout_without_raw_data(self) -> None:
        client = ItopRestClient(base_url="http://itop.invalid", auth_token="secret-token", timeout=1)
        payload = {"operation": "core/get", "class": "Incident", "key": 1}

        with mock.patch(
            "swarm_agent.incident_adapter.urllib.request.urlopen",
            return_value=FakeHTTPResponse(b"not-json auth_token=leaked"),
        ):
            with self.assertRaises(ItopClientError) as malformed:
                client.call(payload)
        self.assertEqual(malformed.exception.diagnostic["category"], "malformed_response")
        self.assertEqual(malformed.exception.diagnostic["summary"], "invalid_json")
        self.assertNotIn("leaked", str(malformed.exception))

        with mock.patch(
            "swarm_agent.incident_adapter.urllib.request.urlopen",
            side_effect=TimeoutError("auth_token=leaked"),
        ):
            with self.assertRaises(ItopClientError) as timeout:
                client.call(payload)
        self.assertEqual(timeout.exception.diagnostic, {
            "category": "timeout",
            "summary": "request_outcome_unknown",
        })
        self.assertNotIn("leaked", str(timeout.exception))

        http_error = urllib.error.HTTPError(
            "http://itop.invalid/secret?auth_token=leaked",
            403,
            "token=leaked",
            None,
            None,
        )
        with mock.patch(
            "swarm_agent.incident_adapter.urllib.request.urlopen",
            side_effect=http_error,
        ):
            with self.assertRaises(ItopClientError) as rejected:
                client.call(payload)
        self.assertEqual(rejected.exception.diagnostic, {
            "category": "http_error",
            "http_status": 403,
            "summary": "http_request_rejected",
        })
        self.assertNotIn("leaked", str(rejected.exception))

    def test_timeout_after_create_is_reconciled_after_restart_without_second_create(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            store = self._store(root)
            episode = self._episode(store)
            client = FakeItopClient()
            client.create_exception_after_store = TimeoutError("lost response")

            first = ensure_incident(
                client=client,
                store=store,
                episode=episode,
                cluster=_cluster(),
                analysis=_analysis(),
                config=self._config(apply=True),
            )
            client.create_exception_after_store = None
            second = ensure_incident(
                client=client,
                store=self._store(root),
                episode=episode,
                cluster=_cluster(),
                analysis=_analysis(),
                config=self._config(apply=True),
            )

            self.assertEqual(first.status, "UNCERTAIN")
            self.assertEqual(second.status, "INCIDENT_CONFIRMED")
            self.assertEqual(client.create_calls, 1)

    def test_uncertain_create_survives_pending_diagnostics_and_empty_lookup(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            store = self._store(root)
            episode = self._episode(store)
            client = FakeItopClient()
            client.create_exception_after_store = TimeoutError("lost response")

            first = ensure_incident(
                client=client,
                store=store,
                episode=episode,
                cluster=_cluster(),
                analysis=_analysis(),
                config=self._config(apply=True),
            )

            client.create_exception_after_store = None
            client.lookup_responses = [TimeoutError("lookup timeout")]
            second = ensure_incident(
                client=client,
                store=self._store(root),
                episode=episode,
                cluster=_cluster(),
                analysis=_analysis(),
                config=self._config(apply=True),
            )

            client.lookup_responses = [{"code": 0, "objects": {}}]
            third = ensure_incident(
                client=client,
                store=self._store(root),
                episode=episode,
                cluster=_cluster(),
                analysis=_analysis(),
                config=self._config(apply=True),
            )

            missing_org = ensure_incident(
                client=client,
                store=self._store(root),
                episode=episode,
                cluster=_cluster(),
                analysis=_analysis(),
                config=IncidentAdapterConfig(org_id=None, apply=True),
            )
            missing_severity = ensure_incident(
                client=client,
                store=self._store(root),
                episode=episode,
                cluster=_cluster(),
                analysis=_analysis("unknown"),
                config=self._config(apply=True),
            )

            self.assertEqual(first.status, "UNCERTAIN")
            self.assertEqual(second.status, "UNCERTAIN")
            self.assertEqual(third.status, "UNCERTAIN")
            self.assertEqual(missing_org.status, "UNCERTAIN")
            self.assertEqual(missing_severity.status, "UNCERTAIN")
            self.assertEqual(client.create_calls, 1)

    def test_malformed_lookup_responses_are_pending_not_missing(self) -> None:
        malformed_responses = [
            {"code": 0},
            {"code": 0, "objects": None},
            {"code": 0, "message": "Found: 1", "objects": None},
            {"code": 0, "objects": []},
            {"code": 0, "objects": {"Incident::1": []}},
            {"code": 0, "objects": {"Incident::1": {"fields": {"title": "x"}}}},
        ]
        for response in malformed_responses:
            with self.subTest(response=response):
                with tempfile.TemporaryDirectory() as tmp:
                    store = self._store(Path(tmp))
                    episode = self._episode(store)
                    client = FakeItopClient()
                    client.lookup_responses = [response]

                    result = ensure_incident(
                        client=client,
                        store=store,
                        episode=episode,
                        cluster=_cluster(),
                        analysis=_analysis(),
                        config=self._config(apply=True),
                    )

                    self.assertEqual(result.status, "PENDING")
                    self.assertEqual(client.create_calls, 0)

    def test_partial_marker_match_blocks_create(self) -> None:
        for fields in (
            {
                "title": f"{episode_marker('placeholder')} title only",
                "description": "no marker here",
                "org_id": "1",
                "impact": "1",
                "urgency": "1",
            },
            {
                "title": "no marker here",
                "description": episode_marker("placeholder"),
                "org_id": "1",
                "impact": "1",
                "urgency": "1",
            },
        ):
            with self.subTest(fields=fields):
                with tempfile.TemporaryDirectory() as tmp:
                    store = self._store(Path(tmp))
                    episode = self._episode(store)
                    marker = episode_marker(episode.episode_id)
                    adjusted = dict(fields)
                    adjusted["title"] = adjusted["title"].replace(episode_marker("placeholder"), marker)
                    adjusted["description"] = adjusted["description"].replace(episode_marker("placeholder"), marker)
                    client = FakeItopClient()
                    client.incidents["Incident::1"] = adjusted

                    result = ensure_incident(
                        client=client,
                        store=store,
                        episode=episode,
                        cluster=_cluster(),
                        analysis=_analysis(),
                        config=self._config(apply=True),
                    )

                    self.assertEqual(result.status, "CONFLICT")
                    self.assertEqual(client.create_calls, 0)

    def test_post_create_reread_must_confirm_same_incident_ref(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            store = self._store(Path(tmp))
            episode = self._episode(store)
            marker = episode_marker(episode.episode_id)
            client = FakeItopClient()
            client.create_response = {"code": 0, "objects": {"Incident::123": {"fields": {"id": "123"}}}}
            client.lookup_responses = [
                {"code": 0, "objects": {}},
                {"code": 0, "objects": {"Incident::456": {"fields": {
                    "title": f"{marker} wrong reread",
                    "description": marker,
                    "org_id": "1",
                    "impact": "1",
                    "urgency": "1",
                }}}}
            ]

            result = ensure_incident(
                client=client,
                store=store,
                episode=episode,
                cluster=_cluster(),
                analysis=_analysis(),
                config=self._config(apply=True),
            )

            self.assertEqual(result.status, "UNCERTAIN")
            self.assertEqual(result.incident_ref, "Incident::123")
            self.assertEqual(client.create_calls, 1)

    def test_dry_run_and_unmapped_severity_make_zero_mutating_calls(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            store = self._store(Path(tmp))
            episode = self._episode(store)
            client = FakeItopClient()

            dry_run = ensure_incident(
                client=client,
                store=store,
                episode=episode,
                cluster=_cluster(),
                analysis=_analysis(),
                config=self._config(apply=False),
            )
            pending = ensure_incident(
                client=client,
                store=store,
                episode=episode,
                cluster=_cluster(),
                analysis=_analysis("unknown"),
                config=self._config(apply=True),
            )

            self.assertEqual(dry_run.status, "DRY_RUN")
            self.assertEqual(pending.status, "PENDING")
            self.assertEqual(client.create_calls, 0)

    def test_concurrent_invocations_create_single_incident(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            store = self._store(root)
            episode = self._episode(store)
            client = FakeItopClient()
            results: list[str] = []

            def worker() -> None:
                time.sleep(0.01)
                result = ensure_incident(
                    client=client,
                    store=self._store(root),
                    episode=episode,
                    cluster=_cluster(),
                    analysis=_analysis(),
                    config=self._config(apply=True),
                )
                results.append(result.status)

            threads = [threading.Thread(target=worker) for _ in range(6)]
            for thread in threads:
                thread.start()
            for thread in threads:
                thread.join()

            self.assertEqual(set(results), {"INCIDENT_CONFIRMED"})
            self.assertEqual(client.create_calls, 1)

    def test_concurrent_invocations_after_uncertain_do_not_create_again(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            store = self._store(root)
            episode = self._episode(store)
            client = FakeItopClient()
            client.create_exception_after_store = TimeoutError("lost response")
            first = ensure_incident(
                client=client,
                store=store,
                episode=episode,
                cluster=_cluster(),
                analysis=_analysis(),
                config=self._config(apply=True),
            )
            self.assertEqual(first.status, "UNCERTAIN")
            client.create_exception_after_store = None
            client.incidents.clear()
            results: list[str] = []

            def worker() -> None:
                result = ensure_incident(
                    client=client,
                    store=self._store(root),
                    episode=episode,
                    cluster=_cluster(),
                    analysis=_analysis(),
                    config=self._config(apply=True),
                )
                results.append(result.status)

            threads = [threading.Thread(target=worker) for _ in range(4)]
            for thread in threads:
                thread.start()
            for thread in threads:
                thread.join()

            self.assertEqual(results, ["UNCERTAIN"] * 4)
            self.assertEqual(client.create_calls, 1)

    def test_valid_but_truncated_jsonl_blocks_before_mutation(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            store = self._store(root)
            episode = self._episode(store)
            store.record_intent(episode.episode_id, "CREATE_INCIDENT", {"title": "x"})
            lines = (root / "ledger.jsonl").read_text(encoding="utf-8").splitlines()
            (root / "ledger.jsonl").write_text(lines[0] + "\n", encoding="utf-8")
            client = FakeItopClient()

            with self.assertRaises(IncidentLedgerError):
                ensure_incident(
                    client=client,
                    store=store,
                    episode=episode,
                    cluster=_cluster(),
                    analysis=_analysis(),
                    config=self._config(apply=True),
                )

            self.assertEqual(client.create_calls, 0)
            self.assertEqual(client.calls, [])

    def test_identical_outcome_truncation_blocks_before_itop_read(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            store = self._store(root)
            episode = self._episode(store)
            payload = {"reason": "same diagnostic", "marker": episode_marker(episode.episode_id)}
            store.record_outcome(episode.episode_id, "PENDING", payload)
            store.record_outcome(episode.episode_id, "PENDING", payload)
            lines = (root / "ledger.jsonl").read_text(encoding="utf-8").splitlines()
            (root / "ledger.jsonl").write_text("\n".join(lines[:-1]) + "\n", encoding="utf-8")
            client = FakeItopClient()

            with self.assertRaises(IncidentLedgerError):
                ensure_incident(
                    client=client,
                    store=store,
                    episode=episode,
                    cluster=_cluster(),
                    analysis=_analysis(),
                    config=self._config(apply=True),
                )

            self.assertEqual(client.calls, [])

    def test_jsonl_unreadable_is_not_valid_ledger(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            store = self._store(root)
            episode = self._episode(store)
            (root / "ledger.jsonl").write_text("{not-json\n", encoding="utf-8")

            with self.assertRaisesRegex(IncidentLedgerError, "JSONL unreadable/corrupt"):
                ensure_incident(
                    client=FakeItopClient(),
                    store=store,
                    episode=episode,
                    cluster=_cluster(),
                    analysis=_analysis(),
                    config=self._config(apply=True),
                )

    def test_links_no_ci_stays_pending_after_incident(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            store = self._store(Path(tmp))
            episode = self._episode(store)
            client = FakeItopClient()

            result = ensure_incident_and_links(
                client=client,
                store=store,
                episode=episode,
                cluster=_cluster(),
                analysis=_analysis(),
                config=self._config(apply=True),
                ci_refs=[],
            )

            self.assertEqual(result.status, "LINKS_PENDING")
            self.assertEqual(client.create_calls, 1)
            self.assertEqual(client.link_create_calls, 0)

    def test_unique_ci_creates_and_rereads_link_complete(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            store = self._store(Path(tmp))
            episode = self._episode(store)
            client = FakeItopClient()
            client.add_ci("MFHDockerService::93", name="monitoring_prometheus")

            result = ensure_incident_and_links(
                client=client,
                store=store,
                episode=episode,
                cluster=_cluster(),
                analysis=_analysis(),
                config=self._config(apply=True),
                ci_refs=[FunctionalCIRef.from_ref(
                    ref="MFHDockerService::93",
                    source="service_name",
                    name="monitoring_prometheus",
                )],
            )

            self.assertEqual(result.status, "COMPLETE")
            self.assertEqual(client.create_calls, 1)
            self.assertEqual(client.link_create_calls, 1)
            with store.locked():
                self.assertEqual(store.get_episode_locked(episode.episode_id).status, "COMPLETE")

    def test_itop_null_objects_found_zero_allows_missing_link_create(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            store = self._store(Path(tmp))
            episode = self._episode(store)
            client = FakeItopClient()
            client.add_ci("MFHDockerService::93", name="monitoring_prometheus")
            client.link_lookup_responses = [{"code": 0, "message": "Found: 0", "objects": None}]

            result = ensure_incident_and_links(
                client=client,
                store=store,
                episode=episode,
                cluster=_cluster(),
                analysis=_analysis(),
                config=self._config(apply=True),
                ci_refs=[FunctionalCIRef.from_ref(
                    ref="MFHDockerService::93",
                    source="service_name",
                    name="monitoring_prometheus",
                )],
            )

            self.assertEqual(result.status, "COMPLETE")
            self.assertEqual(client.link_create_calls, 1)

    def test_multiple_cis_all_links_required_for_complete(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            store = self._store(Path(tmp))
            episode = self._episode(store)
            client = FakeItopClient()
            client.add_ci("MFHDockerStack::74", name="Stack monitoring")
            client.add_ci("MFHDockerService::93", name="monitoring_prometheus")

            result = ensure_incident_and_links(
                client=client,
                store=store,
                episode=episode,
                cluster=_cluster(),
                analysis=_analysis(),
                config=self._config(apply=True),
                ci_refs=[
                    FunctionalCIRef.from_name(
                        ci_class="MFHDockerStack",
                        source="stack_name",
                        name="Stack monitoring",
                    ),
                    FunctionalCIRef.from_ref(
                        ref="MFHDockerService::93",
                        source="service_name",
                        name="monitoring_prometheus",
                    ),
                ],
            )

            self.assertEqual(result.status, "COMPLETE")
            self.assertEqual(client.link_create_calls, 2)
            self.assertEqual(len(client.links), 2)

    def test_ambiguous_wrong_org_and_missing_ci_do_not_create_links(self) -> None:
        cases = [
            (
                [
                    {"code": 0, "objects": {
                        "MFHDockerService::93": {"fields": {"id": "93", "name": "monitoring_prometheus", "org_id": "1"}},
                        "MFHDockerService::193": {"fields": {"id": "193", "name": "monitoring_prometheus", "org_id": "1"}},
                    }}
                ],
                "CI lookup returned multiple objects",
            ),
            ([], "CI org mismatch"),
            ([], "CI missing"),
        ]
        for index, (responses, reason) in enumerate(cases):
            with self.subTest(reason=reason):
                with tempfile.TemporaryDirectory() as tmp:
                    store = self._store(Path(tmp))
                    episode = self._episode(store)
                    client = FakeItopClient()
                    if index == 1:
                        client.add_ci("MFHDockerService::93", name="monitoring_prometheus", org_id="2")
                    if responses:
                        client.ci_lookup_responses = responses

                    result = ensure_incident_and_links(
                        client=client,
                        store=store,
                        episode=episode,
                        cluster=_cluster(),
                        analysis=_analysis(),
                        config=self._config(apply=True),
                        ci_refs=[FunctionalCIRef.from_ref(
                            ref="MFHDockerService::93",
                            source="service_name",
                            name="monitoring_prometheus",
                        )],
                    )

                    self.assertEqual(result.status, "LINKS_PENDING")
                    self.assertIn(reason, result.link_results[0]["reason"])
                    self.assertEqual(client.link_create_calls, 0)

    def test_existing_link_confirms_without_create(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            store = self._store(Path(tmp))
            episode = self._episode(store)
            marker = episode_marker(episode.episode_id)
            client = FakeItopClient()
            incident_ref = client.add_incident(marker)
            client.add_ci("MFHDockerService::93", name="monitoring_prometheus")
            link_ref = client.add_link(incident_ref, "MFHDockerService::93")

            result = ensure_incident_and_links(
                client=client,
                store=store,
                episode=episode,
                cluster=_cluster(),
                analysis=_analysis(),
                config=self._config(apply=True),
                ci_refs=[FunctionalCIRef.from_ref(
                    ref="MFHDockerService::93",
                    source="service_name",
                    name="monitoring_prometheus",
                )],
            )

            self.assertEqual(result.status, "COMPLETE")
            self.assertEqual(result.link_results[0]["link_ref"], link_ref)
            self.assertEqual(client.create_calls, 0)
            self.assertEqual(client.link_create_calls, 0)

    def test_dry_run_existing_incident_missing_link_reports_pending_without_create(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            store = self._store(Path(tmp))
            episode = self._episode(store)
            marker = episode_marker(episode.episode_id)
            client = FakeItopClient()
            incident_ref = client.add_incident(marker)
            client.add_ci("MFHDockerService::93", name="monitoring_prometheus")

            result = ensure_incident_and_links(
                client=client,
                store=store,
                episode=episode,
                cluster=_cluster(),
                analysis=_analysis(),
                config=self._config(apply=False),
                ci_refs=[FunctionalCIRef.from_ref(
                    ref="MFHDockerService::93",
                    source="service_name",
                    name="monitoring_prometheus",
                )],
            )

            self.assertEqual(result.status, "LINKS_PENDING")
            self.assertEqual(result.incident_ref, incident_ref)
            self.assertEqual(result.reason, "0 confirmed, 1 pending")
            self.assertEqual(result.link_results[0]["status"], "PENDING")
            self.assertIn("apply disabled", result.link_results[0]["reason"])
            self.assertEqual(client.create_calls, 0)
            self.assertEqual(client.link_create_calls, 0)

    def test_dry_run_existing_incident_existing_link_can_confirm_without_create(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            store = self._store(Path(tmp))
            episode = self._episode(store)
            marker = episode_marker(episode.episode_id)
            client = FakeItopClient()
            incident_ref = client.add_incident(marker)
            client.add_ci("MFHDockerService::93", name="monitoring_prometheus")
            link_ref = client.add_link(incident_ref, "MFHDockerService::93")

            result = ensure_incident_and_links(
                client=client,
                store=store,
                episode=episode,
                cluster=_cluster(),
                analysis=_analysis(),
                config=self._config(apply=False),
                ci_refs=[FunctionalCIRef.from_ref(
                    ref="MFHDockerService::93",
                    source="service_name",
                    name="monitoring_prometheus",
                )],
            )

            self.assertEqual(result.status, "COMPLETE")
            self.assertEqual(result.link_results[0]["link_ref"], link_ref)
            self.assertEqual(client.create_calls, 0)
            self.assertEqual(client.link_create_calls, 0)

    def test_ci_ref_with_wrong_live_name_conflicts_without_link_create(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            store = self._store(Path(tmp))
            episode = self._episode(store)
            client = FakeItopClient()
            client.add_ci("MFHDockerService::93", name="renamed_service")

            result = ensure_incident_and_links(
                client=client,
                store=store,
                episode=episode,
                cluster=_cluster(),
                analysis=_analysis(),
                config=self._config(apply=True),
                ci_refs=[FunctionalCIRef.from_ref(
                    ref="MFHDockerService::93",
                    source="service_name",
                    name="monitoring_prometheus",
                )],
            )

            self.assertEqual(result.status, "LINKS_PENDING")
            self.assertEqual(result.link_results[0]["status"], "CONFLICT")
            self.assertEqual(result.link_results[0]["reason"], "CI name mismatch")
            self.assertEqual(client.create_calls, 1)
            self.assertEqual(client.link_create_calls, 0)

    def test_duplicate_link_and_incomplete_link_lookup_block_create(self) -> None:
        cases = [
            {"code": 0, "objects": {
                "lnkFunctionalCIToTicket::100": {"fields": {"id": "100", "ticket_id": "1", "functionalci_id": "93"}},
                "lnkFunctionalCIToTicket::101": {"fields": {"id": "101", "ticket_id": "1", "functionalci_id": "93"}},
            }},
            {"code": 0},
            {"code": 0, "objects": None},
            {"code": 0, "message": "Found: 1", "objects": None},
        ]
        for response in cases:
            with self.subTest(response=response):
                with tempfile.TemporaryDirectory() as tmp:
                    store = self._store(Path(tmp))
                    episode = self._episode(store)
                    client = FakeItopClient()
                    client.add_ci("MFHDockerService::93", name="monitoring_prometheus")
                    client.link_lookup_responses = [response]

                    result = ensure_incident_and_links(
                        client=client,
                        store=store,
                        episode=episode,
                        cluster=_cluster(),
                        analysis=_analysis(),
                        config=self._config(apply=True),
                        ci_refs=[FunctionalCIRef.from_ref(
                            ref="MFHDockerService::93",
                            source="service_name",
                            name="monitoring_prometheus",
                        )],
                    )

                    self.assertEqual(result.status, "LINKS_PENDING")
                    self.assertEqual(client.link_create_calls, 0)

    def test_link_lookup_timeout_and_timeout_after_create_do_not_retry_blindly(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            store = self._store(Path(tmp))
            episode = self._episode(store)
            client = FakeItopClient()
            client.add_ci("MFHDockerService::93", name="monitoring_prometheus")
            client.link_lookup_responses = [TimeoutError("lookup timeout")]

            result = ensure_incident_and_links(
                client=client,
                store=store,
                episode=episode,
                cluster=_cluster(),
                analysis=_analysis(),
                config=self._config(apply=True),
                ci_refs=[FunctionalCIRef.from_ref(
                    ref="MFHDockerService::93",
                    source="service_name",
                    name="monitoring_prometheus",
                )],
            )

            self.assertEqual(result.status, "LINKS_PENDING")
            self.assertEqual(client.link_create_calls, 0)

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            store = self._store(root)
            episode = self._episode(store)
            client = FakeItopClient()
            client.add_ci("MFHDockerService::93", name="monitoring_prometheus")
            client.link_create_exception_after_store = TimeoutError("lost link response")

            first = ensure_incident_and_links(
                client=client,
                store=store,
                episode=episode,
                cluster=_cluster(),
                analysis=_analysis(),
                config=self._config(apply=True),
                ci_refs=[FunctionalCIRef.from_ref(
                    ref="MFHDockerService::93",
                    source="service_name",
                    name="monitoring_prometheus",
                )],
            )
            client.links.clear()
            client.link_create_exception_after_store = None
            second = ensure_incident_and_links(
                client=client,
                store=self._store(root),
                episode=episode,
                cluster=_cluster(),
                analysis=_analysis(),
                config=self._config(apply=True),
                ci_refs=[FunctionalCIRef.from_ref(
                    ref="MFHDockerService::93",
                    source="service_name",
                    name="monitoring_prometheus",
                )],
            )

            self.assertEqual(first.status, "LINKS_PENDING")
            self.assertEqual(second.status, "LINKS_PENDING")
            self.assertEqual(first.mutating_calls, 2)
            self.assertEqual(first.link_results[0]["error"]["category"], "timeout")
            self.assertEqual(first.link_results[0]["error"]["summary"], "request_outcome_unknown")
            self.assertEqual(client.link_create_calls, 1)

    def test_link_application_error_is_sanitized_and_never_recreated(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            store = self._store(root)
            episode = self._episode(store)
            client = FakeItopClient()
            client.add_ci("MFHDockerService::93", name="monitoring_prometheus")
            client.link_create_response = {
                "code": 100,
                "message": "Invalid functionalci_id token=link-secret person@example.invalid",
            }
            ci_refs = [FunctionalCIRef.from_ref(
                ref="MFHDockerService::93",
                source="service_name",
                name="monitoring_prometheus",
            )]

            first = ensure_incident_and_links(
                client=client,
                store=store,
                episode=episode,
                cluster=_cluster(),
                analysis=_analysis(),
                config=self._config(apply=True),
                ci_refs=ci_refs,
            )
            second = ensure_incident_and_links(
                client=client,
                store=self._store(root),
                episode=episode,
                cluster=_cluster(),
                analysis=_analysis(),
                config=self._config(apply=True),
                ci_refs=ci_refs,
            )

            events = store.audit_events(episode.episode_id)
            persisted = json.dumps(events, sort_keys=True)
            link_error = first.link_results[0]["error"]
            self.assertEqual(first.status, "LINKS_PENDING")
            self.assertEqual(second.status, "LINKS_PENDING")
            self.assertEqual(first.mutating_calls, 2)
            self.assertEqual(client.create_calls, 1)
            self.assertEqual(client.link_create_calls, 1)
            self.assertEqual(link_error["category"], "application_error")
            self.assertEqual(link_error["summary"], "invalid_field_value")
            self.assertEqual(link_error["field_names"], ["functionalci_id"])
            self.assertNotIn("link-secret", persisted)
            self.assertNotIn("person@example.invalid", persisted)

    def test_link_timeout_after_create_reconciles_after_restart_when_link_visible(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            store = self._store(root)
            episode = self._episode(store)
            client = FakeItopClient()
            client.add_ci("MFHDockerService::93", name="monitoring_prometheus")
            client.link_create_exception_after_store = TimeoutError("lost link response")

            first = ensure_incident_and_links(
                client=client,
                store=store,
                episode=episode,
                cluster=_cluster(),
                analysis=_analysis(),
                config=self._config(apply=True),
                ci_refs=[FunctionalCIRef.from_ref(
                    ref="MFHDockerService::93",
                    source="service_name",
                    name="monitoring_prometheus",
                )],
            )
            client.link_create_exception_after_store = None
            second = ensure_incident_and_links(
                client=client,
                store=self._store(root),
                episode=episode,
                cluster=_cluster(),
                analysis=_analysis(),
                config=self._config(apply=True),
                ci_refs=[FunctionalCIRef.from_ref(
                    ref="MFHDockerService::93",
                    source="service_name",
                    name="monitoring_prometheus",
                )],
            )

            self.assertEqual(first.status, "LINKS_PENDING")
            self.assertEqual(second.status, "COMPLETE")
            self.assertEqual(client.link_create_calls, 1)

    def test_link_intent_without_outcome_blocks_create_after_restart(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            store = self._store(root)
            episode = self._episode(store)
            marker = episode_marker(episode.episode_id)
            client = FakeItopClient()
            incident_ref = client.add_incident(marker)
            client.add_ci("MFHDockerService::93", name="monitoring_prometheus")
            store.record_intent(
                episode.episode_id,
                "CREATE_CI_LINK",
                {
                    "incident_ref": incident_ref,
                    "ci_ref": "MFHDockerService::93",
                    "link_key": f"{incident_ref}->MFHDockerService::93",
                },
            )

            result = ensure_incident_and_links(
                client=client,
                store=self._store(root),
                episode=episode,
                cluster=_cluster(),
                analysis=_analysis(),
                config=self._config(apply=True),
                ci_refs=[FunctionalCIRef.from_ref(
                    ref="MFHDockerService::93",
                    source="service_name",
                    name="monitoring_prometheus",
                )],
            )

            self.assertEqual(result.status, "LINKS_PENDING")
            self.assertEqual(client.link_create_calls, 0)

    def test_stale_uncertain_link_key_keeps_links_pending(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            store = self._store(root)
            episode = self._episode(store)
            marker = episode_marker(episode.episode_id)
            client = FakeItopClient()
            incident_ref = client.add_incident(marker)
            client.add_ci("MFHDockerService::93", name="monitoring_prometheus")
            store.record_outcome(
                episode.episode_id,
                "LINKS_PENDING",
                {
                    "incident_ref": incident_ref,
                    "link_create_maybe_sent": [
                        f"{incident_ref}->MFHDockerService::999",
                    ],
                },
            )

            result = ensure_incident_and_links(
                client=client,
                store=self._store(root),
                episode=episode,
                cluster=_cluster(),
                analysis=_analysis(),
                config=self._config(apply=True),
                ci_refs=[FunctionalCIRef.from_ref(
                    ref="MFHDockerService::93",
                    source="service_name",
                    name="monitoring_prometheus",
                )],
            )

            self.assertEqual(result.status, "LINKS_PENDING")
            self.assertIn("MFHDockerService::999", result.link_results[-1]["link_key"])

    def test_concurrent_link_apply_creates_single_link(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            store = self._store(root)
            episode = self._episode(store)
            client = FakeItopClient()
            client.add_ci("MFHDockerService::93", name="monitoring_prometheus")
            results: list[str] = []

            def worker() -> None:
                result = ensure_incident_and_links(
                    client=client,
                    store=self._store(root),
                    episode=episode,
                    cluster=_cluster(),
                    analysis=_analysis(),
                    config=self._config(apply=True),
                    ci_refs=[FunctionalCIRef.from_ref(
                        ref="MFHDockerService::93",
                        source="service_name",
                        name="monitoring_prometheus",
                    )],
                )
                results.append(result.status)

            threads = [threading.Thread(target=worker) for _ in range(5)]
            for thread in threads:
                thread.start()
            for thread in threads:
                thread.join()

            self.assertEqual(set(results), {"COMPLETE"})
            self.assertEqual(client.create_calls, 1)
            self.assertEqual(client.link_create_calls, 1)

    def test_partial_links_keep_links_pending_until_all_verified(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            store = self._store(Path(tmp))
            episode = self._episode(store)
            client = FakeItopClient()
            client.add_ci("MFHDockerStack::74", name="Stack monitoring")
            client.add_ci("MFHDockerService::93", name="monitoring_prometheus", org_id="2")

            result = ensure_incident_and_links(
                client=client,
                store=store,
                episode=episode,
                cluster=_cluster(),
                analysis=_analysis(),
                config=self._config(apply=True),
                ci_refs=[
                    FunctionalCIRef.from_name(
                        ci_class="MFHDockerStack",
                        source="stack_name",
                        name="Stack monitoring",
                    ),
                    FunctionalCIRef.from_ref(
                        ref="MFHDockerService::93",
                        source="service_name",
                        name="monitoring_prometheus",
                    ),
                ],
            )

            self.assertEqual(result.status, "LINKS_PENDING")
            self.assertEqual(client.link_create_calls, 1)
            self.assertEqual(
                [item["status"] for item in result.link_results],
                ["CONFIRMED", "CONFLICT"],
            )

    def test_ledger_corruption_blocks_link_path_before_itop_calls(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            store = self._store(root)
            episode = self._episode(store)
            (root / "ledger.jsonl").write_text("{not-json\n", encoding="utf-8")
            client = FakeItopClient()

            with self.assertRaises(IncidentLedgerError):
                ensure_incident_and_links(
                    client=client,
                    store=store,
                    episode=episode,
                    cluster=_cluster(),
                    analysis=_analysis(),
                    config=self._config(apply=True),
                    ci_refs=[FunctionalCIRef.from_ref(
                        ref="MFHDockerService::93",
                        source="service_name",
                        name="monitoring_prometheus",
                    )],
                )

            self.assertEqual(client.calls, [])


if __name__ == "__main__":
    unittest.main()
