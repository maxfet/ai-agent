from __future__ import annotations

import os
import json
import sys
import tempfile
import unittest
import uuid
from datetime import datetime, timedelta, timezone
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, os.path.join(os.path.dirname(__file__)))

from swarm_agent.incident_adapter import (  # noqa: E402
    IncidentAdapterConfig,
    ensure_incident_and_links,
    episode_marker,
)
from swarm_agent.incident_ledger import IncidentEpisodeStore, IncidentLedgerError  # noqa: E402
from swarm_agent.incident_link_recovery import (  # noqa: E402
    AUTHORIZATION_STATEMENT,
    build_link_recovery_plan,
    execute_link_recovery,
    validate_link_recovery_approval,
)
from swarm_agent.sift import ingest  # noqa: E402

from test_incident_adapter import FakeItopClient, _analysis  # noqa: E402


REVISION = "5" * 40
DIGEST = f"maxfet/swarm-ai-agent@sha256:{'6' * 64}"
RESOLVED_REFS = ["MFHDockerService::82", "MFHDockerStack::74"]


def _cluster():  # type: ignore[no-untyped-def]
    return ingest([
        {
            "origin_host": "ubntraspberrypi2",
            "noise_class": "investigate",
            "source_type": "docker",
            "stack_name": "homeassistant",
            "service_name": "homeassistant_homeassistant",
            "message": "Home Assistant dependency degraded",
            "source_ts_ns": "1792400400000000000",
        }
    ])[0]


class IncidentLinkRecoveryTests(unittest.TestCase):
    def _store(self, root: Path) -> IncidentEpisodeStore:
        return IncidentEpisodeStore(
            state_path=root / "state.json",
            ledger_path=root / "ledger.jsonl",
            lock_path=root / "ledger.lock",
        )

    def _pending(self, root: Path) -> tuple[IncidentEpisodeStore, FakeItopClient, str]:
        store = self._store(root)
        episode = store.get_or_create_episode(_cluster(), _analysis(), trigger="replay")
        client = FakeItopClient()
        client.add_ci("MFHDockerStack::74", name="Stack homeassistant")
        client.add_ci("MFHDockerService::82", name="homeassistant_homeassistant")
        client.link_create_response = {
            "code": 100,
            "message": "Error: ticket_id: Invalid object Ticket::1",
        }
        result = ensure_incident_and_links(
            client=client,
            store=store,
            episode=episode,
            cluster=_cluster(),
            analysis=_analysis(),
            config=IncidentAdapterConfig(org_id="1", apply=True),
        )
        self.assertEqual(result.status, "LINKS_PENDING")
        self.assertEqual(result.incident_ref, "Incident::1")
        client.link_create_response = None
        return store, client, episode.episode_id

    def _plan(
        self,
        store: IncidentEpisodeStore,
        client: FakeItopClient,
        episode_id: str,
    ) -> dict:
        return build_link_recovery_plan(
            store=store,
            client=client,
            episode_id=episode_id,
            org_id="1",
            code_revision=REVISION,
            image_digest=DIGEST,
            resolved_ci_refs=RESOLVED_REFS,
        )

    def _approval(self, plan: dict) -> dict:
        return {
            "schema_version": 1,
            "decision_id": str(uuid.uuid4()),
            "episode_id": plan["episode_id"],
            "incident_ref": plan["incident_ref"],
            "marker": plan["marker"],
            "org_id": plan["org_id"],
            "expected_audit_seq": plan["expected_audit_seq"],
            "expected_audit_hash": plan["expected_audit_hash"],
            "payload_fingerprint": plan["payload_fingerprint"],
            "mapping_fingerprint": plan["mapping_fingerprint"],
            "resolved_ci_refs": plan["resolved_ci_refs"],
            "missing_link_keys": plan["missing_link_keys"],
            "original_intent_hashes": plan["original_intent_hashes"],
            "link_observations": plan["link_observations"],
            "incident_link_refs": plan["incident_link_refs"],
            "code_revision": plan["code_revision"],
            "image_digest": plan["image_digest"],
            "reviewer": "human-reviewer",
            "evidence_refs": ["reader:incident", "reader:links", "runtime:pins"],
            "authorize_missing_link_creates": True,
            "authorization_statement": AUTHORIZATION_STATEMENT,
            "expires_at": (datetime.now(timezone.utc) + timedelta(hours=1)).isoformat(),
        }

    def _execute(
        self,
        store: IncidentEpisodeStore,
        client: FakeItopClient,
        plan: dict,
    ):
        authorization = validate_link_recovery_approval(self._approval(plan), plan=plan)
        return execute_link_recovery(
            store=store,
            client=client,
            authorization=authorization,
        )

    def _incident_response(
        self,
        client: FakeItopClient,
        ref: str = "Incident::1",
    ) -> dict:
        return {
            "code": 0,
            "objects": {
                ref: {
                    "fields": {
                        "id": ref.rsplit("::", 1)[-1],
                        **client.incidents[ref],
                    }
                }
            },
        }

    def test_preview_is_read_only_and_pins_both_missing_links(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            store, client, episode_id = self._pending(root)
            before = ((root / "state.json").read_bytes(), (root / "ledger.jsonl").read_bytes())
            creates = client.link_create_calls

            plan = self._plan(store, client, episode_id)

            self.assertTrue(plan["ready_for_human_link_recovery"], plan["blockers"])
            self.assertEqual(len(plan["missing_link_keys"]), 2)
            self.assertEqual(plan["incident_link_refs"], [])
            self.assertEqual(plan["mutating_calls"], 0)
            self.assertEqual(client.link_create_calls, creates)
            self.assertEqual(before, ((root / "state.json").read_bytes(), (root / "ledger.jsonl").read_bytes()))

    def test_duplicate_incident_during_preview_blocks_without_ledger_writes(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            store, client, episode_id = self._pending(root)
            marker = episode_marker(episode_id)
            client.add_incident(marker)
            before = ((root / "state.json").read_bytes(), (root / "ledger.jsonl").read_bytes())
            incident_creates = client.create_calls
            link_creates = client.link_create_calls

            plan = self._plan(store, client, episode_id)

            self.assertFalse(plan["ready_for_human_link_recovery"])
            self.assertTrue(any("multiple incidents" in item for item in plan["blockers"]))
            self.assertEqual(client.create_calls, incident_creates)
            self.assertEqual(client.link_create_calls, link_creates)
            self.assertEqual(before, ((root / "state.json").read_bytes(), (root / "ledger.jsonl").read_bytes()))

    def test_duplicate_incident_after_preview_blocks_before_consumption_or_intent(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            store, client, episode_id = self._pending(root)
            plan = self._plan(store, client, episode_id)
            authorization = validate_link_recovery_approval(self._approval(plan), plan=plan)
            client.add_incident(plan["marker"])
            before = ((root / "state.json").read_bytes(), (root / "ledger.jsonl").read_bytes())
            incident_creates = client.create_calls
            link_creates = client.link_create_calls

            result = execute_link_recovery(
                store=store,
                client=client,
                authorization=authorization,
            )

            self.assertEqual(result.status, "CONFLICT")
            self.assertIn("multiple incidents", result.reason)
            self.assertEqual(client.create_calls, incident_creates)
            self.assertEqual(client.link_create_calls, link_creates)
            self.assertEqual(before, ((root / "state.json").read_bytes(), (root / "ledger.jsonl").read_bytes()))
            self.assertEqual(store.link_recovery_snapshot(episode_id)["consumed_link_keys"], [])

    def test_marker_lookup_failure_ambiguity_or_different_ref_blocks_without_writes(self) -> None:
        marker_responses = {
            "failed": {"code": 100, "message": "lookup failed", "objects": None},
            "ambiguous": {"code": 0},
            "different": None,
        }
        for scenario, marker_response in marker_responses.items():
            with self.subTest(scenario=scenario), tempfile.TemporaryDirectory() as tmp:
                root = Path(tmp)
                store, client, episode_id = self._pending(root)
                plan = self._plan(store, client, episode_id)
                authorization = validate_link_recovery_approval(self._approval(plan), plan=plan)
                direct = self._incident_response(client)
                if scenario == "different":
                    client.incidents["Incident::2"] = dict(client.incidents["Incident::1"])
                    marker_response = self._incident_response(client, "Incident::2")
                client.lookup_responses = [direct, marker_response]  # type: ignore[list-item]
                before = ((root / "state.json").read_bytes(), (root / "ledger.jsonl").read_bytes())
                incident_creates = client.create_calls
                link_creates = client.link_create_calls

                result = execute_link_recovery(
                    store=store,
                    client=client,
                    authorization=authorization,
                )

                self.assertEqual(result.status, "CONFLICT")
                self.assertEqual(client.create_calls, incident_creates)
                self.assertEqual(client.link_create_calls, link_creates)
                self.assertEqual(before, ((root / "state.json").read_bytes(), (root / "ledger.jsonl").read_bytes()))
                self.assertEqual(store.link_recovery_snapshot(episode_id)["consumed_link_keys"], [])

    def test_recovery_uses_concrete_oql_external_keys_and_completes(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            store, client, episode_id = self._pending(Path(tmp))
            creates = client.link_create_calls
            incident_creates = client.create_calls

            result = self._execute(store, client, self._plan(store, client, episode_id))

            self.assertEqual(result.status, "COMPLETE")
            self.assertEqual(result.mutating_calls, 2)
            self.assertEqual(client.link_create_calls - creates, 2)
            self.assertEqual(client.create_calls, incident_creates)
            payloads = [
                call["fields"]
                for call in client.calls
                if call.get("operation") == "core/create"
                and call.get("class") == "lnkFunctionalCIToTicket"
            ][-2:]
            self.assertEqual({item["ticket_id"] for item in payloads}, {"SELECT Incident WHERE id = 1"})
            self.assertEqual(
                {item["functionalci_id"] for item in payloads},
                {
                    "SELECT MFHDockerStack WHERE id = 74",
                    "SELECT MFHDockerService WHERE id = 82",
                },
            )
            snapshot = store.link_recovery_snapshot(episode_id)
            self.assertEqual(snapshot["status"], "COMPLETE")
            self.assertEqual(snapshot["link_create_maybe_sent"], [])
            self.assertEqual(snapshot["pending_link_create_intent"], [])

    def test_fake_reproduces_abstract_external_key_numeric_rejection(self) -> None:
        client = FakeItopClient()
        with self.assertRaisesRegex(ValueError, "concrete.*OQL"):
            client.call({
                "operation": "core/create",
                "class": "lnkFunctionalCIToTicket",
                "fields": {"ticket_id": "1", "functionalci_id": "74"},
            })

    def test_existing_link_is_reconciled_without_recreate(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            store, client, episode_id = self._pending(Path(tmp))
            client.add_link("Incident::1", "MFHDockerStack::74")
            creates = client.link_create_calls
            plan = self._plan(store, client, episode_id)
            self.assertTrue(plan["ready_for_human_link_recovery"], plan["blockers"])
            self.assertEqual(len(plan["missing_link_keys"]), 1)

            result = self._execute(store, client, plan)

            self.assertEqual(result.status, "COMPLETE")
            self.assertEqual(client.link_create_calls - creates, 1)

    def test_ordinary_replay_remains_blocked_by_uncertain_link_intents(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            store, client, episode_id = self._pending(Path(tmp))
            episode = store.get_episode(episode_id)
            incident_creates = client.create_calls
            link_creates = client.link_create_calls

            result = ensure_incident_and_links(
                client=client,
                store=store,
                episode=episode,
                cluster=_cluster(),
                analysis=_analysis(),
                config=IncidentAdapterConfig(org_id="1", apply=True),
            )

            self.assertEqual(result.status, "LINKS_PENDING")
            self.assertEqual(client.create_calls, incident_creates)
            self.assertEqual(client.link_create_calls, link_creates)
            self.assertTrue(all("Human reconciliation" in item["reason"] for item in result.link_results))

    def test_duplicate_or_unexpected_link_blocks_without_create(self) -> None:
        for mutation in ("duplicate", "unexpected"):
            with self.subTest(mutation=mutation), tempfile.TemporaryDirectory() as tmp:
                store, client, episode_id = self._pending(Path(tmp))
                client.add_link("Incident::1", "MFHDockerStack::74")
                if mutation == "duplicate":
                    client.add_link("Incident::1", "MFHDockerStack::74")
                else:
                    client.add_link("Incident::1", "MFHDockerService::999")
                creates = client.link_create_calls

                plan = self._plan(store, client, episode_id)

                self.assertFalse(plan["ready_for_human_link_recovery"])
                self.assertTrue(any(mutation in item.lower() for item in plan["blockers"]))
                self.assertEqual(client.link_create_calls, creates)

    def test_incident_visibility_marker_org_or_ci_drift_blocks_without_create(self) -> None:
        for mutation in ("missing", "invisible", "incompatible", "marker", "org", "ci"):
            with self.subTest(mutation=mutation), tempfile.TemporaryDirectory() as tmp:
                store, client, episode_id = self._pending(Path(tmp))
                plan = self._plan(store, client, episode_id)
                if mutation == "missing":
                    client.incidents.clear()
                elif mutation == "invisible":
                    client.lookup_responses.append({
                        "code": 0,
                        "message": "Found: 0",
                        "objects": None,
                    })
                elif mutation == "incompatible":
                    client.lookup_responses.append({
                        "code": 0,
                        "objects": {
                            "Problem::1": {
                                "fields": {"id": "1", **client.incidents["Incident::1"]}
                            }
                        },
                    })
                elif mutation == "marker":
                    client.incidents["Incident::1"]["title"] = "different marker"
                elif mutation == "org":
                    client.incidents["Incident::1"]["org_id"] = "2"
                else:
                    client.cis["MFHDockerStack::74"]["name"] = "renamed"
                creates = client.link_create_calls

                result = self._execute(store, client, plan)

                self.assertEqual(result.status, "CONFLICT")
                self.assertEqual(client.link_create_calls, creates)

    def test_stale_expired_or_malformed_approval_is_denied(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            store, client, episode_id = self._pending(Path(tmp))
            plan = self._plan(store, client, episode_id)
            approval = self._approval(plan)
            approval["expires_at"] = (datetime.now(timezone.utc) - timedelta(seconds=1)).isoformat()
            with self.assertRaisesRegex(IncidentLedgerError, "expired"):
                validate_link_recovery_approval(approval, plan=plan)
            malformed = self._approval(plan)
            malformed["original_intent_hashes"] = []
            with self.assertRaisesRegex(IncidentLedgerError, "does not match preview"):
                validate_link_recovery_approval(malformed, plan=plan)
            store.record_outcome(episode_id, "LINKS_PENDING", {"reason": "new evidence"})
            with self.assertRaisesRegex(IncidentLedgerError, "stale"):
                execute_link_recovery(
                    store=store,
                    client=client,
                    authorization=validate_link_recovery_approval(self._approval(plan), plan=plan),
                )

    def test_timeout_stops_and_consumed_decision_cannot_be_reused(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            store, client, episode_id = self._pending(Path(tmp))
            plan = self._plan(store, client, episode_id)
            authorization = validate_link_recovery_approval(self._approval(plan), plan=plan)
            creates = client.link_create_calls
            client.link_create_exception_after_store = TimeoutError("lost response")

            result = execute_link_recovery(
                store=store,
                client=client,
                authorization=authorization,
            )

            self.assertEqual(result.status, "LINKS_PENDING")
            self.assertEqual(result.mutating_calls, 1)
            self.assertEqual(client.link_create_calls - creates, 1)
            snapshot = store.link_recovery_snapshot(episode_id)
            self.assertEqual(len(snapshot["consumed_link_keys"]), 2)
            records = [
                json.loads(line)
                for line in (Path(tmp) / "ledger.jsonl").read_text().splitlines()
            ]
            recovery_events = [
                record["event"]
                for record in records
                if record.get("event") in {
                    "LINK_RECOVERY_AUTHORIZATION_CONSUMED",
                    "WRITE_INTENT",
                }
                and (
                    record.get("event") != "WRITE_INTENT"
                    or record.get("attempt", {}).get("recovery_decision_id")
                    == authorization.decision_id
                )
            ]
            self.assertEqual(
                recovery_events,
                [
                    "LINK_RECOVERY_AUTHORIZATION_CONSUMED",
                    "WRITE_INTENT",
                    "LINK_RECOVERY_AUTHORIZATION_CONSUMED",
                    "WRITE_INTENT",
                ],
            )
            with self.assertRaisesRegex(IncidentLedgerError, "stale|consumed"):
                execute_link_recovery(
                    store=store,
                    client=client,
                    authorization=authorization,
                )

    def test_expiry_after_live_lookups_causes_zero_new_intents_and_creates(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            store, client, episode_id = self._pending(root)
            plan = self._plan(store, client, episode_id)
            authorization = validate_link_recovery_approval(self._approval(plan), plan=plan)
            before = store.link_recovery_snapshot(episode_id)
            creates = client.link_create_calls

            with patch(
                "swarm_agent.incident_link_recovery._utc_now",
                return_value=datetime.fromisoformat(authorization.expires_at) + timedelta(seconds=1),
            ):
                result = execute_link_recovery(
                    store=store,
                    client=client,
                    authorization=authorization,
                )

            self.assertEqual(result.status, "CONFLICT")
            self.assertIn("expired during lookups", result.reason)
            self.assertEqual(client.link_create_calls, creates)
            self.assertEqual(store.link_recovery_snapshot(episode_id), before)


if __name__ == "__main__":
    unittest.main()
