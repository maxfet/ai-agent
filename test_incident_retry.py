from __future__ import annotations

import os
import sys
import tempfile
import threading
import unittest
import uuid
from contextlib import redirect_stdout
from dataclasses import replace
from datetime import datetime, timedelta, timezone
from io import StringIO
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, os.path.join(os.path.dirname(__file__)))

from swarm_agent.incident_adapter import IncidentAdapterConfig, _build_fields, episode_marker
from swarm_agent.incident_ledger import IncidentEpisodeStore, IncidentLedgerError
from swarm_agent.incident_retry import (
    RISK_ACCEPTANCE_STATEMENT,
    build_retry_plan,
    execute_exceptional_retry,
    validate_retry_approval,
)
from swarm_agent import incident_adapter, incident_retry

from test_incident_adapter import FakeItopClient, _analysis, _cluster


REVISION = "1" * 40
DIGEST = f"maxfet/swarm-ai-agent@sha256:{'2' * 64}"
RESOLVED_REFS = ["MFHDockerService::93", "MFHDockerStack::74"]


class IncidentRetryTests(unittest.TestCase):
    def _store(self, root: Path, cls=IncidentEpisodeStore):  # type: ignore[no-untyped-def]
        return cls(
            state_path=root / "state.json",
            ledger_path=root / "ledger.jsonl",
            lock_path=root / "ledger.lock",
        )

    def _reviewed(self, root: Path) -> tuple[IncidentEpisodeStore, str, dict]:
        store = self._store(root)
        episode = store.get_or_create_episode(_cluster(), _analysis(), trigger="replay")
        fields = _build_fields(
            episode_marker(episode.episode_id),
            episode,
            _cluster(),
            _analysis(),
            IncidentAdapterConfig(org_id="1", apply=False),
        )
        self.assertIsInstance(fields, dict)
        store.record_intent(episode.episode_id, "CREATE_INCIDENT", fields)  # type: ignore[arg-type]
        store.record_outcome(
            episode.episode_id,
            "UNCERTAIN",
            {"reason": "lost response", "incident_create_maybe_sent": True},
        )
        snapshot = store.recovery_snapshot(episode.episode_id)
        review_id = str(uuid.uuid4())
        store.record_recovery_review(
            episode.episode_id,
            expected_audit_seq=snapshot["last_audit_seq"],
            expected_audit_hash=snapshot["last_audit_hash"],
            decision_id=review_id,
            conclusion="absence_not_proven",
            reviewer="human-reviewer",
            evidence_refs=["writer:empty", "reader:empty", "admin:empty"],
        )
        plan = build_retry_plan(
            store=store,
            episode_id=episode.episode_id,
            org_id="1",
            code_revision=REVISION,
            image_digest=DIGEST,
            resolved_ci_refs=RESOLVED_REFS,
        )
        self.assertTrue(plan["ready_for_human_retry_decision"], plan["blockers"])
        return store, episode.episode_id, plan

    def _approval(self, plan: dict) -> dict:
        return {
            "schema_version": 1,
            "decision_id": str(uuid.uuid4()),
            "episode_id": plan["episode_id"],
            "marker": plan["marker"],
            "review_decision_id": plan["review_decision_id"],
            "expected_audit_seq": plan["expected_audit_seq"],
            "expected_audit_hash": plan["expected_audit_hash"],
            "original_intent_hash": plan["original_intent_hash"],
            "payload_fingerprint": plan["payload_fingerprint"],
            "org_id": plan["org_id"],
            "expected_ci_refs": plan["expected_ci_refs"],
            "resolved_ci_refs": plan["resolved_ci_refs"],
            "mapping_fingerprint": plan["mapping_fingerprint"],
            "code_revision": plan["code_revision"],
            "image_digest": plan["image_digest"],
            "reviewer": "human-reviewer",
            "evidence_refs": ["writer:empty", "reader:empty", "admin:empty"],
            "conclusion": "absence_not_proven",
            "residual_duplicate_risk_accepted": True,
            "authorize_single_retry": True,
            "authorization_statement": RISK_ACCEPTANCE_STATEMENT,
            "expires_at": (datetime.now(timezone.utc) + timedelta(hours=1)).isoformat(),
        }

    def _client(self) -> FakeItopClient:
        client = FakeItopClient()
        client.add_ci("MFHDockerStack::74", name="Stack monitoring")
        client.add_ci("MFHDockerService::93", name="monitoring_prometheus")
        return client

    def _execute(self, store, episode_id, client, approval):  # type: ignore[no-untyped-def]
        authorization = validate_retry_approval(
            approval,
            plan=build_retry_plan(
                store=store,
                episode_id=episode_id,
                org_id="1",
                code_revision=REVISION,
                image_digest=DIGEST,
                resolved_ci_refs=RESOLVED_REFS,
            ),
        )
        return execute_exceptional_retry(
            store=store,
            client=client,
            episode_id=episode_id,
            config=IncidentAdapterConfig(org_id="1", apply=True),
            authorization=authorization,
        )

    def test_preview_is_read_only_and_without_decision_normal_replay_stays_blocked(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            store, episode_id, plan = self._reviewed(root)
            before = ((root / "state.json").read_bytes(), (root / "ledger.jsonl").read_bytes())
            client = self._client()

            second_plan = build_retry_plan(
                store=store,
                episode_id=episode_id,
                org_id="1",
                code_revision=REVISION,
                image_digest=DIGEST,
                resolved_ci_refs=RESOLVED_REFS,
            )

            self.assertEqual(plan, second_plan)
            self.assertEqual(before, ((root / "state.json").read_bytes(), (root / "ledger.jsonl").read_bytes()))
            self.assertEqual(client.create_calls, 0)

    def test_risk_not_explicitly_accepted_and_wrong_episode_are_denied(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            _, _, plan = self._reviewed(Path(tmp))
            approval = self._approval(plan)
            approval["residual_duplicate_risk_accepted"] = False
            with self.assertRaisesRegex(IncidentLedgerError, "risk was not explicitly accepted"):
                validate_retry_approval(approval, plan=plan)
            approval = self._approval(plan)
            approval["episode_id"] = str(uuid.uuid4())
            with self.assertRaisesRegex(IncidentLedgerError, "episode_id does not match"):
                validate_retry_approval(approval, plan=plan)

            approval = self._approval(plan)
            approval["expires_at"] = (
                datetime.now(timezone.utc) - timedelta(seconds=1)
            ).isoformat()
            with self.assertRaisesRegex(IncidentLedgerError, "expired"):
                validate_retry_approval(approval, plan=plan)

    def test_stale_decision_is_denied_before_create(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            store, episode_id, plan = self._reviewed(Path(tmp))
            approval = self._approval(plan)
            store.record_outcome(
                episode_id,
                "UNCERTAIN",
                {"reason": "new evidence", "incident_create_maybe_sent": True},
            )
            client = self._client()
            with self.assertRaisesRegex(IncidentLedgerError, "not ready"):
                self._execute(store, episode_id, client, approval)
            self.assertEqual(client.create_calls, 0)

    def test_existing_or_duplicate_incident_causes_zero_create_and_zero_link(self) -> None:
        for count, expected in ((1, "INCIDENT_CONFIRMED"), (2, "CONFLICT")):
            with self.subTest(count=count), tempfile.TemporaryDirectory() as tmp:
                store, episode_id, plan = self._reviewed(Path(tmp))
                client = self._client()
                for _ in range(count):
                    client.add_incident(episode_marker(episode_id))
                result = self._execute(store, episode_id, client, self._approval(plan))
                self.assertEqual(result.status, expected)
                self.assertEqual(client.create_calls, 0)
                self.assertEqual(client.link_create_calls, 0)

    def test_insufficient_visibility_causes_zero_create(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            store, episode_id, plan = self._reviewed(Path(tmp))
            client = self._client()
            client.lookup_responses.append({"code": 0})
            result = self._execute(store, episode_id, client, self._approval(plan))
            self.assertEqual(result.status, "UNCERTAIN")
            self.assertEqual(client.create_calls, 0)

    def test_payload_mapping_and_runtime_change_are_denied(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            store, episode_id, plan = self._reviewed(Path(tmp))
            approval = self._approval(plan)
            auth = validate_retry_approval(approval, plan=plan)
            client = self._client()
            changed_payload = replace(auth, payload_fingerprint="f" * 64)
            result = execute_exceptional_retry(
                store=store,
                client=client,
                episode_id=episode_id,
                config=IncidentAdapterConfig(org_id="1", apply=True),
                authorization=changed_payload,
            )
            self.assertEqual(result.status, "CONFLICT")
            self.assertIn("payload changed", result.reason)
            self.assertEqual(client.create_calls, 0)

            approval["code_revision"] = "3" * 40
            with self.assertRaisesRegex(IncidentLedgerError, "code_revision does not match"):
                validate_retry_approval(approval, plan=plan)

        with tempfile.TemporaryDirectory() as tmp:
            store, episode_id, plan = self._reviewed(Path(tmp))
            approval = self._approval(plan)
            approval["resolved_ci_refs"] = [
                "MFHDockerService::93",
                "MFHDockerStack::999",
            ]
            with self.assertRaisesRegex(IncidentLedgerError, "resolved_ci_refs does not match"):
                validate_retry_approval(approval, plan=plan)
            self.assertFalse(store.exceptional_retry_snapshot(episode_id)["exceptional_retry_attempted"])

        with tempfile.TemporaryDirectory() as tmp:
            store, episode_id, plan = self._reviewed(Path(tmp))
            auth = validate_retry_approval(self._approval(plan), plan=plan)
            client = FakeItopClient()
            client.add_ci("MFHDockerStack::999", name="Stack monitoring")
            client.add_ci("MFHDockerService::93", name="monitoring_prometheus")
            result = execute_exceptional_retry(
                store=store,
                client=client,
                episode_id=episode_id,
                config=IncidentAdapterConfig(org_id="1", apply=True),
                authorization=auth,
            )
            self.assertEqual(result.status, "CONFLICT")
            self.assertIn("resolved CI refs changed", result.reason)
            self.assertEqual(client.create_calls, 0)

    def test_two_processes_allow_at_most_one_additional_create(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            store, episode_id, plan = self._reviewed(root)
            approval = self._approval(plan)
            authorization = validate_retry_approval(approval, plan=plan)
            client = self._client()
            statuses: list[str] = []

            def worker() -> None:
                result = execute_exceptional_retry(
                    store=self._store(root),
                    client=client,
                    episode_id=episode_id,
                    config=IncidentAdapterConfig(org_id="1", apply=True),
                    authorization=authorization,
                )
                statuses.append(result.status)

            threads = [threading.Thread(target=worker) for _ in range(2)]
            for thread in threads:
                thread.start()
            for thread in threads:
                thread.join()

            self.assertEqual(client.create_calls, 1)
            self.assertIn("COMPLETE", statuses)
            self.assertIn("CONFLICT", statuses)

    def test_crash_before_consumption_leaves_authorization_unused(self) -> None:
        class BrokenConsumeStore(IncidentEpisodeStore):
            def consume_exceptional_retry_locked(self, *args, **kwargs):  # type: ignore[no-untyped-def]
                raise IncidentLedgerError("injected before consumption")

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            store, episode_id, plan = self._reviewed(root)
            approval = self._approval(plan)
            auth = validate_retry_approval(approval, plan=plan)
            client = self._client()
            broken = self._store(root, BrokenConsumeStore)
            with self.assertRaisesRegex(IncidentLedgerError, "before consumption"):
                execute_exceptional_retry(
                    store=broken,
                    client=client,
                    episode_id=episode_id,
                    config=IncidentAdapterConfig(org_id="1", apply=True),
                    authorization=auth,
                )
            self.assertEqual(client.create_calls, 0)
            self.assertFalse(store.exceptional_retry_snapshot(episode_id)["exceptional_retry_attempted"])

    def test_crash_after_consumption_is_fail_closed(self) -> None:
        class BrokenIntentStore(IncidentEpisodeStore):
            def record_intent_with_context_locked(self, *args, **kwargs):  # type: ignore[no-untyped-def]
                raise IncidentLedgerError("injected after consumption")

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            store, episode_id, plan = self._reviewed(root)
            auth = validate_retry_approval(self._approval(plan), plan=plan)
            client = self._client()
            with self.assertRaisesRegex(IncidentLedgerError, "after consumption"):
                execute_exceptional_retry(
                    store=self._store(root, BrokenIntentStore),
                    client=client,
                    episode_id=episode_id,
                    config=IncidentAdapterConfig(org_id="1", apply=True),
                    authorization=auth,
                )
            self.assertEqual(client.create_calls, 0)
            self.assertTrue(store.exceptional_retry_snapshot(episode_id)["exceptional_retry_attempted"])

    def test_expiry_during_locked_lookups_stops_before_consumption_and_create(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            store, episode_id, plan = self._reviewed(Path(tmp))
            authorization = validate_retry_approval(self._approval(plan), plan=plan)
            expires = datetime.fromisoformat(authorization.expires_at)
            client = self._client()
            before_events = store.audit_events(episode_id)

            with patch.object(
                incident_adapter,
                "_utc_now",
                side_effect=[expires - timedelta(seconds=1), expires + timedelta(seconds=1)],
            ):
                result = execute_exceptional_retry(
                    store=store,
                    client=client,
                    episode_id=episode_id,
                    config=IncidentAdapterConfig(org_id="1", apply=True),
                    authorization=authorization,
                )

            self.assertEqual(result.status, "CONFLICT")
            self.assertIn("expired during locked pre-create lookups", result.reason)
            self.assertEqual(client.create_calls, 0)
            self.assertEqual(store.audit_events(episode_id), before_events)
            self.assertFalse(
                store.exceptional_retry_snapshot(episode_id)["exceptional_retry_attempted"]
            )

    def test_lost_response_consumes_decision_and_preserves_original_uncertainty(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            store, episode_id, plan = self._reviewed(Path(tmp))
            approval = self._approval(plan)
            client = self._client()
            client.create_exception_after_store = TimeoutError("lost")

            result = self._execute(store, episode_id, client, approval)

            self.assertEqual(result.status, "UNCERTAIN")
            self.assertEqual(client.create_calls, 1)
            episode = store.get_episode(episode_id)
            self.assertTrue(episode.incident_create_maybe_sent)
            events = store.audit_events(episode_id)
            self.assertEqual(
                [event["event"] for event in events[-3:]],
                ["EXCEPTIONAL_RETRY_AUTHORIZATION_CONSUMED", "WRITE_INTENT", "UNCERTAIN"],
            )
            self.assertTrue(events[-2]["attempt"]["first_attempt_remains_uncertain"])
            retry_plan = build_retry_plan(
                store=store,
                episode_id=episode_id,
                org_id="1",
                code_revision=REVISION,
                image_digest=DIGEST,
                resolved_ci_refs=RESOLVED_REFS,
            )
            self.assertFalse(retry_plan["ready_for_human_retry_decision"])

    def test_approval_metadata_never_persists_secret_values(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            store, episode_id, plan = self._reviewed(root)
            client = self._client()
            self._execute(store, episode_id, client, self._approval(plan))
            persisted = (root / "state.json").read_text() + (root / "ledger.jsonl").read_text()
            self.assertNotIn("token-for-test", persisted)
            self.assertNotIn("auth_token", persisted)

    def test_cli_preview_never_builds_itop_client(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            store, episode_id, _ = self._reviewed(Path(tmp))
            args = [
                "--episode-id",
                episode_id,
                "--code-revision",
                REVISION,
                "--image-digest",
                DIGEST,
                "--resolved-ci-ref",
                "MFHDockerStack::74",
                "--resolved-ci-ref",
                "MFHDockerService::93",
                "--json",
            ]
            with patch.dict(os.environ, {"AI_AGENT_ITOP_ORG_ID": "1"}, clear=True), patch.object(
                incident_retry, "IncidentEpisodeStore", return_value=store
            ), patch.object(incident_retry, "load_dotenv", return_value=False), patch.object(
                incident_retry,
                "build_pathb_itop_client_from_env",
                side_effect=AssertionError("preview must not build an iTop client"),
            ):
                output = StringIO()
                with redirect_stdout(output):
                    code = incident_retry.main(args)
            self.assertEqual(code, 0)
            self.assertTrue(__import__("json").loads(output.getvalue())["ready_for_human_retry_decision"])

    def test_cli_incomplete_apply_stops_before_secrets_or_client(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            store, episode_id, _ = self._reviewed(Path(tmp))
            args = [
                "--episode-id",
                episode_id,
                "--code-revision",
                REVISION,
                "--image-digest",
                DIGEST,
                "--resolved-ci-ref",
                "MFHDockerStack::74",
                "--resolved-ci-ref",
                "MFHDockerService::93",
                "--apply",
                "--json",
            ]
            with patch.dict(os.environ, {"AI_AGENT_ITOP_ORG_ID": "1"}, clear=True), patch.object(
                incident_retry, "IncidentEpisodeStore", return_value=store
            ), patch.object(incident_retry, "load_dotenv", return_value=False), patch.object(
                incident_retry,
                "load_required_secrets",
                side_effect=AssertionError("invalid apply must not load secrets"),
            ), patch.object(
                incident_retry,
                "build_pathb_itop_client_from_env",
                side_effect=AssertionError("invalid apply must not build a client"),
            ):
                output = StringIO()
                with redirect_stdout(output):
                    code = incident_retry.main(args)
            payload = __import__("json").loads(output.getvalue())
            self.assertEqual(code, 4)
            self.assertEqual(payload["mutating_calls"], 0)
            self.assertIn("requires --approval-file", payload["reason"])

    def test_cli_reports_uncertain_when_create_outcome_persistence_fails(self) -> None:
        class BrokenOutcomeStore(IncidentEpisodeStore):
            def record_outcome_locked(self, *args, **kwargs):  # type: ignore[no-untyped-def]
                raise IncidentLedgerError("injected outcome persistence failure")

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            durable_store, episode_id, plan = self._reviewed(root)
            approval_path = root / "approval.json"
            approval_path.write_text(__import__("json").dumps(self._approval(plan)))
            approval_path.chmod(0o600)
            client = self._client()
            store = self._store(root, BrokenOutcomeStore)
            args = [
                "--episode-id",
                episode_id,
                "--code-revision",
                REVISION,
                "--image-digest",
                DIGEST,
                "--resolved-ci-ref",
                "MFHDockerStack::74",
                "--resolved-ci-ref",
                "MFHDockerService::93",
                "--approval-file",
                str(approval_path),
                "--apply",
                "--confirm-single-retry",
                "--json",
            ]
            environment = {
                "AI_AGENT_ITOP_ORG_ID": "1",
                "AI_AGENT_INCIDENT_MODE": "apply",
                "DRY_RUN": "false",
            }
            with patch.dict(os.environ, environment, clear=True), patch.object(
                incident_retry, "IncidentEpisodeStore", return_value=store
            ), patch.object(incident_retry, "load_dotenv", return_value=False), patch.object(
                incident_retry, "load_required_secrets", return_value={}
            ), patch.object(
                incident_retry, "build_pathb_itop_client_from_env", return_value=client
            ):
                first_output = StringIO()
                with redirect_stdout(first_output):
                    first_code = incident_retry.main(args)
                second_output = StringIO()
                with redirect_stdout(second_output):
                    second_code = incident_retry.main(args)

            first = __import__("json").loads(first_output.getvalue())
            self.assertEqual(first_code, 3)
            self.assertEqual(first["status"], "UNCERTAIN")
            self.assertEqual(first["mutating_calls"], 1)
            self.assertTrue(first["reconciliation_required"])
            self.assertIn("outcome could not be persisted", first["reason"])
            self.assertEqual(client.create_calls, 1)
            self.assertTrue(
                durable_store.exceptional_retry_snapshot(episode_id)[
                    "exceptional_retry_attempted"
                ]
            )
            self.assertEqual(
                [event["event"] for event in durable_store.audit_events(episode_id)[-2:]],
                ["EXCEPTIONAL_RETRY_AUTHORIZATION_CONSUMED", "WRITE_INTENT"],
            )

            second = __import__("json").loads(second_output.getvalue())
            self.assertEqual(second_code, 4)
            self.assertEqual(second["status"], "CONFLICT")
            self.assertEqual(second["mutating_calls"], 0)
            self.assertIn("not ready", second["reason"])
            self.assertEqual(client.create_calls, 1)


if __name__ == "__main__":
    unittest.main()
