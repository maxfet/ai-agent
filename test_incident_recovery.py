from __future__ import annotations

import json
import os
import sys
import tempfile
import threading
import unittest
import uuid
from pathlib import Path
from typing import Any

sys.path.insert(0, os.path.join(os.path.dirname(__file__)))

from swarm_agent.incident_adapter import IncidentAdapterConfig, ensure_incident
from swarm_agent.incident_ledger import IncidentEpisodeStore, IncidentLedgerError
from swarm_agent.incident_recovery import load_approval, validate_approval
from swarm_agent.llm import LLMAnalysis
from swarm_agent.sift import ingest


EPISODE_MARKER_PREFIX = "[mfh-episode:"


def _analysis() -> LLMAnalysis:
    return LLMAnalysis(
        summary="Miele integration timeout",
        severity="warning",
        confidence=0.9,
        suggested_title="Miele integration timeout",
        suggested_labels=[],
        action="incident",
        raw_response="{}",
        root_cause="timeout_fetching_miele_data",
        root_cause_description="Miele integration timeout",
        impact_score=2,
        probability_score=2,
        priority=4.0,
        verdict="incident",
    )


def _cluster():  # type: ignore[no-untyped-def]
    return ingest(
        [
            {
                "origin_host": "ubntraspberrypi2",
                "noise_class": "investigate",
                "source_type": "docker",
                "stack_name": "homeassistant",
                "service_name": "homeassistant_homeassistant",
                "message": "timeout fetching Miele data",
                "source_ts_ns": "1792040400000000000",
            }
        ]
    )[0]


class ReadOnlyClient:
    def __init__(self) -> None:
        self.calls: list[dict[str, Any]] = []

    def call(self, payload: dict[str, Any]) -> dict[str, Any]:
        self.calls.append(payload)
        return {"code": 0, "message": "Found: 0", "objects": None}


class IncidentRecoveryTests(unittest.TestCase):
    def _store(self, root: Path, cls=IncidentEpisodeStore):  # type: ignore[no-untyped-def]
        return cls(
            state_path=root / "state.json",
            ledger_path=root / "ledger.jsonl",
            lock_path=root / "ledger.lock",
        )

    def _uncertain(self, root: Path) -> tuple[IncidentEpisodeStore, str]:
        store = self._store(root)
        episode = store.get_or_create_episode(_cluster(), _analysis(), trigger="replay")
        store.record_intent(episode.episode_id, "CREATE_INCIDENT", {"title": "safe"})
        store.record_outcome(
            episode.episode_id,
            "UNCERTAIN",
            {"reason": "create returned error", "incident_create_maybe_sent": True},
        )
        return store, episode.episode_id

    def _approval(
        self,
        store: IncidentEpisodeStore,
        episode_id: str,
        conclusion: str = "absence_not_proven",
    ) -> dict[str, Any]:
        snapshot = store.recovery_snapshot(episode_id)
        value: dict[str, Any] = {
            "schema_version": 1,
            "decision_id": str(uuid.uuid4()),
            "episode_id": episode_id,
            "marker": f"{EPISODE_MARKER_PREFIX}{episode_id}]",
            "expected_audit_seq": snapshot["last_audit_seq"],
            "expected_audit_hash": snapshot["last_audit_hash"],
            "reviewer": "human-reviewer",
            "conclusion": conclusion,
            "evidence_refs": ["gitea:690#comment", "backup:20261015T084013Z"],
            "authorize_retry": False,
        }
        if conclusion == "absence_proven":
            value["authoritative_evidence_kind"] = "authoritative_server_audit"
            value["authoritative_evidence_ref"] = "itop-audit:rejection-123"
        return value

    def _record(self, store: IncidentEpisodeStore, episode_id: str, value: dict[str, Any]) -> dict[str, Any]:
        return store.record_recovery_review(
            episode_id,
            **validate_approval(value, episode_id=episode_id),
        )

    def test_preview_is_read_only_and_keeps_uncertain_state(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            store, episode_id = self._uncertain(root)
            before = ((root / "state.json").read_bytes(), (root / "ledger.jsonl").read_bytes())

            snapshot = store.recovery_snapshot(episode_id)

            after = ((root / "state.json").read_bytes(), (root / "ledger.jsonl").read_bytes())
            self.assertEqual(before, after)
            self.assertEqual(snapshot["status"], "UNCERTAIN")
            self.assertTrue(snapshot["incident_create_maybe_sent"])

    def test_review_appends_audit_but_never_clears_or_authorizes_retry(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            store, episode_id = self._uncertain(root)
            result = self._record(store, episode_id, self._approval(store, episode_id))
            episode = store.get_episode(episode_id)
            events = store.audit_events(episode_id)

            self.assertEqual(result["status"], "UNCERTAIN")
            self.assertFalse(result["retry_authorized"])
            self.assertTrue(episode.incident_create_maybe_sent)
            self.assertEqual(events[-1]["event"], "RECOVERY_REVIEW")
            self.assertEqual(events[-1]["conclusion"], "absence_not_proven")
            self.assertFalse(events[-1]["retry_authorized"])

            client = ReadOnlyClient()
            adapter_result = ensure_incident(
                client=client,
                store=store,
                episode=episode,
                cluster=_cluster(),
                analysis=_analysis(),
                config=IncidentAdapterConfig(org_id="1", apply=True),
            )
            self.assertEqual(adapter_result.status, "UNCERTAIN")
            self.assertFalse(any(call.get("operation") == "core/create" for call in client.calls))

    def test_found_conflict_and_insufficient_visibility_remain_uncertain(self) -> None:
        for conclusion in ("object_found", "conflict", "insufficient_visibility"):
            with self.subTest(conclusion=conclusion), tempfile.TemporaryDirectory() as tmp:
                store, episode_id = self._uncertain(Path(tmp))
                result = self._record(store, episode_id, self._approval(store, episode_id, conclusion))
                self.assertEqual(result["status"], "UNCERTAIN")
                self.assertTrue(result["incident_create_maybe_sent"])
                self.assertFalse(result["retry_authorized"])

    def test_empty_lookups_cannot_claim_absence_proven(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            store, episode_id = self._uncertain(Path(tmp))
            value = self._approval(store, episode_id, "absence_not_proven")
            value["conclusion"] = "absence_proven"

            with self.assertRaisesRegex(IncidentLedgerError, "authoritative non-lookup"):
                validate_approval(value, episode_id=episode_id)

            value["authoritative_evidence_kind"] = "reader_writer_admin_empty_lookup"
            value["authoritative_evidence_ref"] = "lookup:empty"
            with self.assertRaisesRegex(IncidentLedgerError, "authoritative non-lookup"):
                validate_approval(value, episode_id=episode_id)

    def test_stale_revision_and_wrong_episode_are_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            store, episode_id = self._uncertain(Path(tmp))
            approval = self._approval(store, episode_id)
            store.record_outcome(
                episode_id,
                "UNCERTAIN",
                {"reason": "new reconciliation evidence", "incident_create_maybe_sent": True},
            )
            with self.assertRaisesRegex(IncidentLedgerError, "stale"):
                self._record(store, episode_id, approval)

            approval["episode_id"] = str(uuid.uuid4())
            with self.assertRaisesRegex(IncidentLedgerError, "does not match"):
                validate_approval(approval, episode_id=episode_id)

    def test_concurrent_reviews_are_serialized_against_one_revision(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            store, episode_id = self._uncertain(Path(tmp))
            approval_a = self._approval(store, episode_id)
            approval_b = {**approval_a, "decision_id": str(uuid.uuid4())}
            outcomes: list[str] = []

            def worker(value: dict[str, Any]) -> None:
                try:
                    self._record(store, episode_id, value)
                    outcomes.append("recorded")
                except IncidentLedgerError as exc:
                    outcomes.append(str(exc))

            threads = [
                threading.Thread(target=worker, args=(approval_a,)),
                threading.Thread(target=worker, args=(approval_b,)),
            ]
            for thread in threads:
                thread.start()
            for thread in threads:
                thread.join()

            self.assertEqual(outcomes.count("recorded"), 1)
            self.assertEqual(sum("stale" in outcome for outcome in outcomes), 1)

    def test_crash_during_review_remains_fail_closed(self) -> None:
        class BrokenAppendStore(IncidentEpisodeStore):
            def _append_event(self, event, *, audit_hash=None):  # type: ignore[no-untyped-def]
                raise IncidentLedgerError("injected recovery append failure")

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            store, episode_id = self._uncertain(root)
            approval = self._approval(store, episode_id)
            broken = self._store(root, BrokenAppendStore)

            with self.assertRaisesRegex(IncidentLedgerError, "injected recovery"):
                self._record(broken, episode_id, approval)
            with self.assertRaisesRegex(IncidentLedgerError, "pending audit event missing"):
                store.get_episode(episode_id)

    def test_approval_file_requires_owner_and_exact_mode(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "approval.json"
            path.write_text("{}", encoding="utf-8")
            path.chmod(0o600)
            self.assertEqual(load_approval(path), {})
            path.chmod(0o640)
            with self.assertRaisesRegex(IncidentLedgerError, "exactly 600"):
                load_approval(path)
            path.chmod(0o600)
            with self.assertRaisesRegex(IncidentLedgerError, "owned"):
                load_approval(path, current_uid=os.geteuid() + 1)

            link = Path(tmp) / "approval-link.json"
            link.symlink_to(path)
            with self.assertRaisesRegex(IncidentLedgerError, "unreadable or invalid"):
                load_approval(link)

    def test_authoritative_review_still_does_not_authorize_retry(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            store, episode_id = self._uncertain(Path(tmp))
            approval = self._approval(store, episode_id, "absence_proven")
            result = self._record(store, episode_id, approval)
            self.assertFalse(result["retry_authorized"])
            episode = store.get_episode(episode_id)
            self.assertTrue(episode.incident_create_maybe_sent)

            client = ReadOnlyClient()
            adapter_result = ensure_incident(
                client=client,
                store=store,
                episode=episode,
                cluster=_cluster(),
                analysis=_analysis(),
                config=IncidentAdapterConfig(org_id="1", apply=True),
            )
            self.assertEqual(adapter_result.status, "UNCERTAIN")
            self.assertFalse(any(call.get("operation") == "core/create" for call in client.calls))


if __name__ == "__main__":
    unittest.main()
