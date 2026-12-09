from __future__ import annotations

import json
import os
import sys
import tempfile
import threading
import unittest
from datetime import datetime, timezone
from pathlib import Path

sys.path.insert(0, os.path.join(os.path.dirname(__file__)))

from swarm_agent.incident_ledger import IncidentEpisodeStore, IncidentLedgerError
from swarm_agent.llm import LLMAnalysis
from swarm_agent.sift import EventCluster, ingest


def _analysis() -> LLMAnalysis:
    return LLMAnalysis(
        summary="Prometheus degraded",
        severity="critical",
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


def _analysis_with_sensitive_text() -> LLMAnalysis:
    analysis = _analysis()
    analysis.root_cause = "token=secret-value bearer abc.def password=hidden"
    return analysis


def _cluster(ts_ns: str = "1791460800000000000") -> EventCluster:
    return ingest(
        [
            {
                "origin_host": "ubntraspberrypi",
                "noise_class": "investigate",
                "source_type": "docker",
                "stack_name": "monitoring",
                "service_name": "monitoring_prometheus",
                "message": "prometheus degraded",
                "source_ts_ns": ts_ns,
                "source_event_id": f"loki:{ts_ns}",
            }
        ]
    )[0]


def _cluster_without_timestamp() -> EventCluster:
    return EventCluster(
        origin_host="ubntraspberrypi",
        noise_class="investigate",
        event_count=1,
        log_samples=["prometheus degraded"],
        heuristic_priority=20,
        source_type="docker",
        stack_name="monitoring",
        service_name="monitoring_prometheus",
        message_signature="prometheus degraded",
    )


class IncidentLedgerTests(unittest.TestCase):
    def _store(self, root: Path) -> IncidentEpisodeStore:
        return IncidentEpisodeStore(
            state_path=root / "state.json",
            ledger_path=root / "ledger.jsonl",
            lock_path=root / "ledger.lock",
        )

    def test_two_triggers_same_episode(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            store = self._store(Path(tmp))
            first = store.get_or_create_episode(_cluster(), _analysis(), trigger="webhook")
            second = store.get_or_create_episode(_cluster("1791460860000000000"), _analysis(), trigger="cron")

            self.assertEqual(first.episode_id, second.episode_id)
            events = [json.loads(line) for line in (Path(tmp) / "ledger.jsonl").read_text().splitlines()]
            self.assertEqual([e["event"] for e in events], ["EPISODE_CREATED", "EPISODE_REUSED"])

    def test_restart_reuses_persisted_episode(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            first = self._store(root).get_or_create_episode(_cluster(), _analysis(), trigger="webhook")
            second = self._store(root).get_or_create_episode(_cluster(), _analysis(), trigger="webhook")

            self.assertEqual(first.episode_id, second.episode_id)

    def test_concurrent_triggers_create_single_episode(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            store = self._store(Path(tmp))
            results: list[str] = []

            def worker() -> None:
                results.append(store.get_or_create_episode(_cluster(), _analysis(), trigger="webhook").episode_id)

            threads = [threading.Thread(target=worker) for _ in range(8)]
            for thread in threads:
                thread.start()
            for thread in threads:
                thread.join()

            self.assertEqual(len(set(results)), 1)
            state = json.loads((Path(tmp) / "state.json").read_text())
            self.assertEqual(len(state["episodes"]), 1)

    def test_new_recurrence_after_terminal_and_new_source_event(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            store = self._store(root)
            first = store.get_or_create_episode(_cluster("1791460800000000000"), _analysis(), trigger="webhook")
            state = json.loads((root / "state.json").read_text())
            state["episodes"][first.episode_id]["status"] = "closed"
            state["episodes"][first.episode_id]["terminal_at"] = "2026-10-08T18:00:00Z"
            (root / "state.json").write_text(json.dumps(state), encoding="utf-8")

            second = store.get_or_create_episode(_cluster("1791486000000000000"), _analysis(), trigger="webhook")

            self.assertNotEqual(first.episode_id, second.episode_id)

    def test_recurrence_without_timestamp_is_pending_human(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            store = self._store(root)
            first = store.get_or_create_episode(_cluster(), _analysis(), trigger="webhook")
            state = json.loads((root / "state.json").read_text())
            state["episodes"][first.episode_id]["status"] = "closed"
            state["episodes"][first.episode_id]["terminal_at"] = "2026-10-08T18:00:00Z"
            (root / "state.json").write_text(json.dumps(state), encoding="utf-8")

            with self.assertRaises(IncidentLedgerError):
                store.get_or_create_episode(_cluster_without_timestamp(), _analysis(), trigger="webhook")

            events = [json.loads(line) for line in (root / "ledger.jsonl").read_text().splitlines()]
            state = json.loads((root / "state.json").read_text())
            episode = state["episodes"][first.episode_id]
            self.assertEqual(events[-1]["event"], "RECURRENCE_PENDING")
            self.assertIsInstance(events[-1].get("audit_seq"), int)
            self.assertEqual(events[-1]["audit_seq"], episode["last_audit_seq"])
            self.assertEqual(events[-1]["audit_hash"], episode["last_audit_hash"])

    def test_corrupt_state_fails_closed(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "state.json").write_text("{not-json", encoding="utf-8")
            with self.assertRaises(IncidentLedgerError):
                self._store(root).get_or_create_episode(_cluster(), _analysis(), trigger="webhook")
            self.assertFalse((root / "ledger.jsonl").exists())

    def test_missing_state_with_existing_ledger_fails_closed(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "ledger.jsonl").write_text('{"event":"EPISODE_CREATED"}\n', encoding="utf-8")

            with self.assertRaisesRegex(IncidentLedgerError, "state missing"):
                self._store(root).get_or_create_episode(_cluster(), _analysis(), trigger="webhook")

    def test_existing_state_with_missing_ledger_fails_closed_after_episode_create(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            store = self._store(root)
            store.get_or_create_episode(_cluster(), _analysis(), trigger="webhook")
            (root / "ledger.jsonl").unlink()

            with self.assertRaisesRegex(IncidentLedgerError, "audit JSONL is missing or empty"):
                store.get_or_create_episode(_cluster(), _analysis(), trigger="webhook")

    def test_existing_state_with_empty_ledger_fails_closed_after_intent(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            store = self._store(root)
            episode = store.get_or_create_episode(_cluster(), _analysis(), trigger="webhook")
            store.record_intent(episode.episode_id, "CREATE", {"title": "x"})
            (root / "ledger.jsonl").write_text("", encoding="utf-8")

            with self.assertRaisesRegex(IncidentLedgerError, "audit JSONL is missing or empty"):
                store.get_or_create_episode(_cluster(), _analysis(), trigger="webhook")

    def test_existing_state_with_corrupt_ledger_fails_closed(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            store = self._store(root)
            store.get_or_create_episode(_cluster(), _analysis(), trigger="webhook")
            (root / "ledger.jsonl").write_text("{not-json\n", encoding="utf-8")

            with self.assertRaisesRegex(IncidentLedgerError, "JSONL unreadable/corrupt"):
                store.get_or_create_episode(_cluster(), _analysis(), trigger="webhook")

    def test_valid_jsonl_without_episode_created_fails_closed(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            store = self._store(root)
            store.get_or_create_episode(_cluster(), _analysis(), trigger="webhook")
            (root / "ledger.jsonl").write_text(
                json.dumps(
                    {
                        "schema_version": 1,
                        "event": "EPISODE_CREATED",
                        "episode_id": "00000000-0000-0000-0000-000000000000",
                    }
                )
                + "\n",
                encoding="utf-8",
            )

            with self.assertRaisesRegex(IncidentLedgerError, "missing EPISODE_CREATED"):
                store.get_or_create_episode(_cluster(), _analysis(), trigger="webhook")

    def test_valid_jsonl_truncated_after_intent_fails_closed(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            store = self._store(root)
            episode = store.get_or_create_episode(_cluster(), _analysis(), trigger="webhook")
            first_line = (root / "ledger.jsonl").read_text(encoding="utf-8").splitlines()[0]
            store.record_intent(episode.episode_id, "CREATE_INCIDENT", {"title": "x"})
            (root / "ledger.jsonl").write_text(first_line + "\n", encoding="utf-8")

            with self.assertRaisesRegex(IncidentLedgerError, "latest audit event|missing WRITE_INTENT CREATE_INCIDENT"):
                store.get_or_create_episode(_cluster(), _analysis(), trigger="webhook")

    def test_valid_jsonl_truncated_after_outcome_fails_closed(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            store = self._store(root)
            episode = store.get_or_create_episode(_cluster(), _analysis(), trigger="webhook")
            store.record_outcome(episode.episode_id, "INCIDENT_CONFIRMED", {"incident_ref": "Incident::42"})
            lines = (root / "ledger.jsonl").read_text(encoding="utf-8").splitlines()
            (root / "ledger.jsonl").write_text(lines[0] + "\n", encoding="utf-8")

            with self.assertRaisesRegex(IncidentLedgerError, "latest audit event|INCIDENT_CONFIRMED"):
                store.get_or_create_episode(_cluster(), _analysis(), trigger="webhook")

    def test_valid_jsonl_truncated_after_repeated_same_outcome_fails_closed(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            store = self._store(root)
            episode = store.get_or_create_episode(_cluster(), _analysis(), trigger="webhook")
            store.record_outcome(episode.episode_id, "PENDING", {"reason": "same diagnostic"})
            store.record_outcome(episode.episode_id, "PENDING", {"reason": "same diagnostic"})
            lines = (root / "ledger.jsonl").read_text(encoding="utf-8").splitlines()
            first_pending = json.loads(lines[-2])
            second_pending = json.loads(lines[-1])
            self.assertEqual(first_pending["reason"], second_pending["reason"])
            self.assertNotEqual(first_pending["audit_seq"], second_pending["audit_seq"])
            self.assertNotEqual(first_pending["audit_hash"], second_pending["audit_hash"])
            (root / "ledger.jsonl").write_text("\n".join(lines[:-1]) + "\n", encoding="utf-8")

            with self.assertRaisesRegex(IncidentLedgerError, "latest audit event"):
                store.get_or_create_episode(_cluster(), _analysis(), trigger="webhook")

    def test_pending_append_with_identical_previous_event_is_not_recovered(self) -> None:
        class BrokenAppendStore(IncidentEpisodeStore):
            def _append_event(self, event, *, audit_hash=None):  # type: ignore[no-untyped-def]
                raise IncidentLedgerError("injected append failure")

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            store = self._store(root)
            episode = store.get_or_create_episode(_cluster(), _analysis(), trigger="webhook")
            store.record_outcome(episode.episode_id, "PENDING", {"reason": "same diagnostic"})
            broken = BrokenAppendStore(
                state_path=root / "state.json",
                ledger_path=root / "ledger.jsonl",
                lock_path=root / "ledger.lock",
            )

            with self.assertRaisesRegex(IncidentLedgerError, "injected append failure"):
                broken.record_outcome(episode.episode_id, "PENDING", {"reason": "same diagnostic"})

            state = json.loads((root / "state.json").read_text(encoding="utf-8"))
            pending = state["pending_audit_event"]
            ledger_events = [json.loads(line) for line in (root / "ledger.jsonl").read_text().splitlines()]
            self.assertFalse(
                any(
                    event.get("audit_hash") == pending["audit_hash"]
                    and event.get("audit_seq") == pending["audit_seq"]
                    for event in ledger_events
                )
            )
            with self.assertRaisesRegex(IncidentLedgerError, "pending audit event missing"):
                self._store(root).get_or_create_episode(_cluster(), _analysis(), trigger="webhook")

    def test_pending_append_recovered_after_append_before_cleanup_without_duplicate(self) -> None:
        class BrokenCleanupStore(IncidentEpisodeStore):
            def __init__(self, **kwargs):  # type: ignore[no-untyped-def]
                super().__init__(**kwargs)
                self._write_count = 0

            def _write_state(self, state):  # type: ignore[no-untyped-def]
                self._write_count += 1
                if self._write_count == 2:
                    raise IncidentLedgerError("injected cleanup failure")
                return super()._write_state(state)

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            store = self._store(root)
            episode = store.get_or_create_episode(_cluster(), _analysis(), trigger="webhook")
            broken = BrokenCleanupStore(
                state_path=root / "state.json",
                ledger_path=root / "ledger.jsonl",
                lock_path=root / "ledger.lock",
            )

            with self.assertRaisesRegex(IncidentLedgerError, "injected cleanup failure"):
                broken.record_outcome(episode.episode_id, "PENDING", {"reason": "same diagnostic"})

            lines_after_crash = (root / "ledger.jsonl").read_text(encoding="utf-8").splitlines()
            state = json.loads((root / "state.json").read_text(encoding="utf-8"))
            self.assertIn("pending_audit_event", state)

            recovered_store = self._store(root)
            with recovered_store.locked():
                recovered = recovered_store.get_episode_locked(episode.episode_id)

            self.assertEqual(recovered.status, "PENDING")
            self.assertEqual(
                (root / "ledger.jsonl").read_text(encoding="utf-8").splitlines(),
                lines_after_crash,
            )
            state = json.loads((root / "state.json").read_text(encoding="utf-8"))
            self.assertNotIn("pending_audit_event", state)

    def test_legacy_pr691_state_without_audit_sequence_fails_explicitly(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            episode_id = "11111111-1111-4111-8111-111111111111"
            pattern = "legacy-pattern"
            state = {
                "schema_version": 1,
                "patterns": {pattern: {"active_episode_id": episode_id}},
                "episodes": {
                    episode_id: {
                        "episode_id": episode_id,
                        "pattern_fingerprint": pattern,
                        "status": "NEW",
                        "created_at": "2026-10-09T00:00:00Z",
                        "updated_at": "2026-10-09T00:00:00Z",
                        "source_first_seen": None,
                        "source_last_seen": None,
                        "source_time_reliable": False,
                        "trigger": "webhook",
                        "origin_host": "ubntraspberrypi",
                        "noise_class": "investigate",
                        "stack_name": "monitoring",
                        "service_name": "monitoring_prometheus",
                        "root_cause": "prometheus_degraded",
                    }
                },
            }
            (root / "state.json").write_text(json.dumps(state), encoding="utf-8")
            (root / "ledger.jsonl").write_text(
                json.dumps(
                    {
                        "schema_version": 1,
                        "timestamp": "2026-10-09T00:00:00Z",
                        "event": "EPISODE_CREATED",
                        "episode_id": episode_id,
                        "pattern_fingerprint": pattern,
                        "status": "NEW",
                        "trigger": "webhook",
                    }
                )
                + "\n",
                encoding="utf-8",
            )

            with self.assertRaisesRegex(IncidentLedgerError, "last_audit_hash|legacy ledger"):
                self._store(root).get_or_create_episode(_cluster(), _analysis(), trigger="webhook")

    def test_append_failure_after_state_write_leaves_recoverable_pending_marker(self) -> None:
        class BrokenAppendStore(IncidentEpisodeStore):
            def _append_event(self, event, *, audit_hash=None):  # type: ignore[no-untyped-def]
                raise IncidentLedgerError("injected append failure")

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            broken = BrokenAppendStore(
                state_path=root / "state.json",
                ledger_path=root / "ledger.jsonl",
                lock_path=root / "ledger.lock",
            )

            with self.assertRaisesRegex(IncidentLedgerError, "injected append failure"):
                broken.get_or_create_episode(_cluster(), _analysis(), trigger="webhook")

            state = json.loads((root / "state.json").read_text(encoding="utf-8"))
            self.assertIn("pending_audit_event", state)
            self.assertFalse((root / "ledger.jsonl").exists())
            with self.assertRaisesRegex(IncidentLedgerError, "audit JSONL is missing or empty"):
                self._store(root).get_or_create_episode(_cluster(), _analysis(), trigger="webhook")

    def test_pending_marker_is_recovered_when_jsonl_contains_audit_hash(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            store = self._store(root)
            episode = store.get_or_create_episode(_cluster(), _analysis(), trigger="webhook")
            event = json.loads((root / "ledger.jsonl").read_text(encoding="utf-8").splitlines()[0])
            state = json.loads((root / "state.json").read_text(encoding="utf-8"))
            state["pending_audit_event"] = {
                "audit_hash": event["audit_hash"],
                "audit_seq": event["audit_seq"],
                "event": event["event"],
                "episode_id": event["episode_id"],
            }
            (root / "state.json").write_text(json.dumps(state), encoding="utf-8")

            recovered = store.get_or_create_episode(_cluster(), _analysis(), trigger="webhook")

            self.assertEqual(recovered.episode_id, episode.episode_id)
            state = json.loads((root / "state.json").read_text(encoding="utf-8"))
            self.assertNotIn("pending_audit_event", state)

    def test_unwritable_state_path_fails_closed(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            state_as_dir = root / "state.json"
            state_as_dir.mkdir()
            store = IncidentEpisodeStore(
                state_path=state_as_dir,
                ledger_path=root / "ledger.jsonl",
                lock_path=root / "ledger.lock",
            )
            with self.assertRaises(IncidentLedgerError):
                store.get_or_create_episode(_cluster(), _analysis(), trigger="webhook")
            self.assertFalse((root / "ledger.jsonl").exists())

    def test_record_intent_is_sanitized_and_fsynced_before_call_site(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            store = self._store(root)
            episode = store.get_or_create_episode(_cluster(), _analysis(), trigger="webhook")

            store.record_intent(
                episode.episode_id,
                "CREATE",
                {"title": "x", "description": "token=secret-value password=hidden"},
            )

            lines = (root / "ledger.jsonl").read_text(encoding="utf-8").splitlines()
            intent = json.loads(lines[-1])
            self.assertEqual(intent["event"], "WRITE_INTENT")
            self.assertEqual(intent["field_keys"], ["description", "title"])
            self.assertNotIn("secret-value", lines[-1])
            self.assertNotIn("hidden", lines[-1])

    def test_episode_state_sanitizes_sensitive_text(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            store = self._store(root)

            store.get_or_create_episode(_cluster(), _analysis_with_sensitive_text(), trigger="webhook")

            state_text = (root / "state.json").read_text(encoding="utf-8")
            self.assertNotIn("secret-value", state_text)
            self.assertNotIn("abc.def", state_text)
            self.assertNotIn("hidden", state_text)
            self.assertIn("token=<redacted>", state_text)


class SourceTimestampTests(unittest.TestCase):
    def test_loki_timestamp_becomes_cluster_source_time_not_first_seen(self) -> None:
        cluster = _cluster("1791460800000000000")
        self.assertEqual(
            cluster.source_first_seen,
            datetime.fromtimestamp(1791460800, timezone.utc),
        )
        self.assertNotEqual(cluster.first_seen, cluster.source_first_seen)
        self.assertEqual(cluster.source_event_ids, ["loki:1791460800000000000"])

    def test_mixed_timestamp_cluster_is_not_source_time_reliable(self) -> None:
        cluster = ingest(
            [
                {
                    "origin_host": "ubntraspberrypi",
                    "noise_class": "investigate",
                    "message": "prometheus degraded",
                    "source_ts_ns": "1791460800000000000",
                },
                {
                    "origin_host": "ubntraspberrypi",
                    "noise_class": "investigate",
                    "message": "prometheus degraded",
                },
            ]
        )[0]
        self.assertEqual(cluster.event_count, 2)
        self.assertEqual(cluster.source_timestamp_count, 1)
        with tempfile.TemporaryDirectory() as tmp:
            episode = IncidentLedgerTests()._store(Path(tmp)).get_or_create_episode(
                cluster,
                _analysis(),
                trigger="webhook",
            )
        self.assertFalse(episode.source_time_reliable)


if __name__ == "__main__":
    unittest.main()
