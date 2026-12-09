from __future__ import annotations

import os
import sys
import tempfile
import threading
import unittest
from contextlib import redirect_stdout
from io import StringIO
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, os.path.join(os.path.dirname(__file__)))

from swarm_agent.incident_adapter import IncidentAdapterConfig, episode_marker  # noqa: E402
from swarm_agent.incident_ci_mapping import FunctionalCIRef  # noqa: E402
from swarm_agent.incident_ledger import IncidentEpisodeStore, IncidentLedgerError  # noqa: E402
from swarm_agent import incident_replay  # noqa: E402
from swarm_agent.incident_replay import replay_episode, replay_episode_offline_plan  # noqa: E402

from test_incident_adapter import FakeItopClient, _analysis, _cluster  # noqa: E402


class IncidentReplayTests(unittest.TestCase):
    def _store(self, root: Path) -> IncidentEpisodeStore:
        return IncidentEpisodeStore(
            state_path=root / "state.json",
            ledger_path=root / "ledger.jsonl",
            lock_path=root / "ledger.lock",
        )

    def _episode(self, store: IncidentEpisodeStore):
        return store.get_or_create_episode(_cluster(), _analysis(), trigger="webhook")

    def _config(self, apply: bool = False) -> IncidentAdapterConfig:
        return IncidentAdapterConfig(org_id="1", apply=apply)

    def _service_ref(self) -> FunctionalCIRef:
        return FunctionalCIRef.from_ref(
            ref="MFHDockerService::93",
            source="service_name",
            name="monitoring_prometheus",
        )

    def _stack_ref(self) -> FunctionalCIRef:
        return FunctionalCIRef.from_name(
            ci_class="MFHDockerStack",
            source="stack_name",
            name="Stack monitoring",
        )

    def test_dry_run_replay_is_repeatable_and_does_not_create_missing_link(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            store = self._store(Path(tmp))
            episode = self._episode(store)
            marker = episode_marker(episode.episode_id)
            client = FakeItopClient()
            client.add_incident(marker)
            client.add_ci("MFHDockerService::93", name="monitoring_prometheus")

            first = replay_episode(
                store=store,
                client=client,
                episode_id=episode.episode_id,
                config=self._config(apply=False),
                ci_refs=[self._service_ref()],
            )
            second = replay_episode(
                store=self._store(Path(tmp)),
                client=client,
                episode_id=episode.episode_id,
                config=self._config(apply=False),
                ci_refs=[self._service_ref()],
            )

            self.assertEqual(first.status, "LINKS_PENDING")
            self.assertEqual(second.status, "LINKS_PENDING")
            self.assertEqual(first.link_results[0]["status"], "PENDING")
            self.assertIn("apply disabled", first.link_results[0]["reason"])
            self.assertEqual(client.create_calls, 0)
            self.assertEqual(client.link_create_calls, 0)

    def test_offline_plan_validates_local_state_without_itop_calls_or_complete(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            store = self._store(Path(tmp))
            episode = self._episode(store)

            result = replay_episode_offline_plan(
                store=store,
                episode_id=episode.episode_id,
                ci_refs=[self._service_ref()],
            )

            self.assertEqual(result.status, "DRY_RUN_PLAN")
            self.assertFalse(result.live_verified)
            self.assertIn("not verified against iTop", result.reason)
            self.assertEqual(result.mutating_calls, 0)
            self.assertEqual(result.expected_ci_refs[0]["ref"], "MFHDockerService::93")

    def test_complete_episode_replay_confirms_existing_incident_and_link_without_create(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            store = self._store(Path(tmp))
            episode = self._episode(store)
            marker = episode_marker(episode.episode_id)
            client = FakeItopClient()
            incident_ref = client.add_incident(marker)
            client.add_ci("MFHDockerService::93", name="monitoring_prometheus")
            client.add_link(incident_ref, "MFHDockerService::93")

            result = replay_episode(
                store=store,
                client=client,
                episode_id=episode.episode_id,
                config=self._config(apply=False),
                ci_refs=[self._service_ref()],
            )

            self.assertEqual(result.status, "COMPLETE")
            self.assertEqual(result.mutating_calls, 0)
            self.assertEqual(client.create_calls, 0)
            self.assertEqual(client.link_create_calls, 0)

    def test_partial_links_stay_pending_until_all_expected_links_are_verified(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            store = self._store(Path(tmp))
            episode = self._episode(store)
            client = FakeItopClient()
            client.add_ci("MFHDockerStack::74", name="Stack monitoring")
            client.add_ci("MFHDockerService::93", name="monitoring_prometheus", org_id="2")

            result = replay_episode(
                store=store,
                client=client,
                episode_id=episode.episode_id,
                config=self._config(apply=True),
                ci_refs=[self._stack_ref(), self._service_ref()],
            )

            self.assertEqual(result.status, "LINKS_PENDING")
            self.assertEqual(client.create_calls, 1)
            self.assertEqual(client.link_create_calls, 1)
            statuses = [item["status"] for item in result.link_results or []]
            self.assertEqual(statuses, ["CONFIRMED", "CONFLICT"])

    def test_uncertain_incident_intent_blocks_blind_retry(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            store = self._store(Path(tmp))
            episode = self._episode(store)
            store.record_outcome(
                episode.episode_id,
                "UNCERTAIN",
                {
                    "reason": "timeout after create",
                    "incident_create_maybe_sent": True,
                },
            )
            client = FakeItopClient()

            result = replay_episode(
                store=self._store(Path(tmp)),
                client=client,
                episode_id=episode.episode_id,
                config=self._config(apply=True),
                ci_refs=[self._service_ref()],
            )

            self.assertEqual(result.status, "UNCERTAIN")
            self.assertEqual(client.create_calls, 0)
            self.assertEqual(client.link_create_calls, 0)

    def test_corrupt_or_truncated_ledger_fails_before_any_itop_call(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            store = self._store(root)
            episode = self._episode(store)
            store.record_outcome(episode.episode_id, "PENDING", {"reason": "diagnostic"})
            lines = (root / "ledger.jsonl").read_text(encoding="utf-8").splitlines()
            (root / "ledger.jsonl").write_text("\n".join(lines[:-1]) + "\n", encoding="utf-8")
            client = FakeItopClient()

            with self.assertRaises(IncidentLedgerError):
                replay_episode(
                    store=self._store(root),
                    client=client,
                    episode_id=episode.episode_id,
                    config=self._config(apply=True),
                    ci_refs=[self._service_ref()],
                )

            self.assertEqual(client.calls, [])

    def test_changed_ci_mapping_conflicts_before_live_reads(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            store = self._store(root)
            episode = self._episode(store)
            marker = episode_marker(episode.episode_id)
            client = FakeItopClient()
            incident_ref = client.add_incident(marker)
            client.add_ci("MFHDockerService::93", name="monitoring_prometheus")
            client.add_link(incident_ref, "MFHDockerService::93")

            first = replay_episode(
                store=store,
                client=client,
                episode_id=episode.episode_id,
                config=self._config(apply=False),
                ci_refs=[self._service_ref()],
            )
            calls_after_first = len(client.calls)
            changed = replay_episode(
                store=self._store(root),
                client=client,
                episode_id=episode.episode_id,
                config=self._config(apply=False),
                ci_refs=[self._stack_ref()],
            )

            self.assertEqual(first.status, "COMPLETE")
            self.assertEqual(changed.status, "CONFLICT")
            self.assertIn("current CI mapping", changed.reason)
            self.assertEqual(len(client.calls), calls_after_first)
            self.assertEqual(client.create_calls, 0)
            self.assertEqual(client.link_create_calls, 0)

    def test_concurrent_replay_apply_uses_adapter_serialization(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            store = self._store(root)
            episode = self._episode(store)
            client = FakeItopClient()
            client.add_ci("MFHDockerService::93", name="monitoring_prometheus")
            statuses: list[str] = []

            def worker() -> None:
                result = replay_episode(
                    store=self._store(root),
                    client=client,
                    episode_id=episode.episode_id,
                    config=self._config(apply=True),
                    ci_refs=[self._service_ref()],
                )
                statuses.append(result.status)

            threads = [threading.Thread(target=worker) for _ in range(5)]
            for thread in threads:
                thread.start()
            for thread in threads:
                thread.join()

            self.assertEqual(set(statuses), {"COMPLETE"})
            self.assertEqual(client.create_calls, 1)
            self.assertEqual(client.link_create_calls, 1)

    def test_unknown_episode_fails_closed(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            client = FakeItopClient()
            with self.assertRaisesRegex(IncidentLedgerError, "unknown episode_id"):
                replay_episode(
                    store=self._store(Path(tmp)),
                    client=client,
                    episode_id="00000000-0000-4000-8000-000000000000",
                    config=self._config(apply=False),
                )
            self.assertEqual(client.calls, [])

    def test_main_default_without_itop_credentials_returns_offline_plan(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            store = self._store(Path(tmp))
            episode = self._episode(store)
            env = {
                key: value
                for key, value in os.environ.items()
                if not key.startswith("ITOP_") and not key.startswith("AI_AGENT_ITOP")
            }
            env.pop("AI_AGENT_PATHB_ITOP_AUTH_TOKEN", None)
            env.pop("AI_AGENT_PATHB_ITOP_READ_AUTH_TOKEN", None)
            with patch.dict(os.environ, env, clear=True), patch.object(
                incident_replay,
                "IncidentEpisodeStore",
                return_value=self._store(Path(tmp)),
            ), patch.object(
                incident_replay,
                "build_pathb_itop_client_from_env",
                side_effect=AssertionError("offline replay must not build iTop client"),
            ):
                output = StringIO()
                with redirect_stdout(output):
                    code = incident_replay.main(["--episode-id", episode.episode_id, "--json"])

            payload = __import__("json").loads(output.getvalue())
            self.assertEqual(code, 0)
            self.assertEqual(payload["status"], "DRY_RUN_PLAN")
            self.assertFalse(payload["live_verified"])
            self.assertEqual(payload["mutating_calls"], 0)

    def test_main_default_with_create_intent_returns_uncertain_without_itop(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            store = self._store(root)
            episode = self._episode(store)
            store.record_intent(
                episode.episode_id,
                "CREATE_INCIDENT",
                {"title": "Would create", "description": "intent only"},
            )
            env = {
                key: value
                for key, value in os.environ.items()
                if not key.startswith("ITOP_") and not key.startswith("AI_AGENT_ITOP")
            }
            env.pop("AI_AGENT_PATHB_ITOP_AUTH_TOKEN", None)
            env.pop("AI_AGENT_PATHB_ITOP_READ_AUTH_TOKEN", None)
            with patch.dict(os.environ, env, clear=True), patch.object(
                incident_replay,
                "IncidentEpisodeStore",
                return_value=self._store(root),
            ), patch.object(
                incident_replay,
                "build_pathb_itop_client_from_env",
                side_effect=AssertionError("offline uncertain replay must not build iTop client"),
            ), patch.object(
                incident_replay,
                "_build_pathb_read_client_from_env",
                side_effect=AssertionError("offline uncertain replay must not build read client"),
            ):
                output = StringIO()
                with redirect_stdout(output):
                    code = incident_replay.main(["--episode-id", episode.episode_id, "--json"])

            payload = __import__("json").loads(output.getvalue())
            self.assertEqual(code, 3)
            self.assertEqual(payload["status"], "UNCERTAIN")
            self.assertFalse(payload["live_verified"])
            self.assertEqual(payload["mutating_calls"], 0)
            self.assertIn("uncertain write intent", payload["reason"])

    def test_main_apply_partial_links_returns_nonzero(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            store = self._store(root)
            episode = self._episode(store)
            client = FakeItopClient()
            client.add_ci("MFHDockerStack::74", name="Stack monitoring")
            client.add_ci("MFHDockerService::93", name="monitoring_prometheus", org_id="2")
            env = {
                "DRY_RUN": "false",
                "AI_AGENT_INCIDENT_MODE": "apply",
                "AI_AGENT_ITOP_ORG_ID": "1",
                "AI_AGENT_ITOP_BASE_URL": "http://itop.example",
                "AI_AGENT_PATHB_ITOP_AUTH_TOKEN": "token-for-test",
            }
            with patch.dict(os.environ, env, clear=True), patch.object(
                incident_replay,
                "IncidentEpisodeStore",
                return_value=self._store(root),
            ), patch.object(
                incident_replay,
                "build_pathb_itop_client_from_env",
                return_value=client,
            ):
                output = StringIO()
                with redirect_stdout(output):
                    code = incident_replay.main(["--episode-id", episode.episode_id, "--apply", "--json"])

            payload = __import__("json").loads(output.getvalue())
            self.assertEqual(code, 2)
            self.assertEqual(payload["status"], "LINKS_PENDING")
            self.assertEqual(client.create_calls, 1)
            self.assertEqual(client.link_create_calls, 1)


if __name__ == "__main__":
    unittest.main()
