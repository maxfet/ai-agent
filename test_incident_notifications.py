"""Synthetic end-to-end adapter/ledger planning; never uses a real iTop client."""
from __future__ import annotations

import json
import tempfile
import threading
import unittest
from dataclasses import asdict, replace
from pathlib import Path
from unittest.mock import patch

from test_incident_adapter import FakeItopClient, _analysis, _cluster
from swarm_agent.incident_adapter import (
    IncidentAdapterConfig, ensure_incident, ensure_incident_and_links, episode_marker,
)
from swarm_agent.incident_ledger import IncidentEpisodeStore, IncidentLedgerError
from swarm_agent.incident_notifications import plan_incident_notification


class NotificationTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        root = Path(self.tmp.name)
        self.store = IncidentEpisodeStore(state_path=root / 'state.json',
            ledger_path=root / 'audit.jsonl', lock_path=root / 'lock')
        self.client = FakeItopClient()
        self.cluster = _cluster()
        self.analysis = _analysis()
        self.episode = self.store.get_or_create_episode(self.cluster, self.analysis, trigger='cron')
        # Any accidental real network/SMTP call is a test failure.
        for target in ('socket.socket.connect', 'urllib.request.urlopen', 'smtplib.SMTP'):
            guard = patch(target, side_effect=AssertionError('network forbidden'))
            guard.start()
            self.addCleanup(guard.stop)

    def create(self, *, links=False, apply=True):
        fn = ensure_incident_and_links if links else ensure_incident
        return fn(client=self.client, store=self.store, episode=self.episode,
                  cluster=self.cluster, analysis=self.analysis,
                  config=IncidentAdapterConfig(org_id='1', apply=apply))

    def plan(self, result, **kwargs):
        return plan_incident_notification(result=result, store=self.store, dry_run=False, **kwargs)

    def events(self):
        return [json.loads(line) for line in self.store.ledger_path.read_text().splitlines()]

    def test_first_create_readback_and_restart_dedup(self):
        result = self.create()
        self.assertTrue(result.newly_created)
        decision = self.plan(result)
        self.assertEqual(decision.status, 'PLANNED')
        self.assertEqual(set(asdict(decision.candidate)),
                         {'event_id', 'episode_id', 'event_type', 'incident_ref', 'severity'})
        self.store = IncidentEpisodeStore(state_path=self.store.state_path,
            ledger_path=self.store.ledger_path, lock_path=self.store.lock_path)
        self.assertEqual(self.plan(result).status, 'DUPLICATE')
        self.assertEqual(len([r for r in self.events() if r['event'] == 'NOTIFICATION_PLANNED']), 1)

    def test_existing_and_reused_episode_do_not_backfill(self):
        self.client.add_incident(episode_marker(self.episode.episode_id))
        result = self.create()
        self.assertFalse(result.newly_created)
        self.assertEqual(self.plan(result).status, 'INELIGIBLE')
        reused = self.store.get_or_create_episode(self.cluster, self.analysis, trigger='webhook')
        self.assertEqual(reused.episode_id, self.episode.episode_id)
        self.assertEqual(self.plan(self.create()).status, 'INELIGIBLE')
        # A caller's assertion alone cannot override lookup provenance.
        self.assertEqual(self.plan(replace(result, newly_created=True)).status, 'BLOCKED')

    def test_links_pending_still_plans(self):
        result = self.create(links=True)
        self.assertEqual(result.status, 'LINKS_PENDING')
        self.assertEqual(self.plan(result).status, 'PLANNED')
        with self.store.locked():
            self.assertEqual(self.store.get_episode_locked(self.episode.episode_id).status, 'LINKS_PENDING')

    def test_uncertain_create_and_replay_excluded(self):
        self.client.create_exception_after_store = TimeoutError()
        result = self.create()
        self.assertEqual(result.status, 'UNCERTAIN')
        self.assertEqual(self.plan(result).status, 'INELIGIBLE')
        self.client.create_exception_after_store = None
        self.assertEqual(self.plan(self.create()).status, 'INELIGIBLE')
        self.assertEqual(self.client.create_calls, 1)

    def test_dry_run_and_unconfirmed_states_excluded(self):
        self.assertEqual(self.plan(self.create(apply=False)).status, 'INELIGIBLE')
        result = self.create()
        self.assertEqual(plan_incident_notification(result=result, store=self.store).status, 'INELIGIBLE')
        for status in ('PENDING', 'UNCERTAIN', 'CONFLICT', 'DRY_RUN'):
            self.assertEqual(self.plan(replace(result, status=status)).status, 'INELIGIBLE')
        for ref in (None, 'Incident::0', 'Person::1', 'Incident::1 secret'):
            self.assertEqual(self.plan(replace(result, incident_ref=ref)).status, 'INELIGIBLE')

    def test_missing_configuration_and_complete_links(self):
        missing = ensure_incident(client=self.client, store=self.store, episode=self.episode,
            cluster=self.cluster, analysis=self.analysis,
            config=IncidentAdapterConfig(org_id=None, apply=True))
        self.assertEqual(self.plan(missing).status, 'INELIGIBLE')
        self.assertEqual(self.client.create_calls, 0)
        self.client.add_ci('MFHDockerStack::74', name='Stack monitoring')
        self.client.add_ci('MFHDockerService::93', name='monitoring_prometheus')
        result = self.create(links=True)
        self.assertEqual(result.status, 'COMPLETE')
        self.assertEqual(self.plan(result).status, 'PLANNED')

    def test_initial_state_failure_and_stale_result(self):
        result = self.create()
        with patch.object(self.store, '_write_state', side_effect=IncidentLedgerError('failed')):
            self.assertEqual(self.plan(result).status, 'BLOCKED')
        self.store.record_outcome(self.episode.episode_id, 'UNCERTAIN', {})
        self.assertEqual(self.plan(result).status, 'BLOCKED')

    def test_persistence_failure_before_and_after_audit(self):
        result = self.create()
        with patch.object(self.store, '_append_event', side_effect=IncidentLedgerError('failed')):
            decision = self.plan(result)
        self.assertEqual(decision.status, 'BLOCKED')
        self.assertIsNone(decision.candidate)
        self.assertEqual(self.plan(result).status, 'BLOCKED')

    def test_final_state_write_failure_returns_no_candidate(self):
        result = self.create()
        original = self.store._write_state
        calls = 0
        def fail_final(state):
            nonlocal calls
            calls += 1
            if calls == 2:
                raise IncidentLedgerError('failed final write')
            original(state)
        with patch.object(self.store, '_write_state', side_effect=fail_final):
            decision = self.plan(result)
        self.assertEqual(decision.status, 'BLOCKED')
        self.assertIsNone(decision.candidate)
        self.assertEqual(self.plan(result).status, 'DUPLICATE')

    def test_severity_policy(self):
        for severity, expected in [('critical', 'PLANNED'), ('warning', 'PLANNED'),
                                    ('info', 'LOG_ONLY'), ('unknown', 'BLOCKED')]:
            with self.subTest(severity=severity):
                # Separate episodes, using existing store's guarded outcome API is
                # not enough: severity comes from the actual creation metadata.
                root = Path(self.tmp.name) / severity
                store = IncidentEpisodeStore(state_path=root/'s', ledger_path=root/'a', lock_path=root/'l')
                analysis = _analysis(severity)
                episode = store.get_or_create_episode(self.cluster, analysis, trigger='cron')
                result = ensure_incident(client=FakeItopClient(), store=store, episode=episode,
                    cluster=self.cluster, analysis=analysis, config=IncidentAdapterConfig(org_id='1', apply=True))
                # Unknown severity can be rejected earlier by the adapter too.
                decision = plan_incident_notification(result=result, store=store, dry_run=False)
                self.assertEqual(decision.status, expected if severity != 'unknown' else 'INELIGIBLE')

    def test_simultaneous_triggers(self):
        result = self.create()
        barrier = threading.Barrier(2)
        decisions = []
        def run():
            barrier.wait()
            decisions.append(self.plan(result).status)
        threads = [threading.Thread(target=run) for _ in range(2)]
        for thread in threads: thread.start()
        for thread in threads: thread.join(timeout=10)
        self.assertCountEqual(decisions, ['PLANNED', 'DUPLICATE'])

    def test_missing_audit_or_tampered_intent_fails_closed(self):
        result = self.create()
        self.assertEqual(self.plan(result).status, 'PLANNED')
        state = json.loads(self.store.state_path.read_text())
        state['episodes'][self.episode.episode_id]['notification_intents'] = {}
        self.store.state_path.write_text(json.dumps(state))
        self.assertEqual(self.plan(result).status, 'BLOCKED')

    def test_exceptional_retry_provenance_excluded(self):
        result = self.create()
        self.store.record_outcome(self.episode.episode_id, 'INCIDENT_CONFIRMED',
            {'incident_ref': result.incident_ref, 'source': 'post_create_reread', 'attempt_number': 2})
        self.assertEqual(self.plan(result).status, 'BLOCKED')


if __name__ == '__main__':
    unittest.main()
