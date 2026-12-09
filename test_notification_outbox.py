"""Crash/restart and transport-custody tests. Every external client is a fake."""
from __future__ import annotations

import json
import os
import subprocess
import sys
import tempfile
import threading
import unittest
from pathlib import Path
from unittest.mock import patch

from test_incident_adapter import FakeItopClient, _analysis, _cluster
from swarm_agent.incident_adapter import (
    IncidentAdapterConfig, IncidentMutationOutcomeError, ensure_incident,
    ensure_incident_and_links, episode_marker,
)
from swarm_agent.incident_ledger import IncidentEpisodeStore, IncidentLedgerError, notification_event_id
from swarm_agent.incident_notifications import (
    TransportOutcome, deliver_notification, inspect_notification,
    plan_incident_notification, reconcile_notification,
)


class Crash(BaseException):
    """Simulate process death, bypassing normal exception/outcome handling."""


class FakeTransport:
    def __init__(self, outcome=TransportOutcome.ACCEPTED):
        self.outcome = outcome
        self.send_calls = []
        self.query_calls = []

    def send(self, payload, *, idempotency_key):
        self.send_calls.append((dict(payload), idempotency_key))
        if isinstance(self.outcome, BaseException):
            raise self.outcome
        return self.outcome

    def reconcile(self, payload, *, idempotency_key, attempt):
        self.query_calls.append((dict(payload), idempotency_key, attempt))
        if isinstance(self.outcome, BaseException):
            raise self.outcome
        return self.outcome


class OutboxTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        self.store = self.new_store()
        self.cluster = _cluster()
        self.analysis = _analysis()
        self.client = FakeItopClient()
        self.episode = self.store.get_or_create_episode(self.cluster, self.analysis, trigger='cron')
        self.transport = FakeTransport()
        self.event_id = notification_event_id(self.episode.episode_id, 'Incident::1')
        for name in ('socket.socket.connect', 'urllib.request.urlopen', 'smtplib.SMTP'):
            guard = patch(name, side_effect=AssertionError('network forbidden'))
            guard.start()
            self.addCleanup(guard.stop)

    def new_store(self):
        return IncidentEpisodeStore(state_path=self.root/'state', ledger_path=self.root/'audit', lock_path=self.root/'lock')

    def create(self, *, opt_in=True, apply=True, links=False):
        fn = ensure_incident_and_links if links else ensure_incident
        return fn(client=self.client, store=self.store, episode=self.episode,
            cluster=self.cluster, analysis=self.analysis,
            config=IncidentAdapterConfig(org_id='1', apply=apply, plan_notifications=opt_in))

    def inspect(self):
        return inspect_notification(store=self.store, episode_id=self.episode.episode_id, event_id=self.event_id)

    def deliver(self, attempt=0):
        return deliver_notification(store=self.store, episode_id=self.episode.episode_id,
            event_id=self.event_id, expected_attempt=attempt, transport=self.transport)

    def reconcile(self, attempt=1):
        return reconcile_notification(store=self.store, episode_id=self.episode.episode_id,
            event_id=self.event_id, expected_attempt=attempt, transport=self.transport)

    def records(self):
        return [json.loads(line) for line in self.store.ledger_path.read_text().splitlines()]

    def test_atomic_confirmation_survives_no_planner_and_later_lookup(self):
        result = self.create()
        self.assertTrue(result.newly_created)
        self.assertEqual(self.inspect()['state'], 'PENDING')
        record = [r for r in self.records() if r['event'] == 'INCIDENT_CONFIRMED'][-1]
        self.assertEqual(record['notification_plan']['event_id'], self.event_id)
        self.assertFalse(any(r['event'] == 'NOTIFICATION_PLANNED' for r in self.records()))
        self.store = self.new_store()
        self.assertFalse(self.create().newly_created)
        self.assertEqual(self.deliver(), 'ACCEPTED_BY_TRANSPORT')
        self.assertEqual(self.deliver(1), 'BLOCKED')
        self.assertEqual(len(self.transport.send_calls), 1)

    def test_positive_ack_payload_and_incident_state_unchanged(self):
        self.create(links=True)
        with self.store.locked():
            before = self.store.get_episode_locked(self.episode.episode_id).status
        self.assertEqual(before, 'LINKS_PENDING')
        self.assertEqual(self.deliver(), 'ACCEPTED_BY_TRANSPORT')
        payload, key = self.transport.send_calls[0]
        self.assertEqual(payload, {'event_id': self.event_id, 'incident_ref': 'Incident::1',
            'event_type': 'incident_created', 'severity': 'critical'})
        self.assertEqual(key, self.event_id)
        with self.store.locked():
            self.assertEqual(self.store.get_episode_locked(self.episode.episode_id).status, before)

    def test_opt_in_default_and_existing_do_not_backfill(self):
        self.create(opt_in=False)
        before = self.store.ledger_path.read_bytes()
        self.assertFalse(self.create().newly_created)
        self.assertEqual(self.deliver(), 'BLOCKED')
        self.assertEqual(self.transport.send_calls, [])
        self.assertNotIn(b'notification_plan', before)
        self.assertNotIn(b'notification_plan', self.store.ledger_path.read_bytes())

    def test_preexisting_remote_incident_and_dry_run_excluded(self):
        self.assertEqual(self.create(apply=False).status, 'DRY_RUN')
        self.client.add_incident(episode_marker(self.episode.episode_id))
        self.assertFalse(self.create().newly_created)
        self.assertEqual(self.deliver(), 'BLOCKED')

    def test_uncertain_itop_create_and_lookup_never_enroll(self):
        self.client.create_exception_after_store = TimeoutError()
        self.assertEqual(self.create().status, 'UNCERTAIN')
        self.client.create_exception_after_store = None
        self.assertFalse(self.create().newly_created)
        self.assertEqual(self.deliver(), 'BLOCKED')

    def test_atomic_failure_before_state_commit_leaves_no_sendable_event(self):
        original = self.store.record_outcome_locked
        def fail(episode_id, status, fields, **kwargs):
            if status == 'INCIDENT_CONFIRMED':
                raise IncidentLedgerError('crash before confirmation commit')
            return original(episode_id, status, fields, **kwargs)
        with patch.object(self.store, 'record_outcome_locked', side_effect=fail):
            with self.assertRaises(IncidentMutationOutcomeError): self.create()
        self.assertEqual(self.deliver(), 'BLOCKED')
        # Remote side may exist but replay cannot silently reconstruct eligibility.
        self.assertFalse(self.create().newly_created)
        self.assertEqual(self.deliver(), 'BLOCKED')

    def test_atomic_failure_between_state_and_audit_blocks_all_recovery(self):
        original = self.store._append_event
        def fail(event, **kwargs):
            if event['event'] == 'INCIDENT_CONFIRMED':
                raise IncidentLedgerError('audit unavailable')
            original(event, **kwargs)
        with patch.object(self.store, '_append_event', side_effect=fail):
            with self.assertRaises(IncidentMutationOutcomeError): self.create()
        self.assertEqual(self.deliver(), 'BLOCKED')
        self.assertEqual(self.reconcile(), 'BLOCKED')
        self.assertEqual(self.transport.send_calls, [])

    def test_atomic_final_write_failure_recovers_durable_pair(self):
        original = self.store._write_state
        def fail(state):
            ep = state['episodes'][self.episode.episode_id]
            if ep.get('notification_outbox') and 'pending_audit_event' not in state:
                raise IncidentLedgerError('final write failed')
            original(state)
        with patch.object(self.store, '_write_state', side_effect=fail):
            with self.assertRaises(IncidentMutationOutcomeError): self.create()
        self.store = self.new_store()
        self.assertEqual(self.inspect()['state'], 'PENDING')
        self.assertEqual(self.deliver(), 'ACCEPTED_BY_TRANSPORT')

    def test_crash_after_sending_intent_before_sender_needs_reconciliation(self):
        self.create()
        original = self.store.transition_notification_locked
        def crash(*args, **kwargs):
            result = original(*args, **kwargs)
            if kwargs['operation'] == 'START': raise Crash()
            return result
        with patch.object(self.store, 'transition_notification_locked', side_effect=crash):
            with self.assertRaises(Crash): self.deliver()
        self.assertEqual(self.transport.send_calls, [])
        self.assertEqual(self.inspect()['state'], 'SENDING_INTENT')
        self.assertEqual(self.deliver(1), 'BLOCKED')
        self.transport.outcome = TransportOutcome.UNKNOWN
        self.assertEqual(self.reconcile(), 'UNCERTAIN')
        self.transport.outcome = TransportOutcome.DEFINITELY_NOT_SENT
        self.assertEqual(self.reconcile(), 'PENDING')
        self.assertEqual(self.transport.send_calls, [])
        self.transport.outcome = TransportOutcome.ACCEPTED
        self.assertEqual(self.deliver(1), 'ACCEPTED_BY_TRANSPORT')

    def test_crash_after_possible_send_survives_actual_process_restart(self):
        self.create()
        self.transport.outcome = Crash()
        with self.assertRaises(Crash): self.deliver()
        self.assertEqual(len(self.transport.send_calls), 1)
        # A fresh Python process cannot invoke send for an unresolved attempt.
        script = '''
from swarm_agent.incident_ledger import IncidentEpisodeStore
from swarm_agent.incident_notifications import deliver_notification
from pathlib import Path
import sys
root, episode, event = sys.argv[1:]
store = IncidentEpisodeStore(state_path=Path(root)/'state', ledger_path=Path(root)/'audit', lock_path=Path(root)/'lock')
class ForbiddenSender:
    def send(self, *args, **kwargs): raise AssertionError('duplicate send')
assert deliver_notification(store=store, episode_id=episode, event_id=event, expected_attempt=1, transport=ForbiddenSender()) == 'BLOCKED'
'''
        env = dict(os.environ, PYTHONPATH=str(Path(__file__).parent))
        subprocess.run([sys.executable, '-c', script, str(self.root), self.episode.episode_id, self.event_id],
                       env=env, check=True, timeout=15)
        self.transport.outcome = TransportOutcome.ACCEPTED
        self.assertEqual(self.reconcile(), 'ACCEPTED_BY_TRANSPORT')
        self.assertEqual(len(self.transport.send_calls), 1)

    def test_timeout_unknown_and_ambiguous_success_never_resend(self):
        self.create()
        self.transport.outcome = TimeoutError('private text must never persist')
        self.assertEqual(self.deliver(), 'UNCERTAIN')
        self.assertEqual(self.deliver(1), 'BLOCKED')
        self.transport.outcome = {'status': 200}
        self.assertEqual(self.reconcile(), 'UNCERTAIN')
        self.assertNotIn(b'private text', self.store.ledger_path.read_bytes())
        self.assertEqual(len(self.transport.send_calls), 1)

    def test_definitely_not_sent_requires_another_explicit_attempt(self):
        self.create()
        self.transport.outcome = TransportOutcome.DEFINITELY_NOT_SENT
        self.assertEqual(self.deliver(), 'PENDING')
        self.assertEqual(len(self.transport.send_calls), 1)
        self.assertEqual(self.deliver(), 'BLOCKED')  # stale attempt selection
        self.transport.outcome = TransportOutcome.ACCEPTED
        self.assertEqual(self.deliver(1), 'ACCEPTED_BY_TRANSPORT')
        self.assertEqual(len(self.transport.send_calls), 2)

    def test_ack_persistence_failure_does_not_repeat_send(self):
        self.create()
        original = self.store._append_event
        def fail(event, **kwargs):
            if event.get('state') == 'ACCEPTED_BY_TRANSPORT':
                raise IncidentLedgerError('cannot persist ack')
            original(event, **kwargs)
        with patch.object(self.store, '_append_event', side_effect=fail):
            self.assertEqual(self.deliver(), 'BLOCKED')
        self.assertEqual(self.deliver(1), 'BLOCKED')
        self.assertEqual(self.reconcile(), 'BLOCKED')
        self.assertEqual(len(self.transport.send_calls), 1)

    def test_crash_before_ack_write_leaves_reconcilable_sending_intent(self):
        self.create()
        original = self.store.transition_notification_locked
        def fail(*args, **kwargs):
            if kwargs['operation'] == 'RESULT': raise Crash()
            return original(*args, **kwargs)
        with patch.object(self.store, 'transition_notification_locked', side_effect=fail):
            with self.assertRaises(Crash): self.deliver()
        self.assertEqual(self.inspect()['state'], 'SENDING_INTENT')
        self.assertEqual(self.reconcile(), 'ACCEPTED_BY_TRANSPORT')
        self.assertEqual(len(self.transport.send_calls), 1)

    def test_unavailable_ledger_prevents_sender(self):
        self.create()
        with patch.object(self.store, '_write_state', side_effect=IncidentLedgerError('unavailable')):
            self.assertEqual(self.deliver(), 'BLOCKED')
        self.assertEqual(self.transport.send_calls, [])

    def test_state_audit_payload_and_history_tampering(self):
        self.create()
        original_state = self.store.state_path.read_bytes()
        original_audit = self.store.ledger_path.read_bytes()
        for kind in ('json', 'audit', 'remove_audit', 'unknown_version'):
            with self.subTest(kind=kind):
                self.store.state_path.write_bytes(original_state)
                self.store.ledger_path.write_bytes(original_audit)
                if kind == 'json':
                    state = json.loads(original_state)
                    state['episodes'][self.episode.episode_id]['notification_outbox'][self.event_id]['state'] = 'ACCEPTED_BY_TRANSPORT'
                    self.store.state_path.write_text(json.dumps(state))
                elif kind == 'remove_audit':
                    self.store.ledger_path.unlink()
                else:
                    records = self.records()
                    record = records[-1]
                    if kind == 'audit': record['notification_plan']['severity'] = 'warning'
                    else: record['notification_plan']['outbox_version'] = 999
                    self.store.ledger_path.write_text('\n'.join(json.dumps(r) for r in records)+'\n')
                self.assertEqual(self.deliver(), 'BLOCKED')
        self.assertEqual(self.transport.send_calls, [])

    def test_malformed_json_or_audit_blocks_without_network(self):
        self.create()
        original_state = self.store.state_path.read_bytes()
        original_audit = self.store.ledger_path.read_bytes()
        for path, content in ((self.store.state_path, b'[]'),
                              (self.store.state_path, b'{invalid'),
                              (self.store.state_path, bytes([255])),
                              (self.store.ledger_path, b'[]\n')):
            with self.subTest(path=path, content=content):
                self.store.state_path.write_bytes(original_state)
                self.store.ledger_path.write_bytes(original_audit)
                path.write_bytes(content)
                self.assertEqual(self.deliver(), 'BLOCKED')
        self.assertEqual(self.transport.send_calls, [])

    def test_deleted_intermediate_transition_is_detected(self):
        self.create()
        self.assertEqual(self.deliver(), 'ACCEPTED_BY_TRANSPORT')
        records = [r for r in self.records() if r.get('operation') != 'START']
        self.store.ledger_path.write_text('\n'.join(json.dumps(r) for r in records)+'\n')
        with self.assertRaises(IncidentLedgerError): self.inspect()

    def test_simultaneous_cron_webhook_create_and_send(self):
        barrier = threading.Barrier(2)
        results = []
        def run(trigger):
            barrier.wait()
            store = self.new_store()
            episode = store.get_or_create_episode(self.cluster, self.analysis, trigger=trigger)
            ensure_incident(client=self.client, store=store, episode=episode,
                cluster=self.cluster, analysis=self.analysis,
                config=IncidentAdapterConfig(org_id='1', apply=True, plan_notifications=True))
            results.append(deliver_notification(store=store, episode_id=episode.episode_id,
                event_id=self.event_id, expected_attempt=0, transport=self.transport))
        threads = [threading.Thread(target=run, args=(trigger,)) for trigger in ('cron','webhook')]
        for thread in threads: thread.start()
        for thread in threads: thread.join(timeout=15)
        self.assertCountEqual(results, ['ACCEPTED_BY_TRANSPORT', 'BLOCKED'])
        self.assertEqual(self.client.create_calls, 1)
        self.assertEqual(len(self.transport.send_calls), 1)

    def test_legacy_intent_is_not_enrolled_or_modified(self):
        result = self.create(opt_in=False)
        with self.store.locked():
            state = self.store._load_state()
            payload = {'incident_ref': result.incident_ref, 'severity': 'critical', 'event_type': 'incident_created'}
            state['episodes'][self.episode.episode_id]['notification_intents'] = {self.event_id: payload}
            self.store._commit_state_and_event(state, {'event': 'NOTIFICATION_PLANNED',
                'episode_id': self.episode.episode_id, 'event_id': self.event_id, **payload})
        before_state, before_audit = self.store.state_path.read_bytes(), self.store.ledger_path.read_bytes()
        self.assertEqual(self.deliver(), 'BLOCKED')
        self.assertEqual(plan_incident_notification(result=result, store=self.store, dry_run=False).status, 'DUPLICATE')
        self.assertEqual(self.store.state_path.read_bytes(), before_state)
        self.assertEqual(self.store.ledger_path.read_bytes(), before_audit)

    def test_only_exact_authorized_event_and_attempt_can_be_reconciled(self):
        self.create()
        self.assertEqual(self.reconcile(0), 'BLOCKED')  # pending is not an uncertain send
        self.transport.outcome = TimeoutError()
        self.assertEqual(self.deliver(), 'UNCERTAIN')
        self.assertEqual(self.reconcile(0), 'BLOCKED')
        self.assertEqual(deliver_notification(store=self.store, episode_id=self.episode.episode_id,
            event_id='f'*64, expected_attempt=1, transport=self.transport), 'BLOCKED')
        self.assertEqual(self.transport.query_calls, [])

    def test_severity_and_nonconfirmed_states(self):
        for severity in ('critical', 'warning', 'info'):
            with self.subTest(severity=severity):
                cluster = _cluster()
                cluster.origin_host = severity
                analysis = _analysis(severity)
                ep = self.store.get_or_create_episode(cluster, analysis, trigger='cron')
                result = ensure_incident(client=self.client, store=self.store, episode=ep,
                    cluster=cluster, analysis=analysis,
                    config=IncidentAdapterConfig(org_id='1', apply=True, plan_notifications=True))
                event_id = notification_event_id(ep.episode_id, result.incident_ref)
                if severity == 'info':
                    with self.assertRaises(IncidentLedgerError):
                        inspect_notification(store=self.store, episode_id=ep.episode_id, event_id=event_id)
                else:
                    self.assertEqual(inspect_notification(store=self.store, episode_id=ep.episode_id,
                        event_id=event_id)['severity'], severity)
        for status in ('PENDING','UNCERTAIN','CONFLICT'):
            with self.subTest(status=status), self.store.locked():
                with self.assertRaises(IncidentLedgerError):
                    self.store.record_outcome_locked(self.episode.episode_id, status,
                        {'source':'post_create_reread','incident_ref':'Incident::999'}, notification_opt_in=True)

    def test_exceptional_retry_cannot_opt_in(self):
        with self.store.locked(), self.assertRaises(IncidentLedgerError):
            self.store.record_outcome_locked(self.episode.episode_id, 'INCIDENT_CONFIRMED',
                {'source': 'post_create_reread', 'incident_ref':'Incident::1', 'attempt_number':2},
                notification_opt_in=True)


if __name__ == '__main__':
    unittest.main()
