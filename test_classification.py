"""#844: offline classification coverage, suppression and failure boundaries.

Only synthetic events, temporary stores, fake iTop and mocked LLM/SMTP/Loki.
No credentials, provider calls, live replay or production writes.
"""
from __future__ import annotations

import asyncio
import json
import os
import sys
import tempfile
import threading
import time
import unittest
from concurrent.futures import ThreadPoolExecutor
from dataclasses import replace
from datetime import datetime, timezone
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch, Mock

sys.path.insert(0, str(Path(__file__).parent))
from swarm_agent import orchestrator as orch, catalog_updater as catalog, llm
from swarm_agent.incident_ledger import IncidentEpisodeStore
from swarm_agent.incident_adapter import IncidentAdapterConfig
from swarm_agent.sift import EventCluster, ingest, has_critical_signal
from test_incident_adapter import FakeItopClient, _analysis


def cluster(index=0, **kwargs):
    # Alphabetic distinct signatures survive normalization of volatile numbers.
    name = chr(97 + index // 26) + chr(97 + index % 26)
    t = datetime(2026, 12, 1, tzinfo=timezone.utc)
    c = EventCluster(
        'synthetic-node', 'investigate', 1, [f'backend {name} unavailable'], 10,
        source_type='docker', stack_name='monitoring',
        service_name='monitoring_prometheus', message_signature=f'backend {name} unavailable',
        source_first_seen=t, source_last_seen=t, source_timestamp_count=1,
    )
    return replace(c, **kwargs)


class ClassificationTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        root = Path(self.tmp.name)
        self.store = IncidentEpisodeStore(state_path=root/'state.json', ledger_path=root/'audit.jsonl', lock_path=root/'lock')
        self.health = SimpleNamespace(swarm_healthy=True)
        self.export = Mock()
        for p in (
            patch.dict(os.environ, {'DRY_RUN': 'true', 'AI_AGENT_INCIDENT_MODE': 'dry_run'}, clear=True),
            patch.object(orch, '_EPISODE_STORE', self.store),
            patch.object(orch, 'run_all_checks', return_value=self.health),
            patch.object(orch.verdict_exporter, 'export_verdict', self.export),
            patch.object(orch.email_client, 'send_run_summary'),
            patch.object(orch.alertmanager_client, 'create_silence', return_value=[]),
            patch.object(catalog, '_CATALOG_PATH', root/'catalog.json'),
            patch.object(catalog, 'upsert_reclassification_proposal'),
        ):
            p.start(); self.addCleanup(p.stop)

    def assert_accounted(self, r):
        self.assertEqual(r.processed, r.normal_op_added + r.log_only + r.incident_candidates + r.classification_pending)
        self.assertEqual(len(r.outcomes), r.processed)
        self.assertEqual(r.skipped_guardrail, 0)
        self.assertEqual(r.issues_opened, 0)
        self.assertNotIn('rate_limited', [o.get('verdict') for o in r.outcomes])

    def test_cron_and_webhook_24_unknown_warnings_ignore_all_legacy_quotas(self):
        for trigger in ('cron', 'webhook'):
            with self.subTest(trigger=trigger), patch.dict(os.environ, {
                'MAX_ISSUES_PER_RUN': '0', 'CRON_MAX_ISSUES_PER_RUN': '5', 'WEBHOOK_MAX_ISSUES_PER_RUN': '10',
            }), patch.object(orch, '_analyze', return_value=_analysis('warning')) as analyze:
                r = orch.run([cluster(i) for i in range(24)], trigger=trigger)
            self.assertEqual(analyze.call_count, 24)
            self.assertEqual(r.incident_candidates, 24)
            self.assertEqual(r.analyzed, 24)
            self.assertEqual(r.incident_confirmed, 0)
            self.assert_accounted(r)
        state = json.loads(self.store.state_path.read_text())
        self.assertEqual(len(state['episodes']), 24)  # second run reuses proposals

    def test_twenty_distinct_warning_creates_and_reuses_without_duplicate_or_outbox(self):
        fake = FakeItopClient()
        fake.add_ci('MFHDockerStack::10', name='Stack monitoring')
        fake.add_ci('MFHDockerService::93', name='monitoring_prometheus')
        with patch.dict(os.environ, {'DRY_RUN': 'false', 'AI_AGENT_INCIDENT_MODE': 'apply', 'AI_AGENT_ITOP_ORG_ID': '1'}), \
             patch.object(orch, 'build_pathb_itop_client_from_env', return_value=fake), \
             patch.object(orch, '_analyze', return_value=_analysis('warning')):
            first = orch.run([cluster(i) for i in range(20)])
            second = orch.run([cluster(i) for i in range(20)], trigger='webhook')
        self.assertEqual(fake.create_calls, 20)
        self.assertEqual(fake.link_create_calls, 40)
        self.assertEqual(first.incident_confirmed, 20)
        self.assertEqual(second.incident_reused, 20)
        self.assertEqual(first.incident_pending + second.incident_pending, 0)
        self.assert_accounted(first); self.assert_accounted(second)
        state = json.loads(self.store.state_path.read_text())
        self.assertNotIn('notification_outbox', json.dumps(state))
        self.assertFalse(IncidentAdapterConfig('1', apply=True).plan_notifications)

    def test_uncertain_after_remote_create_never_retried_and_batch_continues(self):
        fake = FakeItopClient()
        fake.create_exception_after_store = TimeoutError('synthetic timeout')
        with patch.dict(os.environ, {'DRY_RUN': 'false', 'AI_AGENT_INCIDENT_MODE': 'apply', 'AI_AGENT_ITOP_ORG_ID': '1'}), \
             patch.object(orch, 'build_pathb_itop_client_from_env', return_value=fake), \
             patch.object(orch, '_analyze', return_value=_analysis('warning')):
            first = orch.run([cluster()])
            second = orch.run([cluster(), cluster(1)])
        self.assertEqual(fake.create_calls, 2)  # two distinct episodes, not three
        self.assertEqual(first.incident_pending, 1)
        self.assertEqual(second.incident_pending, 2)
        self.assertEqual(second.outcomes[0]['reason'], 'uncertain_no_retry')
        self.assert_accounted(second)

    def test_persistence_failure_preserves_candidate_and_continues(self):
        with patch.object(orch, '_analyze', return_value=_analysis('warning')), \
             patch.object(self.store, 'get_or_create_episode', side_effect=OSError('synthetic')):
            r = orch.run([cluster(i) for i in range(22)])
        self.assertEqual(r.incident_pending, 22)
        self.assertEqual(r.incident_candidates, 22)
        self.assert_accounted(r)

    def test_mixed_failures_are_pending_never_benign_and_do_not_stop_batch(self):
        cases = [None, TimeoutError('synthetic'), replace(_analysis(), confidence=.2),
                 replace(_analysis(), classification_error='malformed_llm'),
                 replace(_analysis(), verdict='invented'), replace(_analysis(), severity='invented')]
        with patch.object(orch, '_analyze', side_effect=cases):
            r = orch.run([cluster(i) for i in range(len(cases))])
        self.assertEqual(r.classification_pending, len(cases))
        self.assertEqual(r.llm_failed, len(cases))
        self.assertEqual(r.incident_candidates + r.log_only + r.normal_op_added, 0)
        self.assert_accounted(r)
        self.assertTrue(all(c.kwargs['classification'] == 'classification_pending' for c in self.export.call_args_list))

    def test_critical_precedes_high_heuristic_and_bypasses_priority_six(self):
        urgent = cluster(1, noise_class='critical_kernel', heuristic_priority=1)
        with patch.object(orch, '_analyze', return_value=replace(_analysis('warning'), priority=1)) as analyze:
            r = orch.run([cluster(0, heuristic_priority=25), urgent])
        self.assertIs(analyze.call_args_list[0].args[0], urgent)
        self.assertEqual(r.incident_candidates, 1)
        self.assertEqual(r.log_only, 1)
        self.assert_accounted(r)

    def add_normal(self, c):
        for _ in range(2):
            catalog.add_normal_op_pattern(c.origin_host, 'synthetic_normal', 'expected synthetic event',
                c.noise_class, c.source_type, c.app, c.component, c.service_name, c.stack_name,
                c.message_signature, .9)

    def test_catalog_exact_context_two_confirmations_new_signature_and_critical_drift(self):
        c = cluster()
        catalog.add_normal_op_pattern(c.origin_host, 'normal', 'expected', c.noise_class,
            c.source_type, service_name=c.service_name, stack_name=c.stack_name,
            message_signature=c.message_signature, confidence=.9)
        self.assertIsNone(catalog.match_known_normal(c))
        self.add_normal(c)
        with patch.object(orch, '_analyze', return_value=_analysis('warning')) as analyze:
            r = orch.run([c, replace(c, app='different-app'), cluster(1),
                          replace(c, log_samples=['kernel panic: synthetic fault'])])
        self.assertEqual(r.known_normal, 1)
        self.assertEqual(analyze.call_count, 3)
        self.assertEqual(r.incident_candidates, 3)
        self.assert_accounted(r)
        # Broad legacy entries, missing source/identity/signature are not wildcards.
        catalog._CATALOG_PATH.write_text(json.dumps({'broad': {'confirmed_count': 99, 'noise_class': 'investigate'}}))
        self.assertIsNone(catalog.match_known_normal(c))

    def test_component_collision_cannot_confirm_another_context(self):
        c = cluster(app='same-app', component='component-a')
        self.add_normal(c)
        other = replace(c, component='component-b')
        self.assertIsNone(catalog.match_known_normal(other))
        catalog.add_normal_op_pattern(other.origin_host, 'normal', 'expected', other.noise_class,
            other.source_type, other.app, other.component, other.service_name, other.stack_name,
            other.message_signature, .9)
        self.assertIsNone(catalog.match_known_normal(other))
        self.assertIsNotNone(catalog.match_known_normal(c))

    def test_critical_normal_conflict_never_catalogued_or_silenced(self):
        for verdict in ('normal_operation', 'log_only'):
            for c in (cluster(noise_class='critical_kernel'), cluster()):
                with self.subTest(verdict=verdict, noise_class=c.noise_class), \
                     patch.object(orch, '_analyze', return_value=replace(_analysis(), verdict=verdict)):
                    r = orch.run([c])
                orch.alertmanager_client.create_silence.assert_not_called()
                self.assertFalse(catalog._CATALOG_PATH.exists())
                self.assertEqual(r.classification_pending, 1)
                self.assert_accounted(r)

    def test_safe_static_filter_and_llm_normal_log_only_keep_existing_routes(self):
        with patch.object(orch, '_analyze', side_effect=[replace(_analysis('info'), verdict='normal_operation'),
                                                       replace(_analysis('info'), verdict='log_only')]):
            r = orch.run([cluster(0, service_name='ai-agent_swarm-ai-agent'), cluster(1), cluster(2)])
        self.assertEqual(r.normal_op_added, 1)
        self.assertEqual(r.log_only, 2)
        orch.alertmanager_client.create_silence.assert_called_once()
        orch.email_client.send_run_summary.assert_called_once()
        self.assert_accounted(r)

    def test_self_verdict_quoting_critical_signature_does_not_make_feedback_loop(self):
        c = ingest([dict(origin_host='synthetic', noise_class='investigate',
            service_name='ai-agent_swarm-ai-agent', stack_name='ai-agent',
            message='AGENT_VERDICT message_signature: kernel panic')])[0]
        with patch.object(orch, '_analyze', return_value=replace(_analysis('info'), verdict='log_only')) as analyze:
            r = orch.run([c])
            self.assertEqual(r.log_only, 1)
            analyze.assert_not_called()
            self.assertFalse(has_critical_signal(c))
            # Genuine source severity/class is not suppressed by service identity.
            r = orch.run([replace(c, upstream_critical=True)])
            self.assertEqual(r.classification_pending, 1)
            analyze.assert_called_once()

    def test_concurrent_runs_serialized_without_dropping_admitted_clusters(self):
        active, peak = 0, 0
        lock = threading.Lock()
        def analyze(c):
            nonlocal active, peak
            with lock:
                active += 1; peak = max(peak, active)
            time.sleep(.002)
            with lock: active -= 1
            return replace(_analysis('info'), verdict='log_only')
        with patch.object(orch, '_analyze', side_effect=analyze):
            with ThreadPoolExecutor(max_workers=2) as pool:
                futures = [pool.submit(orch.run, [cluster(i) for i in range(24)], trigger=t) for t in ('cron', 'webhook')]
                results = [f.result(timeout=5) for f in futures]
        self.assertEqual(peak, 1)
        self.assertEqual(sum(r.analyzed for r in results), 48)
        self.assertGreater(max(r.queue_wait_seconds for r in results), 0)
        for r in results: self.assert_accounted(r)


class LLMValidationTests(unittest.TestCase):
    def response(self, content):
        return SimpleNamespace(choices=[SimpleNamespace(message=SimpleNamespace(content=content))],
                               usage=SimpleNamespace(prompt_tokens=30, completion_tokens=20))

    def test_malformed_schema_and_nonfinite_never_log_only_or_incident(self):
        base = dict(summary='synthetic', severity='warning', confidence=.9, root_cause='synthetic',
                    root_cause_description='Synthetic failure', impact_score=3, probability_score=4, verdict='incident')
        invalid = ['not JSON', '[]', '{}', json.dumps(dict(base, severity='bogus')),
                   json.dumps(dict(base, confidence=float('nan'))), json.dumps(dict(base, confidence=2)),
                   json.dumps(dict(base, impact_score=True)), json.dumps(dict(base, verdict='bogus')),
                   json.dumps(dict(base, root_cause=None))]
        for content in invalid:
            fake = Mock(); fake.chat.completions.create.return_value = self.response(content)
            with self.subTest(content=content), patch.object(llm, '_client', return_value=fake):
                analysis = llm._call_llm('synthetic', 'unchanged-model')
            self.assertEqual(analysis.verdict, 'classification_pending')
            self.assertEqual(analysis.classification_error, 'malformed_llm')
            self.assertIsNotNone(orch._classification_problem(analysis))
        fake.chat.completions.create.return_value = self.response(json.dumps(dict(base, confidence=.3)))
        with patch.object(llm, '_client', return_value=fake):
            analysis = llm._call_llm('synthetic', 'unchanged-model')
        self.assertEqual(analysis.classification_error, 'low_confidence')
        self.assertEqual(analysis.prompt_tokens, 30)

    def test_critical_signal_retained_beyond_sample_limit_and_not_hidden_by_benign_substring(self):
        events = [dict(origin_host='synthetic', noise_class='investigate', message='expected',
                       message_signature='same signature') for _ in range(11)]
        events[-1]['message'] = 'kernel panic: synthetic'
        self.assertTrue(has_critical_signal(ingest(events)[0]))
        events = [dict(origin_host='synthetic', noise_class='critical_kernel',
                       message='fwupd ffu_ kernel panic: synthetic')]
        self.assertEqual(len(ingest(events)), 1)

    def test_sdk_has_explicit_timeout_no_hidden_retry_and_preserves_source_severity(self):
        fake_openai = Mock()
        with patch.dict(sys.modules, {'openai': SimpleNamespace(OpenAI=fake_openai)}), \
             patch.dict(os.environ, {'OPENAI_API_KEY': 'synthetic-only'}):
            llm._client()
        fake_openai.assert_called_once_with(api_key='synthetic-only', timeout=45.0, max_retries=0)
        from swarm_agent.loki_client import _raw_event_from_loki_line
        e = _raw_event_from_loki_line({'severity': 'critical', 'origin_host': 'synthetic'},
                                     '{"message":"new unknown failure"}')
        self.assertTrue(has_critical_signal(ingest([e])[0]))

    def test_router_rejects_pending_and_low_confidence_even_with_apply_gate(self):
        from swarm_agent.incident_router import route_ai_finding
        with patch.dict(os.environ, {'AI_AGENT_INCIDENT_MODE': 'apply'}):
            for analysis in (replace(_analysis(), classification_error='malformed_llm'),
                             replace(_analysis(), confidence=.2),
                             replace(_analysis(), verdict='classification_pending')):
                self.assertEqual(route_ai_finding(cluster(), analysis)['route'], 'classification_pending')

    def test_summary_lists_pending_without_implying_success_or_issuing_gitea_reference(self):
        from swarm_agent.email_client import _build_message, InvestigateResult
        _, body = _build_message([InvestigateResult('synthetic', 'investigate', 1,
                                                    'classification_pending', root_cause='llm_unavailable')])
        self.assertIn('classification_pending', body)
        self.assertIn('llm_unavailable', body)
        self.assertNotIn('Issue aperte in Gitea', body)


class AsyncEntryTests(unittest.IsolatedAsyncioTestCase):
    async def test_daily_run_keeps_event_loop_responsive_and_schedule_unchanged(self):
        import swarm_agent.__main__ as app
        started, release = threading.Event(), threading.Event()
        def run(*a, **k):
            started.set(); self.assertTrue(release.wait(2))
        with patch.object(app, 'run_all_checks', return_value=SimpleNamespace(swarm_healthy=True)), \
             patch.object(app, 'query_classified_events', return_value=[{}]) as query, \
             patch.object(app.sift, 'ingest', return_value=[cluster()]), \
             patch.object(app.orchestrator, 'run', side_effect=run):
            task = asyncio.create_task(app.run_daily())
            try:
                for _ in range(100):
                    if started.is_set(): break
                    await asyncio.sleep(.001)
                self.assertTrue(started.is_set())
                await asyncio.sleep(.001)  # event loop still usable during classification
            finally:
                release.set(); await task
        query.assert_awaited_once_with(window_hours=24)
        self.assertEqual((app.CRON_HOUR, app.CRON_MINUTE), (7, 0))

    async def test_webhook_exposes_pending_counts_and_preserves_legacy_fields(self):
        import swarm_agent.__main__ as app
        app._RECENT_WEBHOOKS.clear()
        class Request:
            async def json(self):
                return {'status': 'firing', 'alerts': [dict(status='firing',
                    labels={'noise_class':'critical_kernel', 'origin_host':'synthetic'},
                    annotations={'summary':'synthetic fault'})]}
        r = orch.RunResult(1, 0, 0, 0, 0, classification_pending=1, analyzed=1, llm_failed=1)
        with patch.object(app, 'query_context_events', return_value=[]), patch.object(app.orchestrator, 'run', return_value=r):
            response = await app.handle_webhook(Request())
        body = json.loads(response.text)
        self.assertEqual(body['classification_pending'], 1)
        self.assertEqual(body['issues_opened'], 0)
        self.assertEqual(body['skipped_guardrail'], 0)
        self.assertEqual(body['incident_confirmed'], 0)


if __name__ == '__main__':
    unittest.main()
