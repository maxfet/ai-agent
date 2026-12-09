"""#830 G5: synthetic inputs, no live APIs, temporary state only."""
import asyncio
import json
import os
import sys
import threading
import time
import unittest
from dataclasses import replace
from datetime import timedelta
from pathlib import Path
from unittest.mock import patch, Mock

sys.path.insert(0, str(Path(__file__).parent))
import test_classification as classification_tests
from test_classification import cluster
from types import SimpleNamespace
from test_incident_adapter import _analysis
from swarm_agent import orchestrator as orch, alertmanager_client as am, loki_client as loki
from swarm_agent.incident_ledger import IncidentEpisodeStore, IncidentLedgerError


ORIGINAL_CREATE_SILENCE = am.create_silence


class G5Tests(classification_tests.ClassificationTests):
    # Reuse the pre-existing temporary-store fixture, not its inherited cases.
    def test_silence_fail_closed_even_for_suspicious_normal_and_live_flag(self):
        httpx=SimpleNamespace(Client=Mock())
        with patch.dict(sys.modules, {'httpx':httpx}), patch.object(am, 'create_silence', ORIGINAL_CREATE_SILENCE), patch.object(am, '_DRY_RUN', False), patch.object(httpx.Client, 'post') as post:
            self.assertEqual(am.create_silence('investigate', 'node-a'), [])
            self.assertEqual(am.create_silence('investigate', 'node-b'), [])
            self.assertEqual(am.create_silence('critical_kernel', 'node-a'), [])
            post.assert_not_called()
        normal = replace(_analysis('info'), verdict='normal_operation', root_cause='normal_package_installation_failure')
        # Original implementation, rather than the setUp fake silence sink.
        with patch.dict(sys.modules, {'httpx':httpx}), patch.object(am, 'create_silence', ORIGINAL_CREATE_SILENCE), patch.object(orch, '_analyze', return_value=normal), patch.object(httpx.Client, 'post') as post:
            result = orch.run([cluster()])
            self.assertEqual(result.normal_op_added, 0)
            self.assertEqual(result.classification_pending, 1)
            self.assertEqual(result.outcomes[0]['reason'], 'normal_failure_requires_review')
            self.assertFalse(orch.catalog_updater._CATALOG_PATH.exists())
            post.assert_not_called()
            orch.email_client.send_run_summary.assert_called_once()

    def test_legacy_confirmed_failure_pattern_cannot_bypass_review(self):
        c=cluster()
        self.add_normal(c)
        path=orch.catalog_updater._CATALOG_PATH
        entries=json.loads(path.read_text())
        next(iter(entries.values()))['root_cause']='normal_package_installation_failure'
        path.write_text(json.dumps(entries))
        analysis=replace(_analysis('info'), verdict='normal_operation', root_cause='normal_package_installation_failure')
        with patch.object(orch,'_analyze',return_value=analysis) as analyze:
            result=orch.run([c])
        analyze.assert_called_once()
        self.assertEqual(result.known_normal,0)
        self.assertEqual(result.classification_pending,1)
        self.assertEqual(result.outcomes[0]['reason'],'normal_failure_requires_review')
        self.assertEqual(json.loads(path.read_text()),entries)

    def test_pending_survives_reload_resolves_only_matching_input_and_never_intent(self):
        with patch.object(orch, '_analyze', return_value=None):
            result = orch.run([cluster(), cluster(1)])
        self.assertEqual(result.classification_pending, 2)
        reopened = IncidentEpisodeStore(state_path=self.store.state_path, ledger_path=self.store.ledger_path, lock_path=self.store.lock_path)
        work = reopened.classification_backlog()
        self.assertEqual(len(work), 2)
        self.assertEqual(next(iter(work.values()))['cluster']['log_samples'], cluster().log_samples)
        state = json.loads(self.store.state_path.read_text())
        self.assertEqual(state['episodes'], {})
        self.assertNotIn('WRITE_INTENT', self.store.ledger_path.read_text())
        with patch.object(orch, '_analyze', return_value=replace(_analysis('info'), verdict='log_only')):
            orch.run([cluster()])
        self.assertEqual(len(reopened.classification_backlog()), 1)

    def test_pending_audit_missing_or_modified_fails_closed(self):
        self.store.record_classification_work(cluster(), 'timeout', 'cron', pending=True)
        original = self.store.ledger_path.read_text()
        self.store.ledger_path.write_text('')
        with self.assertRaises(IncidentLedgerError):self.store.classification_backlog()
        self.store.ledger_path.write_text(original)
        state=json.loads(self.store.state_path.read_text())
        next(iter(state['classification_backlog'].values()))['reason']='tampered'
        self.store.state_path.write_text(json.dumps(state))
        with self.assertRaises(IncidentLedgerError):self.store.classification_backlog()

    def test_partial_work_commit_requires_audit_not_blind_recovery(self):
        with patch.object(self.store, '_append_event', side_effect=OSError('synthetic disk failure')):
            with self.assertRaises(OSError):self.store.record_classification_work(cluster(), 'timeout', 'cron', pending=True)
        with self.assertRaises(IncidentLedgerError):self.store.classification_backlog()

    def test_persistence_failure_is_explicit_not_success(self):
        with patch.object(orch, '_analyze', return_value=None), patch.object(self.store, 'record_classification_work', side_effect=OSError('synthetic')):
            r=orch.run([cluster()])
        self.assertEqual(r.classification_pending,1)
        self.assertEqual(r.outcomes[0]['reason'],'backlog_persistence_failed')

    def test_llm_critical_is_pending_without_source_signal(self):
        with patch.object(orch, '_analyze', return_value=_analysis('critical')):
            r=orch.run([cluster()])
        self.assertEqual(r.classification_pending,1)
        self.assertEqual(r.outcomes[0]['reason'],'critical_requires_source_corroboration')
        self.assertEqual(len(self.store.classification_backlog()),1)

    def test_correlation_same_ci_overlap_is_review_not_merge_or_remote_write(self):
        cs=[cluster(0),cluster(1),cluster(2)]
        cs[2]=replace(cs[2],origin_host='another-device')
        analysis=replace(_analysis('warning'),root_cause='zigbee_timeout')
        with patch.object(orch, '_analyze',return_value=analysis):r=orch.run(cs)
        self.assertEqual(r.incident_candidates,3)
        self.assertEqual(r.incident_pending,1)
        self.assertEqual(r.outcomes[1]['reason'],'causal_review_required')
        state=json.loads(self.store.state_path.read_text())
        self.assertEqual(len(state['episodes']),3)
        self.assertEqual(len(state['correlation_proposals']),1)
        self.assertTrue(all(e['status']=='NEW' for e in state['episodes'].values()))
        # Repeated exact fingerprints continue to use original episodes.
        with patch.object(orch, '_analyze',return_value=analysis):orch.run(cs)
        self.assertEqual(len(json.loads(self.store.state_path.read_text())['episodes']),3)

    def test_other_ci_cause_time_unknown_source_or_legacy_never_forces_correlation(self):
        a=replace(_analysis('warning'),root_cause='zigbee_timeout')
        first=self.store.get_or_create_episode(cluster(),a,trigger='cron')
        tests=[cluster(1,service_name='different-service'),cluster(2,source_type='system'),
               cluster(3,source_first_seen=cluster().source_first_seen+timedelta(days=2),source_last_seen=cluster().source_last_seen+timedelta(days=2)),
               cluster(4,source_timestamp_count=0)]
        for c in tests:
            ep=self.store.get_or_create_episode(c,a,trigger='cron')
            self.assertEqual(self.store.propose_correlations(c,ep),[])
        c=cluster(5)
        ep=self.store.get_or_create_episode(c,replace(a,root_cause='a-distinct-cause'),trigger='cron')
        self.assertEqual(self.store.propose_correlations(c,ep),[])

    def test_remote_candidate_boundary_survives_backlog_persistence_failure(self):
        outcome={"classification":"incident_candidate", "newly_created":True, "episode_id":"synthetic-id"}
        with patch.object(orch,'_classify_cluster',return_value=(outcome,_analysis('warning'))),patch.object(self.store,'record_classification_work',side_effect=OSError('synthetic')):
            result=orch.run([cluster()])
        self.assertEqual(result.incident_confirmed,1)
        self.assertEqual(result.incident_pending,1)
        self.assertEqual(result.classification_pending,0)

    def test_uncertain_correlation_never_changes_no_retry_boundary(self):
        a=replace(_analysis('warning'),root_cause='zigbee_timeout')
        ep=self.store.get_or_create_episode(cluster(),a,trigger='cron')
        self.store.record_intent(ep.episode_id,'CREATE_INCIDENT',{})
        self.store.record_outcome(ep.episode_id,'UNCERTAIN',{})
        with patch.object(orch,'_analyze',return_value=a),patch.object(self.store,'propose_correlations') as propose:
            r=orch.run([cluster()])
        self.assertEqual(r.outcomes[0]['reason'],'uncertain_no_retry')
        propose.assert_not_called()

    def test_known_families_require_review_even_under_apply_not_automatic_causal_links(self):
        for cause in ['apparmor_denied_operations','zigbee_timeout','missing_plugin','shelly_device_unreachable','context_canceled']:
            with self.subTest(cause=cause):
                service='synthetic-'+cause
                cs=[cluster(1,service_name=service),cluster(2,service_name=service)]
                a=replace(_analysis('warning'),root_cause=cause)
                for c in cs:self.store.get_or_create_episode(c,a,trigger='cron')
                with patch.dict(os.environ,{'DRY_RUN':'false','AI_AGENT_INCIDENT_MODE':'apply'}),patch.object(orch,'_analyze',return_value=a),patch.object(orch,'_apply_incident_pathb') as apply:
                    result=orch.run(cs)
                self.assertEqual(result.incident_pending,2)
                apply.assert_not_called()

    def test_urgent_waiting_webhook_precedes_remaining_cron_without_parallel_writers(self):
        started,release=threading.Event(),threading.Event()
        order=[];errors=[]
        urgent=cluster(20,upstream_critical=True)
        def analyze(c):
            order.append(c)
            if c is ordinary[0]:started.set();self.assertTrue(release.wait(3))
            return _analysis('warning')
        ordinary=[cluster(i) for i in range(3)]
        def run(cs,trigger):
            try:orch.run(cs,trigger=trigger)
            except BaseException as e:errors.append(e)
        with patch.object(orch,'_analyze',side_effect=analyze):
            cron=threading.Thread(target=run,args=(ordinary,'cron'));cron.start()
            self.assertTrue(started.wait(3))
            webhook=threading.Thread(target=run,args=([urgent],'webhook'));webhook.start()
            with orch._CLASSIFIER_GATE.condition:
                self.assertTrue(orch._CLASSIFIER_GATE.condition.wait_for(lambda: bool(orch._CLASSIFIER_GATE.waiters),timeout=3))
            release.set();cron.join(5);webhook.join(5)
        self.assertFalse(errors);self.assertFalse(cron.is_alive() or webhook.is_alive())
        self.assertEqual(order,[ordinary[0],urgent,*ordinary[1:]])


# Do not duplicate inherited classification cases in unittest discovery.
for _name in list(classification_tests.ClassificationTests.__dict__):
    if _name.startswith('test_'):
        setattr(G5Tests,_name,None)


class LokiCoverageTests(unittest.IsolatedAsyncioTestCase):
    async def acquire(self,rows,*,limit=2,error=False):
        httpx=SimpleNamespace()
        requests=[]
        class Client:
            def __init__(self,**kw):pass
            async def __aenter__(self):return self
            async def __aexit__(self,*a):pass
            async def get(self,url,params):
                requests.append(params)
                if error:raise TimeoutError('synthetic')
                lo,hi=int(params['start']),int(params['end'])
                selected=sorted([row for row in rows if lo<=row[0]<hi],reverse=True)[:params['limit']]
                values=[[str(ts),message] for ts,message in selected]
                return Mock(status_code=200,json=lambda:dict(status='success',data=dict(resultType='streams',result=[dict(stream={'source':'system','origin_host':'synthetic'},values=values)])))
        with patch.dict(sys.modules, {'httpx':httpx}), patch.object(httpx,'AsyncClient',Client,create=True),patch.object(loki,'_get_token',return_value='synthetic'),patch.object(loki,'_MAX_EVENTS_PER_SOURCE',limit),patch.object(loki,'_INVESTIGATE_QUERIES',[('system','{source="system"}')]),patch.object(loki.time,'time_ns',return_value=3600*10**9):
            result=await loki.query_classified_events(window_hours=1)
        return result,requests

    async def test_saturation_bisects_all_records_including_equal_timestamps(self):
        rows=[(10,'failure a'),(10,'failure b'),(11,'failure c'),(3599*10**9,'failure d')]
        result,requests=await self.acquire(rows,limit=3)
        self.assertTrue(result.coverage['complete'])
        self.assertEqual(len(result),4)
        self.assertGreater(len(requests),1)
        self.assertEqual(result.coverage['sources']['system']['admitted'],4)

    async def test_indivisible_timestamp_overflow_is_pending_not_false_complete(self):
        result,_=await self.acquire([(10,'failure a'),(10,'failure b'),(10,'failure c')],limit=2)
        self.assertFalse(result.coverage['complete'])
        self.assertEqual(result.coverage['incomplete_ranges'][0]['start_ns'],10)
        self.assertEqual(result.coverage['incomplete_ranges'][0]['end_ns'],11)
        self.assertEqual(len(result),0)

    async def test_timeout_and_budget_missing_client_and_duplicates_observable(self):
        result,_=await self.acquire([],error=True)
        self.assertFalse(result.coverage['complete'])
        with patch.dict(os.environ,{'LOKI_ACQUISITION_BUDGET_SECONDS':'0'}):
            result,requests=await self.acquire([(10,'failure a')])
        self.assertEqual(len(requests),0)
        self.assertEqual(result.coverage['incomplete_ranges'][0]['reason'],'resource_budget_exhausted')
        result,_=await self.acquire([(10,'failure a'),(10,'failure a')],limit=3)
        self.assertEqual(len(result),1)
        self.assertEqual(result.coverage['sources']['system']['duplicates'],1)

    async def test_missing_credentials_and_invalid_budget_are_incomplete(self):
        with patch.dict(os.environ,{'LOKI_ACQUISITION_BUDGET_SECONDS':'not-a-number'}):
            batch,requests=await self.acquire([])
        self.assertFalse(batch.coverage['complete'])
        self.assertEqual(batch.coverage['incomplete_ranges'][0]['reason'],'invalid_resource_budget')
        with patch.object(loki,'_get_token',return_value=''):
            batch=await loki.query_classified_events()
        self.assertEqual(len(batch.coverage['incomplete_ranges']),3)

    async def test_explicit_recovery_rejects_unknown_selector_without_request(self):
        with self.assertRaises(ValueError):
            await loki.query_classified_events(recovery_ranges=[dict(source='invented',query='invented',start_ns=1,end_ns=2)])

    async def test_empty_incomplete_acquisition_is_durable_without_classification(self):
        import tempfile
        import swarm_agent.__main__ as app
        with tempfile.TemporaryDirectory() as td:
            root=Path(td)
            store=IncidentEpisodeStore(state_path=root/'state',ledger_path=root/'audit',lock_path=root/'lock')
            batch=loki.EventBatch();batch.coverage['incomplete_ranges']=[dict(source='system',start_ns=1,end_ns=2,reason='TimeoutError')]
            with patch.object(app,'run_all_checks',return_value=Mock(swarm_healthy=True)),patch.object(app,'query_classified_events',return_value=batch),patch.object(orch,'_EPISODE_STORE',store),patch.object(orch,'run') as run:
                await app.run_daily()
            run.assert_not_called()
            state=store._load_state()
            self.assertEqual(len(state['acquisition_backlog']),1)
            store.record_acquisition({'complete':True,'incomplete_ranges':[]})
            self.assertEqual(len(store._load_state()['acquisition_backlog']),1)


if __name__=='__main__':unittest.main()
