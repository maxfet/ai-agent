"""Selector positive/negative cases; real Git fixtures, no API or app effects."""
import copy
import importlib.util
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

import select_tests as selector
FILES={
 'swarm_agent/__init__.py':'',
 'swarm_agent/leaf.py':'VALUE=1\n',
 'swarm_agent/consumer.py':'from .leaf import VALUE\n',
 'swarm_agent/other.py':'VALUE=2\n',
 'test_leaf.py':'import swarm_agent.leaf\n',
 'test_consumer.py':'from swarm_agent import consumer\n',
 'test_fixture.py':'from test_consumer import Fixture\n',
 'test_other.py':'import swarm_agent.other\n',
}
class SelectionTests(unittest.TestCase):
 def result(self,paths,old=None,new=None):return selector.classify(paths,old or FILES,new or FILES)
 def test_docs(self):
  for path in ('README.md','docs/tutorial.md','knowledge/explanation.md'):
   with self.subTest(path=path):
    r=self.result([path]);self.assertEqual(r['selected'],[]);self.assertEqual(len(r['excluded']),4)
 def test_direct_and_transitive(self):
  r=self.result(['swarm_agent/leaf.py']);self.assertEqual(r['selected'],['test_consumer.py','test_fixture.py','test_leaf.py'])
 def test_multiple_union(self):self.assertEqual(len(self.result(['swarm_agent/leaf.py','swarm_agent/other.py'])['selected']),4)
 def test_test_fixture_dependency(self):self.assertEqual(self.result(['test_consumer.py'])['selected'],['test_consumer.py','test_fixture.py'])
 def test_contract(self):self.assertEqual(self.result(['docs/application-contracts.md'])['mode'],'full')
 def test_crosscutting_and_unknown(self):
  for p in ('AGENTS.md','.gitea/workflows/pr-blocking-validation.yml','Dockerfile','requirements.txt','scripts/ci/select_tests.py','fixtures/new.json','docs/provenance.json'):
   with self.subTest(path=p):self.assertEqual(self.result([p])['mode'],'full')
 def test_package_init(self):self.assertEqual(len(self.result(['swarm_agent/__init__.py'])['selected']),4)
 def test_union_graph_removed_dependency(self):
  new=FILES|{'swarm_agent/consumer.py':'VALUE=1\n'}
  self.assertIn('test_fixture.py',self.result(['swarm_agent/leaf.py','swarm_agent/consumer.py'],new=new)['selected'])
 def test_deletion(self):
  new={p:v for p,v in FILES.items() if p!='swarm_agent/leaf.py'}
  self.assertIn('test_fixture.py',self.result(['swarm_agent/leaf.py'],new=new)['selected'])
 def test_parse_failure(self):self.assertEqual(self.result(['swarm_agent/leaf.py'],new=FILES|{'swarm_agent/leaf.py':'def ('})['mode'],'full')
 def test_unknown_dynamic(self):self.assertEqual(self.result(['swarm_agent/leaf.py'],new=FILES|{'swarm_agent/leaf.py':'__import__(name)'})['mode'],'full')
 def test_literal_dynamic(self):
  r=self.result(['swarm_agent/leaf.py'],new=FILES|{'test_other.py':'import importlib\nimportlib.import_module("swarm_agent.consumer")'})
  self.assertIn('test_other.py',r['selected'])
 def test_source_inspection(self):self.assertIn('test_other.py',self.result(['swarm_agent/leaf.py'],new=FILES|{'test_other.py':'import inspect\ninspect.getsource(module)'})['selected'])
 def test_uncovered_source(self):self.assertEqual(self.result(['swarm_agent/new.py'],new=FILES|{'swarm_agent/new.py':'pass'})['mode'],'full')
 def test_empty_suite_rejected(self):
  with self.assertRaises(ValueError):selector.classify(['docs/a.md'],{}, {'swarm_agent/x.py':''})

class GitTests(unittest.TestCase):
 def setUp(self):
  self.tmp=tempfile.TemporaryDirectory();self.addCleanup(self.tmp.cleanup);self.root=Path(self.tmp.name)
  self.env=os.environ|{'GIT_CONFIG_GLOBAL':'/dev/null','GIT_CONFIG_SYSTEM':'/dev/null','GIT_AUTHOR_NAME':'Fixture','GIT_COMMITTER_NAME':'Fixture','GIT_AUTHOR_EMAIL':'fixture@example.invalid','GIT_COMMITTER_EMAIL':'fixture@example.invalid'}
  for k in list(self.env):
   if k.startswith('GIT_') and k not in ('GIT_CONFIG_GLOBAL','GIT_CONFIG_SYSTEM','GIT_AUTHOR_NAME','GIT_COMMITTER_NAME','GIT_AUTHOR_EMAIL','GIT_COMMITTER_EMAIL'):self.env.pop(k)
  self.git('init','-qb','main')
  for p,t in FILES.items():self.write(p,t)
  self.base=self.commit()
 def git(self,*args):return subprocess.check_output(['git','-c','core.hooksPath=/dev/null',*args],cwd=self.root,env=self.env,stderr=subprocess.DEVNULL).decode().strip()
 def write(self,p,text):(self.root/p).parent.mkdir(exist_ok=True,parents=True);(self.root/p).write_text(text)
 def commit(self):self.git('add','.');self.git('commit','-qm','fixture');return self.git('rev-parse','HEAD')
 def test_real_diff_docs(self):
  self.write('docs/tutorial.md','docs');head=self.commit();r=selector.plan(self.root,self.base,head);self.assertEqual(r['selected'],[])
 def test_rename_both_paths(self):
  self.git('mv','swarm_agent/leaf.py','swarm_agent/new.py');head=self.commit();r=selector.plan(self.root,self.base,head)
  self.assertIn('swarm_agent/leaf.py',r['changed']);self.assertIn('swarm_agent/new.py',r['changed']);self.assertIn('test_consumer.py',r['selected'])
 def test_missing_base(self):self.assertEqual(selector.plan(self.root,'',self.base)['mode'],'full')
 def test_unknown_base(self):self.assertEqual(selector.plan(self.root,'f'*40,self.base)['mode'],'full')
 def test_checkout_mismatch(self):self.assertEqual(selector.plan(self.root,self.base,'a'*40)['mode'],'full')
 def test_diff_failure(self):
  with patch.object(selector,'git',side_effect=OSError('synthetic diff failure')):self.assertEqual(selector.plan(self.root,self.base,self.base)['mode'],'full')
 def test_shallow_fallback(self):
  real=selector.git
  def fake(root,*args):return b'true\n' if args==('rev-parse','--is-shallow-repository') else real(root,*args)
  with patch.object(selector,'git',side_effect=fake):self.assertEqual(selector.plan(self.root,self.base,self.base)['mode'],'full')
 def test_full_exec_and_failure_propagation(self):
  with patch.object(selector.subprocess,'run') as run:
   selector.execute(self.root,selector.full_plan(self.root,'failed selection'))
   self.assertEqual(len(run.call_args_list),3);self.assertIn('discover',run.call_args.args[0]);self.assertTrue(run.call_args.kwargs['check'])
  with patch.object(selector.subprocess,'run',side_effect=subprocess.CalledProcessError(1,'fixture')):
   with self.assertRaises(subprocess.CalledProcessError):selector.execute(self.root,selector.full_plan(self.root,'failure'))
 def test_docs_exec_no_application_suite(self):
  with patch.object(selector.subprocess,'run') as run:
   selector.execute(self.root,{'mode':'impact','selected':[]});self.assertEqual(run.call_count,2)

class WorkflowTests(unittest.TestCase):
 def setUp(self):
  import yaml
  self.data=yaml.safe_load((selector.ROOT/'.gitea/workflows/pr-blocking-validation.yml').read_text())
 def test_valid(self):
  from check_package import validate_workflow
  validate_workflow(self.data)
 def test_context_and_gate_negatives(self):
  from check_package import validate_workflow
  mutations=[
   lambda d:d['jobs']['blocking-checks'].update({'runs-on':'ubuntu-latest'}),
   lambda d:d['jobs']['blocking-checks'].update({'runs-on':'mfh-deploy'}),
   lambda d:d['jobs']['blocking-checks'].update({'runs-on':'mfh-ci:host'}),
   lambda d:d['jobs']['blocking-checks'].update({'runs-on':['mfh-ci']}),
   lambda d:d['jobs']['blocking-checks'].update({'runs-on':None}),
   lambda d:d.update(name='other'),
   lambda d:d['jobs']['blocking-checks'].update({'continue-on-error':True}),
   lambda d:d['jobs']['blocking-checks']['steps'][4].update({'if':False}),
   lambda d:d['jobs']['blocking-checks']['steps'][4].update(run='echo skip'),
   lambda d:d['jobs']['blocking-checks']['steps'][4]['env'].update(CI_BASE='main'),
   lambda d:d['jobs']['blocking-checks']['steps'][2]['env'].update(CI_TARGET_SHA='${{ github.sha }}'),
  ]
  for mutation in mutations:
   data=copy.deepcopy(self.data);mutation(data)
   with self.subTest(data=data),self.assertRaises(ValueError):validate_workflow(data)
 def test_pr_provenance(self):
  step=self.data['jobs']['blocking-checks']['steps'][0]
  env=os.environ|{'CI_EVENT':'pull_request','CI_REPOSITORY':'massimo/ai-agent','CI_HEAD_REPO':'massimo/ai-agent','CI_BASE_REPO':'massimo/ai-agent','CI_BASE_REF':'main'}
  self.assertEqual(subprocess.run(['bash','-c',step['run']],env=env,capture_output=True).returncode,0)
  for key,bad in [('CI_EVENT','push'),('CI_HEAD_REPO','other/fork'),('CI_BASE_REPO','massimo/swarm-infra'),('CI_BASE_REF','feature/unexpected')]:
   with self.subTest(key=key):self.assertNotEqual(subprocess.run(['bash','-c',step['run']],env=env|{key:bad},capture_output=True).returncode,0)

class FailureExecutionTests(unittest.TestCase):
 def test_failed_selection_runs_real_failing_suite(self):
  with tempfile.TemporaryDirectory() as tmp:
   root=Path(tmp);(root/'scripts/ci').mkdir(parents=True)
   (root/'scripts/ci/check_package.py').write_text('pass')
   (root/'scripts/ci/test_selector_fixture.py').write_text('import unittest\nclass C(unittest.TestCase):\n def test_ok(self):self.assertTrue(True)\n')
   (root/'test_regression.py').write_text('import unittest\nclass C(unittest.TestCase):\n def test_failure(self):self.fail("mandatory regression")\n')
   selection=selector.plan(root,'','')
   self.assertEqual(selection['mode'],'full')
   with self.assertRaises(subprocess.CalledProcessError):selector.execute(root,selection)
 def test_docs_still_fail_common_gate(self):
  with tempfile.TemporaryDirectory() as tmp:
   root=Path(tmp);(root/'scripts/ci').mkdir(parents=True)
   (root/'scripts/ci/check_package.py').write_text('raise SystemExit(4)')
   with self.assertRaises(subprocess.CalledProcessError):selector.execute(root,{'mode':'impact','selected':[]})
if __name__=='__main__':unittest.main()
