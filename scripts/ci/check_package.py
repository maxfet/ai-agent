#!/usr/bin/env python3
"""Lightweight package syntax, local links and optional OKF metadata checks."""
import ast
import hashlib
import json
from pathlib import Path
import re
import sys
from urllib.parse import unquote
import yaml
ROOT=Path(__file__).resolve().parents[2]

class UniqueLoader(yaml.SafeLoader):
    pass

def unique_mapping(loader, node, deep=False):
    result = {}
    for key_node, value_node in node.value:
        key = loader.construct_object(key_node, deep=deep)
        if not isinstance(key, str) or key in result or key == '<<':
            raise ValueError('duplicate, non-scalar or merge YAML key')
        result[key] = loader.construct_object(value_node, deep=deep)
    return result

UniqueLoader.add_constructor(yaml.resolver.BaseResolver.DEFAULT_MAPPING_TAG, unique_mapping)

def validate_workflow(data):
    if set(data) != {'name','on','jobs'} or data.get('name')!='PR Blocking Validation' or list(data.get('jobs',{}))!=['blocking-checks']:
        raise ValueError('required context drift')
    if data.get('on') != {'pull_request': {'branches': ['main']}}:
        raise ValueError('PR trigger drift')
    job=data['jobs']['blocking-checks']
    if set(job) != {'runs-on','steps'} or job.get('runs-on')!='mfh-ci':
        raise ValueError('Blocking runner/gate drift')
    steps=job['steps']
    expected=['Validate PR context','Checkout diagnostics','Checkout repository',
              'Run CI checkout credential tests','Select and run application checks','Report selection and exclusions']
    if [s.get('name') for s in steps]!=expected:raise ValueError('CI steps drift')
    keys=[{'name','env','run'},{'name','continue-on-error','run'},{'name','env','run'},
          {'name','run'},{'name','env','run'},{'name','if','run'}]
    if [set(s) for s in steps] != keys:raise ValueError('CI step fields drift')
    context_env={'CI_EVENT':'${{ github.event_name }}','CI_REPOSITORY':'${{ github.repository }}',
                 'CI_HEAD_REPO':'${{ github.event.pull_request.head.repo.full_name }}',
                 'CI_BASE_REPO':'${{ github.event.pull_request.base.repo.full_name }}',
                 'CI_BASE_REF':'${{ github.event.pull_request.base.ref }}'}
    if steps[0]['env'] != context_env or hashlib.sha256(steps[0]['run'].encode()).hexdigest() != 'c41f2eb4d954136271f053c18333d5939e0d8718283dd8573b6b5dfa4a7d5d38':
        raise ValueError('PR provenance guard drift')
    if hashlib.sha256(steps[2]['run'].encode()).hexdigest() != '9a5c548a9af829d9927d46f6770640c4ffd7150a96331a416f8a5ba0d838b35e':
        raise ValueError('checkout implementation drift')
    if steps[3]['run'] != 'bash scripts/test-ci-checkout-credentials.sh\n':
        raise ValueError('checkout regression missing')
    if steps[1]['continue-on-error'] is not True or steps[1]['run'] != 'getent hosts gitea\n' or steps[5]['if'] != 'always()':
        raise ValueError('diagnostic or reporting behavior drift')
    for step in steps:
        if step['name'] not in ('Checkout diagnostics','Report selection and exclusions') and ('if' in step or step.get('continue-on-error') or '|| true' in step['run']):
            raise ValueError('mandatory gate bypass')
    env=steps[2]['env']
    if env != {'GITEA_TOKEN':'${{ secrets.GITEA_TOKEN }}',
               'CI_TARGET_SHA':'${{ github.event.pull_request.head.sha }}',
               'CI_HEAD_REF':'${{ github.head_ref }}'} or 'massimo/ai-agent.git' not in steps[2]['run']:
        raise ValueError('checkout identity/provenance drift')
    expected_selector = '800336d56d7961e4fd682b777c1d330f03d603477248dcca9419c8101afabd66'
    if hashlib.sha256(steps[4]['run'].encode()).hexdigest() != expected_selector:
        raise ValueError('trusted BASE driver/bootstrap drift')
    expected_env={'CI_BASE':'${{ github.event.pull_request.base.sha }}','CI_HEAD':'${{ github.event.pull_request.head.sha }}'}
    if steps[4]['env']!=expected_env:raise ValueError('BASE/HEAD event binding drift')

def validate_weekly(data, pr):
    if set(data) != {'name','on','jobs'} or data['name'] != 'Weekly Full Regression' or data['on'] != {'schedule':[{'cron':'0 4 * * 0'}]}:
        raise ValueError('weekly name or trigger drift')
    if set(data['jobs']) != {'weekly-full'}:
        raise ValueError('weekly context drift')
    job = data['jobs']['weekly-full']
    if set(job) != {'runs-on','steps'} or job['runs-on'] != 'mfh-ci':
        raise ValueError('weekly runner or job drift')
    steps = job['steps']
    if [s.get('name') for s in steps] != ['Validate scheduled context','Checkout repository','Run full application regression']:
        raise ValueError('weekly steps drift')
    guard = 'set -euo pipefail\n[ "${GITHUB_EVENT_NAME:-}" = schedule ]\n[ "${GITHUB_REPOSITORY:-}" = massimo/ai-agent ]\n[ "${GITHUB_REF:-}" = refs/heads/main ]\n'
    if steps[0] != {'name':'Validate scheduled context','run':guard}:
        raise ValueError('weekly provenance guard drift')
    expected_env = {'GITEA_TOKEN':'${{ secrets.GITEA_TOKEN }}','CI_TARGET_SHA':'${{ github.sha }}','CI_HEAD_REF':''}
    weekly_checkout = steps[1]
    if (set(weekly_checkout) != {'name','env','run'} or weekly_checkout['name'] != 'Checkout repository'
        or weekly_checkout['env'] != expected_env
        or hashlib.sha256(weekly_checkout['run'].encode()).hexdigest() != '16795851351f7db7a9b3bef1cf3895d38e83f15c9bd6739d1f84c34c2d2eb987'):
        raise ValueError('weekly checkout drift')
    if steps[2] != {'name':'Run full application regression','run':'python3 scripts/ci/select_tests.py --full-scheduled\n'}:
        raise ValueError('weekly regression entrypoint drift')

def check_release_definition(root):
    # App-local syntax/path/version checks; authorization/catalog policy remains infra-owned.
    for path in (root/'.mfh').glob('*.json'):
        json.loads(path.read_text())
    manifest=json.loads((root/'.mfh/application.json').read_text())
    version=(root/manifest['version_file']).read_text().strip()
    if not re.fullmatch(r'(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)([-.][0-9A-Za-z.-]+)?',version):
        raise ValueError('invalid application version')
    for name in (manifest['version_file'],manifest['build']['dockerfile'],manifest['build']['smoke_file']):
        path=(root/name).resolve()
        if not path.is_relative_to(root.resolve()) or not path.is_file():
            raise ValueError('missing/escaping application build file')

def check(root):
    check_release_definition(root)
    errors=[]
    for p in root.rglob('*.py'):
        if '.git' not in p.parts and '__pycache__' not in p.parts:
            try:ast.parse(p.read_text(),filename=str(p))
            except (SyntaxError,UnicodeError) as e:errors.append(str(e))
    for p in root.rglob('*.md'):
        if '.git' in p.parts:continue
        text=p.read_text()
        for match in re.findall(r'(?<!!)\[[^\]\n]+\]\(([^)\s]+)\)',text):
            path=unquote(match.split('#')[0])
            if not path or re.match(r'[A-Za-z][A-Za-z0-9+.-]*:',path):continue
            target=(p.parent/path).resolve()
            if not target.is_relative_to(root.resolve()) or not target.exists():
                errors.append(f'{p.relative_to(root)}: broken/escaping link {path}')
        if p.parent.name=='knowledge' and p.name!='index.md':
            try:
                fm=yaml.safe_load(text.split('---',2)[1])
                assert fm['type']=='Concept' and fm['status']=='draft'
                assert re.fullmatch('[0-9a-f]{40}',str(fm['source_commit']))
                assert all(fm.get(k) for k in ('owner','scope','title','description','tags','sources'))
                ids=[s['id'] for s in fm['sources']];assert len(ids)==len(set(ids))
                used=set(re.findall(r'\[\^([^\]]+)\]',text));assert used<=set(ids)
                for s in fm['sources']:
                    r=s['resource']
                    if not r.startswith(('http://','https://')):
                        assert (p.parent/r).resolve().is_relative_to(root.resolve()) and (p.parent/r).exists()
            except (AssertionError,KeyError,IndexError,TypeError,yaml.YAMLError):
                errors.append(f'{p.relative_to(root)}: invalid OKF v0.2 metadata/source')
    # Workflow YAML and immutable regression context; no infra suite moved here.
    workflows=root/'.gitea/workflows'
    try:
        files = set(workflows.glob('*.yml')) | set(workflows.glob('*.yaml'))
        if {p.name for p in files} != {'pr-blocking-validation.yml','weekly-full-regression.yml'}:
            raise ValueError('unexpected workflow set')
        pr=yaml.load((workflows/'pr-blocking-validation.yml').read_text(), Loader=UniqueLoader)
        weekly=yaml.load((workflows/'weekly-full-regression.yml').read_text(), Loader=UniqueLoader)
        validate_workflow(pr)
        validate_weekly(weekly,pr)
    except (ValueError,KeyError,TypeError,yaml.YAMLError) as e:errors.append(f'workflow: {e}')
    if errors:raise ValueError('\n'.join(errors))
    print('PASS: Python/YAML syntax, local Markdown/OKF sources, stable Blocking context')

if __name__=='__main__':
    try:check(ROOT)
    except ValueError as exc:print(exc,file=sys.stderr);sys.exit(1)
