#!/usr/bin/env python3
"""Lightweight package syntax, local links and optional OKF metadata checks."""
import ast
import json
from pathlib import Path
import re
import sys
from urllib.parse import unquote
import yaml
ROOT=Path(__file__).resolve().parents[2]

def validate_workflow(data):
    if data.get('name')!='PR Blocking Validation' or list(data.get('jobs',{}))!=['blocking-checks']:
        raise ValueError('required context drift')
    job=data['jobs']['blocking-checks']
    if job.get('continue-on-error') or 'if' in job or job.get('runs-on')!='ubuntu-latest':
        raise ValueError('Blocking runner/gate drift')
    steps=job['steps']
    expected=['Validate PR context','Checkout diagnostics','Checkout repository',
              'Run CI checkout credential tests','Select and run application checks','Report selection and exclusions']
    if [s.get('name') for s in steps]!=expected:raise ValueError('CI steps drift')
    for step in steps:
        if step['name'] not in ('Checkout diagnostics','Report selection and exclusions') and ('if' in step or step.get('continue-on-error') or '|| true' in step['run']):
            raise ValueError('mandatory gate bypass')
    env=steps[2]['env']
    if env.get('CI_TARGET_SHA')!='${{ github.event.pull_request.head.sha }}' or 'massimo/ai-agent.git' not in steps[2]['run']:
        raise ValueError('checkout identity/provenance drift')
    if 'python3 scripts/ci/select_tests.py --base "$CI_BASE" --head "$CI_HEAD" --run' not in steps[4]['run']:
        raise ValueError('selector execution missing')
    expected_env={'CI_BASE':'${{ github.event.pull_request.base.sha }}','CI_HEAD':'${{ github.event.pull_request.head.sha }}'}
    if steps[4]['env']!=expected_env:raise ValueError('BASE/HEAD event binding drift')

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
    for p in (root/'.gitea/workflows').glob('*.yml'):
        data=yaml.safe_load(p.read_text())
        try:validate_workflow(data)
        except (ValueError,KeyError,TypeError) as e:errors.append(f'{p.name}: {e}')
    if errors:raise ValueError('\n'.join(errors))
    print('PASS: Python/YAML syntax, local Markdown/OKF sources, stable Blocking context')

if __name__=='__main__':
    try:check(ROOT)
    except ValueError as exc:print(exc,file=sys.stderr);sys.exit(1)
