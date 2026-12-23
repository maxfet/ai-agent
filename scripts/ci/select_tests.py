#!/usr/bin/env python3
"""Deterministic application regression selection; uncertainty means full suite.

Uses the union of BASE/HEAD import graphs, including test-to-test fixture imports.
No infrastructure checks, network, runtime imports, or application execution here.
"""
from __future__ import annotations
import argparse
import ast
import json
import hashlib
import os
import tempfile
from pathlib import Path
import re
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[2]
SHA = re.compile(r'[0-9a-f]{40}\Z')
POLICY_PROTOCOL = 2
POLICY_SOURCE = 'scripts/ci/select_tests.py'
ORIGIN = 'http://gitea:3000/massimo/ai-agent.git'
REPOSITORY = 'massimo/ai-agent'
LIMIT = 8 * 1024 * 1024


def git(root, *args):
    env = {k:v for k,v in os.environ.items()
           if not k.startswith(('GIT_', 'BASH_FUNC_')) and k not in ('BASH_ENV', 'ENV')}
    env.update(GIT_CONFIG_NOSYSTEM='1', GIT_CONFIG_GLOBAL=os.devnull,
               GIT_CONFIG_SYSTEM=os.devnull, GIT_CONFIG_COUNT='1',
               GIT_CONFIG_KEY_0='core.hooksPath', GIT_CONFIG_VALUE_0=os.devnull,
               GIT_TERMINAL_PROMPT='0', GIT_NO_REPLACE_OBJECTS='1', LC_ALL='C')
    return subprocess.check_output(['git', *args], cwd=root, env=env, stderr=subprocess.DEVNULL, timeout=30)


def sources(root, ref):
    names = git(root, 'ls-tree', '-r', '-z', '--name-only', ref).split(b'\0')
    return {p: git(root, 'show', f'{ref}:{p}').decode('utf-8')
            for raw in names if raw and (p := raw.decode('utf-8')).endswith('.py')
            and (p.startswith(('swarm_agent/', 'tests/')) or p.startswith('test_'))}


def module(path):
    name = path[:-3].replace('/', '.')
    return name.removesuffix('.__init__')


def graph(files):
    """Static import closure plus known importlib/__import__ literals.

    Unresolvable dynamic imports/eval/exec fail to full. Tests that inspect source
    rather than import it are conservatively connected to every app module.
    """
    names = {module(p): p for p in files}
    edges = {p: set() for p in files}
    uncertain = False
    for p, text in files.items():
        tree = ast.parse(text, filename=p)
        package = module(p).split('.') if p.endswith('/__init__.py') else module(p).split('.')[:-1]
        for node in ast.walk(tree):
            imports = []
            if isinstance(node, ast.Import):
                imports.extend(a.name for a in node.names)
            elif isinstance(node, ast.ImportFrom):
                if node.level:
                    prefix = package[:len(package) - node.level + 1]
                    name = '.'.join(prefix + ([node.module] if node.module else []))
                else:
                    name = node.module or ''
                imports.append(name)
                imports.extend(name + '.' + a.name for a in node.names)
            elif isinstance(node, ast.Call):
                f = node.func
                name = f.id if isinstance(f, ast.Name) else f.attr if isinstance(f, ast.Attribute) else ''
                if name in ('__import__', 'import_module'):
                    if node.args and isinstance(node.args[0], ast.Constant) and isinstance(node.args[0].value, str):
                        imports.append(node.args[0].value)
                    else:
                        uncertain = True
                if name in ('eval', 'exec'):
                    uncertain = True
                # Existing source-inspection tests can depend on code without
                # an import. Broad dependency, not an unsafe exclusion.
                if p.startswith(('test_', 'tests/')) and name in ('getsource', 'read_text', 'read_bytes', 'open'):
                    edges[p].update(q for q in files if q.startswith('swarm_agent/'))
            for name in imports:
                for i in range(1, len(name.split('.')) + 1):
                    ancestor = '.'.join(name.split('.')[:i])
                    if ancestor in names and names[ancestor] != p:
                        edges[p].add(names[ancestor])
    return edges, uncertain


def test_files(files):
    return sorted(p for p in files if p.split('/')[-1].startswith('test_'))


def classify(changes, old, new):
    all_tests = test_files(new)
    if not all_tests:
        raise ValueError('no application regression tests available')
    reasons = []
    full = False
    changed = set(changes)
    for p in sorted(changed):
        if p in old and p not in new:
            full = True; reasons.append(f'{p}: deleted or renamed Python input')
        if p in ('AGENTS.md', 'Dockerfile', 'requirements.txt', '.dockerignore') or p.startswith(('.gitea/', '.github/', 'scripts/', '.vscode/')):
            full = True; reasons.append(f'{p}: shared contract/build/CI/governance')
        elif p.startswith('docs/') and p.endswith('.md'):
            if p.startswith(('docs/contracts/',)) or p in ('docs/application-contracts.md', 'docs/source-contract.md', 'docs/architecture-and-extraction.md'):
                full = True; reasons.append(f'{p}: application contract')
            else:
                reasons.append(f'{p}: ordinary documentation; static checks')
        elif p == 'README.md' or (p.startswith('knowledge/') and p.endswith('.md')):
            reasons.append(f'{p}: documentation/knowledge; static checks')
        elif p.endswith('.py') and (p.startswith(('swarm_agent/', 'tests/')) or p.startswith('test_')):
            pass
        else:
            full = True; reasons.append(f'{p}: unclassified path')
    try:
        old_graph, u1 = graph(old)
        new_graph, u2 = graph(new)
    except (SyntaxError, ValueError):
        full = True; reasons.append('Python dependency parse failed'); old_graph = {}; new_graph = {}; u1=u2=False
    if changed.intersection(set(old) | set(new)) and (u1 or u2):
        full = True; reasons.append('unresolved dynamic dependency')
    edges = {p: old_graph.get(p, set()) | new_graph.get(p, set()) for p in set(old_graph) | set(new_graph)}
    impacted = set(changed)
    while True:
        next_set = impacted | {p for p, deps in edges.items() if deps & impacted}
        if next_set == impacted:
            break
        impacted = next_set
    selected = all_tests if full else [p for p in all_tests if p in impacted]
    # A changed/new source with no test reachability cannot silently pass.
    if any(p.startswith('swarm_agent/') and p.endswith('.py') for p in changed) and not selected:
        full = True; selected = all_tests; reasons.append('source has no known test coverage; full fallback')
    return {'mode': 'full' if full else 'impact', 'selected': selected,
            'excluded': {p: 'outside BASE+HEAD reverse dependency closure' for p in all_tests if p not in selected},
            'reasons': reasons or ['direct/transitive dependency closure'], 'changed': sorted(changed)}


def discovered_tests(root):
    test_root = root / 'tests'
    if test_root.is_symlink() or any(p.is_symlink() for p in test_root.rglob('*')):
        raise ValueError('linked test inputs are unsupported')
    tests = sorted(str(p.relative_to(root)) for p in root.glob('test_*.py'))
    tests += sorted(str(p.relative_to(root)) for p in (root / 'tests').rglob('test_*.py'))
    if not tests:
        raise ValueError('full fallback has no tests')
    for path in root.rglob('test_*.py'):
        parts = path.relative_to(root).parts
        if parts[0] in ('.git', '.venv', '__pycache__') or parts[:2] == ('scripts', 'ci'):
            continue
        if str(path.relative_to(root)) not in tests:
            raise ValueError('unclassified test location: ' + str(path.relative_to(root)))
    for name in tests:
        path = root / name
        if not path.is_file() or path.is_symlink() or any(not part.isidentifier() for part in Path(name).with_suffix('').parts):
            raise ValueError('unsupported test path')
        parent = path.parent
        while parent != root:
            if not (parent / '__init__.py').is_file():
                raise ValueError('nested test directory is not importable: ' + str(parent.relative_to(root)))
            parent = parent.parent
    return tests


def full_plan(root, reason):
    return {'mode': 'full', 'selected': discovered_tests(root), 'excluded': {},
            'changed': [], 'reasons': [reason]}


def policy_result(policy, changes, old, new):
    # Only BASE policy bytes are executed. BASE emits decisions, never commands;
    # the current checkout supplies only data and the fixed executor below.
    data = json.dumps({'changes': changes, 'old': old, 'new': new}).encode()
    if len(data) > LIMIT or len(policy) > LIMIT:
        raise ValueError('policy input too large')
    with tempfile.TemporaryDirectory(prefix='mfh-app-base-policy-') as tmp:
        path = Path(tmp) / 'policy.py'
        path.write_bytes(policy)
        env = {k:v for k,v in os.environ.items() if not k.startswith(('GIT_', 'PYTHON', 'BASH_FUNC_')) and k not in ('BASH_ENV', 'ENV')}
        p = subprocess.run([sys.executable, '-I', str(path), '--policy'], input=data,
                           capture_output=True, env=env, timeout=30)
    if p.returncode or not 0 < len(p.stdout) <= LIMIT:
        raise ValueError('BASE policy failed')
    def unique_fields(pairs):
        value = {}
        for key, item in pairs:
            if key in value:
                raise ValueError('duplicate policy field')
            value[key] = item
        return value
    result = json.loads(p.stdout, object_pairs_hook=unique_fields)
    allowed = test_files(new)
    if (type(result) is not dict or set(result) != {'mode','selected','excluded','reasons','changed'}
        or result['mode'] not in ('full','impact') or type(result['selected']) is not list
        or result['selected'] != [p for p in allowed if p in result['selected']]
        or type(result['excluded']) is not dict or set(result['excluded']) != set(allowed)-set(result['selected'])
        or any(type(v) is not str or not v for v in result['excluded'].values())
        or type(result['reasons']) is not list or not result['reasons']
        or any(type(x) is not str or not x for x in result['reasons'])
        or result['changed'] != sorted(set(changes))
        or (result['mode'] == 'full' and result['selected'] != allowed)):
        raise ValueError('invalid BASE decision')
    return result


def plan(root, base, head):
    try:
        if not SHA.fullmatch(base or '') or not SHA.fullmatch(head or ''):
            raise ValueError('BASE/HEAD missing or invalid')
        if git(root, 'remote', 'get-url', 'origin').decode().strip() != ORIGIN:
            raise ValueError('noncanonical origin')
        if git(root, 'rev-parse', 'HEAD').decode().strip() != head:
            raise ValueError('checkout does not match HEAD')
        if git(root, 'rev-parse', '--is-shallow-repository').strip() != b'false':
            raise ValueError('incomplete history')
        git(root, 'merge-base', '--is-ancestor', base, 'refs/remotes/origin/main')
        merge_bases = git(root, 'merge-base', '--all', base, head).decode().splitlines()
        if len(merge_bases) != 1:
            raise ValueError('missing or ambiguous merge base')
        ancestor = merge_bases[0]
        paths = [p.decode('utf-8') for p in git(root, 'diff', '--no-ext-diff', '--no-textconv', '--no-renames', '--name-only', '-z', ancestor, head).split(b'\0') if p]
        old, new = sources(root, base), sources(root, head)
        if discovered_tests(root) != test_files(new):
            raise ValueError('test discovery differs from HEAD tree')
        policy = git(root, 'show', base + ':' + POLICY_SOURCE)
        digest = hashlib.sha256(policy).hexdigest()
        if b'\nPOLICY_PROTOCOL = 2\n' not in policy:
            result = full_plan(root, 'BASE lacks policy protocol 2; bootstrap full')
            result['changed'] = sorted(set(paths))
        else:
            result = policy_result(policy, paths, old, new)
        result.update(base=base, head=head, merge_base=ancestor, policy_sha256=digest,
                      diff_sha256=hashlib.sha256(json.dumps(sorted(set(paths))).encode()).hexdigest())
        return result
    except Exception as exc:
        result = full_plan(root, f'fail-closed selection: {type(exc).__name__}')
        result.update(base=base, head=head, merge_base=None, policy_sha256=None, diff_sha256=None)
        return result


def scheduled_plan(root):
    sha = os.environ.get('GITHUB_SHA', '')
    if (os.environ.get('GITHUB_EVENT_NAME') != 'schedule' or
        os.environ.get('GITHUB_REPOSITORY') != REPOSITORY or
        os.environ.get('GITHUB_REF') != 'refs/heads/main' or not SHA.fullmatch(sha)):
        raise ValueError('unsupported schedule provenance')
    if git(root, 'remote', 'get-url', 'origin').decode().strip() != ORIGIN:
        raise ValueError('noncanonical origin')
    if git(root, 'rev-parse', '--is-shallow-repository').strip() != b'false':
        raise ValueError('incomplete history')
    if git(root, 'rev-parse', 'HEAD').decode().strip() != sha:
        raise ValueError('schedule checkout mismatch')
    git(root, 'merge-base', '--is-ancestor', sha, 'refs/remotes/origin/main')
    result = full_plan(root, 'scheduled full regression')
    result.update(base=sha, head=sha, merge_base=sha, policy_sha256=None, diff_sha256=None)
    return result


def execute(root, selection):
    # Always common static checks + selector tests, even docs-only.
    subprocess.run([sys.executable, 'scripts/ci/check_package.py'], cwd=root, check=True)
    discovery = ('import sys,unittest; s=unittest.TestLoader().discover(sys.argv[1],pattern="test_*.py"); '
                 'n=s.countTestCases(); print("discovered tests:",n,flush=True); '
                 'sys.exit(0 if n and unittest.TextTestRunner(verbosity=2).run(s).wasSuccessful() else 1)')
    subprocess.run([sys.executable, '-c', discovery, 'scripts/ci'], cwd=root, check=True)
    if selection['mode'] == 'full':
        subprocess.run([sys.executable, '-c', discovery, '.'], cwd=root, check=True)
    elif selection['selected']:
        names = [p[:-3].replace('/', '.') for p in selection['selected']]
        selected = ('import sys,unittest; s=unittest.TestLoader().loadTestsFromNames(sys.argv[1:]); '
                    'n=s.countTestCases(); print("selected tests:",n,flush=True); '
                    'sys.exit(0 if n and unittest.TextTestRunner(verbosity=2).run(s).wasSuccessful() else 1)')
        subprocess.run([sys.executable, '-c', selected, *names], cwd=root, check=True)


def main():
    p = argparse.ArgumentParser()
    p.add_argument('--base', default='')
    p.add_argument('--head', default='')
    p.add_argument('--run', action='store_true')
    p.add_argument('--policy', action='store_true')
    p.add_argument('--full-scheduled', action='store_true')
    p.add_argument('--root', default='')
    args = p.parse_args()
    if args.policy:
        if args.run or args.base or args.head or args.full_scheduled or args.root:
            raise ValueError('incompatible policy arguments')
        raw = sys.stdin.buffer.read(LIMIT + 1)
        if not 0 < len(raw) <= LIMIT:
            raise ValueError('empty or oversized policy input')
        data = json.loads(raw)
        if type(data) is not dict or set(data) != {'changes','old','new'}:
            raise ValueError('invalid policy input')
        print(json.dumps(classify(data['changes'], data['old'], data['new'])))
        return
    root = Path(args.root).resolve() if args.root else ROOT
    if root != Path.cwd().resolve():
        raise ValueError('driver root must be the current checkout')
    if args.full_scheduled:
        if args.run or args.base or args.head:
            raise ValueError('incompatible schedule arguments')
        result = scheduled_plan(root)
    else:
        result = plan(root, args.base, args.head)
    rendered = json.dumps(result, indent=2)
    print(rendered, flush=True)
    (root/'.ci').mkdir(exist_ok=True)
    (root/'.ci/selection.json').write_text(rendered+'\n')
    if args.run or args.full_scheduled:
        execute(root, result)


if __name__ == '__main__':
    main()
