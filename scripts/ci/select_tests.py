#!/usr/bin/env python3
"""Deterministic application regression selection; uncertainty means full suite.

Uses the union of BASE/HEAD import graphs, including test-to-test fixture imports.
No infrastructure checks, network, runtime imports, or application execution here.
"""
from __future__ import annotations
import argparse
import ast
import json
from pathlib import Path
import re
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[2]
SHA = re.compile(r'[0-9a-f]{40}\Z')


def git(root, *args):
    return subprocess.check_output(['git', *args], cwd=root, stderr=subprocess.DEVNULL)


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


def full_plan(root, reason):
    # HEAD dependency failure must never reduce discovery or produce zero tests.
    tests = sorted(str(p.relative_to(root)) for p in root.glob('test_*.py'))
    tests += sorted(str(p.relative_to(root)) for p in (root/'tests').rglob('test_*.py'))
    if not tests:
        raise ValueError('full fallback has no tests')
    return {'mode': 'full', 'selected': tests, 'excluded': {}, 'changed': [], 'reasons': [reason]}


def plan(root, base, head):
    try:
        if not SHA.fullmatch(base or '') or not SHA.fullmatch(head or ''):
            raise ValueError('BASE/HEAD missing or invalid')
        if git(root, 'rev-parse', 'HEAD').decode().strip() != head:
            raise ValueError('checkout does not match HEAD')
        if git(root, 'rev-parse', '--is-shallow-repository').strip() != b'false':
            raise ValueError('incomplete history')
        merge_bases = git(root, 'merge-base', '--all', base, head).decode().splitlines()
        if len(merge_bases) != 1:
            raise ValueError('missing or ambiguous merge base')
        ancestor = merge_bases[0]
        # --no-renames represents rename as deletion + addition, preserving both
        # old/new dependency paths. NUL separation handles spaces safely.
        paths = [p.decode('utf-8') for p in git(root, 'diff', '--no-renames', '--name-only', '-z', ancestor, head).split(b'\0') if p]
        result = classify(paths, sources(root, ancestor), sources(root, head))
        result.update(base=base, head=head, merge_base=ancestor)
        return result
    except Exception as exc:  # any selector uncertainty requires full regression
        result = full_plan(root, f'fail-closed selection: {type(exc).__name__}')
        result.update(base=base, head=head, merge_base=None)
        return result


def execute(root, selection):
    # Always common static checks + selector tests, even docs-only.
    subprocess.run([sys.executable, 'scripts/ci/check_package.py'], cwd=root, check=True)
    subprocess.run([sys.executable, '-m', 'unittest', 'discover', '-s', 'scripts/ci', '-p', 'test_*.py'], cwd=root, check=True)
    if selection['mode'] == 'full':
        subprocess.run([sys.executable, '-m', 'unittest', 'discover', '-s', '.', '-p', 'test_*.py'], cwd=root, check=True)
    elif selection['selected']:
        names = [p[:-3].replace('/', '.') for p in selection['selected']]
        subprocess.run([sys.executable, '-m', 'unittest', *names], cwd=root, check=True)


def main():
    p=argparse.ArgumentParser();p.add_argument('--base', default='');p.add_argument('--head', default='');p.add_argument('--run', action='store_true')
    args=p.parse_args();result=plan(ROOT,args.base,args.head)
    rendered=json.dumps(result,indent=2)
    print(rendered, flush=True)
    (ROOT/'.ci').mkdir(exist_ok=True);(ROOT/'.ci/selection.json').write_text(rendered+'\n')
    if args.run:execute(ROOT,result)

if __name__ == '__main__':main()
