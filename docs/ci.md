# Application CI by change impact

One workflow / one job: `PR Blocking Validation` / `blocking-checks` on PRs to
main. Retain the emitted full context `PR Blocking Validation / blocking-checks
(pull_request)` after first observation; Human binds that exact context and one
independent approval in app branch protection, with no agent/admin bypass.
No Advisory copy or infrastructure checker is necessary in the new repo.

Use the existing QNAP advisory runner through `mfh-ci` and its CI tools image
(Python 3.11+, Git, Bash, PyYAML already installed). No apt/pip provisioning,
Docker, deployment secrets, external SDK/live API tests or additional runner.
The temporary `ubuntu-latest` alias remains on that same runner during the
coordinated #872 migration. `mfh-deploy` belongs only to the separate deploy
runner; this workflow cannot route there. Image certification and technical
activation are governed by the [canonical infrastructure procedure](http://192.168.3.4:3000/massimo/swarm-infra/src/commit/02bf92f50c8950d4a7cbfbae57b1119cea7f8d50/Container%20Station/gitea-runner/ci-tools/README.md)
and the [specific execution steering](http://192.168.3.4:3000/massimo/swarm-infra/issues/872#issuecomment-8830).
Offline application tests mock external boundaries and use existing compatibility
paths without installed SDKs. They do not prove image/SDK integration; native
ARM64 image smoke remains a separate release gate.

Checkout reuses the established protected askpass implementation, canonical app
URL, complete main/head history and exact event `pull_request.head.sha`, with
credential cleanup. Only same-repo PRs targeting main are accepted. Missing or
inconsistent checkout/provenance stops CI. Selector takes immutable event base
and head SHAs, checks checkout HEAD and non-shallow history, computes the single
merge base and a NUL-delimited diff. Rename is delete+add, retaining both paths.
Missing/ambiguous BASE, Git errors or unknown paths fall back to **full app
regression**, never a skip. Checkout failure cannot be repaired by fallback.

| Change | Dependencies / selection | Tests |
|---|---|---|
| README, ordinary docs Markdown, knowledge concepts | common static validation only | Python/YAML/link/OKF checks, selector and checkout regression tests; no app suite |
| `swarm_agent/*.py` | BASE + HEAD static import graph; reverse transitive closure | all reached test modules, including fixture imports and dynamic literal imports |
| `test_*.py`, `tests/*.py` | changed tests and transitive test consumers | reached test modules |
| deletion / rename / mixed changes | union old/new paths and both graphs | union reached modules; parse/unknown dependency => full |
| application contract / source map / architecture | shared semantic boundary | full app suite + common checks |
| Dockerfile / requirements / governance / scripts / CI / selector | cross-cutting / security | full app suite + common checks, including selector positives/negatives |
| unclassified path, unresolved dynamic dependency, selector failure | fail closed | full discovered app suite; an empty suite is an error |

`select_tests.py` parses source/tests without importing production code. Literal
imports, relative imports, package initializers and imports between test fixtures
are included. Source-inspection tests depend conservatively on all app modules.
BASE+HEAD union preserves removed dependency edges. Uncovered source falls back
to full. JSON `.ci/selection.json` lists mode, SHAs/merge base, changed paths,
executed module selection, exclusions and reasons; stdout/step summary preserve
it. A test failure propagates and blocks; the final summary step cannot turn red
green. Common checks always run, including docs changes.

Initial standalone validation runs the complete app suite once before publication.
It is not a permanent force-full setting: later ordinary docs select zero app
tests; source changes use dependencies. Selector/CI changes self-select tests and
full regression. Compare module/test counts, false exclusions, fixture edges and
duration with the first published run; do not infer savings before observation.
The legacy infrastructure A suite remains unchanged until a separate reviewed
cutover updates its consumers. Server CI remains UNKNOWN for this offline package.
