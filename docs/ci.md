# Application CI by change impact

Required PR workflow / job: `PR Blocking Validation` / `blocking-checks` on PRs to
main. Retain the emitted full context `PR Blocking Validation / blocking-checks
(pull_request)` after first observation; Human binds that exact context and one
independent approval in app branch protection, with no agent/admin bypass.
No Advisory copy or infrastructure checker is necessary in the new repo.

Use the authorized user-scope CI runner through `mfh-ci` and its CI tools image
(Python 3.11+, Git, Bash, PyYAML already installed). No apt/pip provisioning,
Docker, deployment secrets, external SDK/live API tests or additional runner.
The Pi5 runner rollout and its residual risks are documented in infrastructure issue #897. `mfh-deploy` belongs only to the separate deploy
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
regression**, never a skip; incomplete or unimportable discovery stops the job. Checkout failure cannot be repaired by fallback.

| Change | Dependencies / selection | Tests |
|---|---|---|
| README, ordinary docs Markdown, knowledge concepts | common static validation only | Python/YAML/link/OKF checks, selector and checkout regression tests; no app suite |
| `swarm_agent/*.py` | BASE + HEAD static import graph; reverse transitive closure | all reached test modules, including fixture imports and dynamic literal imports |
| `test_*.py`, `tests/*.py` | changed tests and transitive test consumers | reached test modules |
| deletion / rename / mixed changes | union old/new paths and both graphs | deletion/rename and parse/unknown dependency => full |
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

## BASE policy and weekly full regression (#913)

The workflow loads the driver and decision policy from the verified event BASE, after canonical
origin, checkout HEAD, non-shallow history, BASE ancestry and merge-base checks.
BASE receives the union of BASE/HEAD source graphs as data and returns decisions,
not commands; the trusted BASE driver validates decision shape and discovers tests.
The pre-v2 BASE has no policy protocol, so a fixed bootstrap embedded in the
reviewed workflow runs all application tests without invoking the HEAD driver.
Selector/harness changes, deletions, unknowns and errors
are full or STOP. A nested test lacking package `__init__.py`, unsupported link,
empty suite, unclassified test location or failed execution cannot yield success. `read_text`, `read_bytes`,
`open`, and `getsource` dependencies stay conservative. The `.ci/selection.json`
report includes the BASE policy and diff hashes when known. The workflow and
checker in HEAD remain a joint trust boundary: BASE selection cannot independently
defeat a coordinated change to both; review and branch protection remain essential.

The candidate `Weekly Full Regression / weekly-full` uses the same executor,
common package checks and full discovery as PR, with a different context, no
services and `mfh-ci`. It checks schedule event, repository, main ref, exact
checkout SHA and ancestry. Its proposed cron is `0 4 * * 0` (04:00 UTC intended),
30 minutes after the infra candidate; capacity 1 may still cause queueing. A
winter natural run of the existing infra scheduler was consistent with UTC;
DST and this new app schedule have not been independently observed. **Merge
activates this schedule:** independent review and explicit Human R3 approval
for timing/capacity/activation are required before merge. Observe the first
natural run, never treat it as the required PR check, and do not dispatch an
artificial run for this change.

Rollback source by reverting the CI workflow, selector, checker, tests and docs
together, preserving the existing `PR Blocking Validation / blocking-checks
(pull_request)` required context. Human disables any already active schedule
through the authorized path. No application runtime, image or registry change is
part of this proposal. CI success is evidence for its exact HEAD, not deployment.

## Latest HEAD (#886 proposal)

PR Blocking checks the event HEAD against the canonical branch fetched with the existing reader credential before checkout and test selection. Missing or obsolete HEAD fails, never SUCCESS. After activation of the reviewed shared worker snapshot, explicit delivery may cancel only verified obsolete PR Validation runs through the targeted native endpoint; denied or uncertain cancellation is LIMIT and does not undo the delivery. Native group concurrency remains disabled: stale reruns or reordered events could otherwise cancel the current run. The server permission, runner cancellation cleanup and residual writer race require controlled live acceptance after review, merge and GO. See infrastructure `docs/runbooks/delivery-explicit-886.md`; weekly schedule and #954 remain outside scope.
