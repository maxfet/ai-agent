# MFH ai-agent — common agent entrypoint

Scope: application repository `massimo/ai-agent`. Bootstrap is mandatory: if the
client does not discover this file, Human/orchestrator supplies it at the assigned SHA.

Platform constraints and real permissions are binding. Repository precedence:
security/trust boundaries → approved [Role Matrix v4.5](http://192.168.3.4:3000/massimo/swarm-infra/src/commit/83ce7d2565b10b67933dde08f7d01753e98c1b44/docs/roadmap/agentic-v4.5/01-governance-and-routing.md#11-execution-responsibility-model)
→ this entrypoint → client instructions → applicable Skills/runbooks → assigned WP.
The [governance contract](http://192.168.3.4:3000/massimo/swarm-infra/src/commit/83ce7d2565b10b67933dde08f7d01753e98c1b44/docs/runbooks/agentic-governance.md)
remains canonical. Pins are the approved migration baseline; governance pin changes
require review and must not silently freeze or supersede later approved policy.

ChatGPT owns design, architecture, orchestration, assignment and review. Local
Codex/Copilot implements, tests and hands back only delegated work. Human alone
approves/merges and activates credentials/grants/capabilities and standing profiles.
No agent may self-approve, merge, acquire privileges or use supervisor/Human fallback.
An unresolved role conflict is `ROLE CONFLICT — STOP` on the affected operation.

Confirm issue, scope, baseline and single writer; preserve unrelated changes and use
linked worktrees in the single local clone. Read [source map](docs/source-contract.md)
and only relevant dependencies. Reuse swarm-infra's existing pre-change audit,
PR lifecycle and OKF semantic maintenance Skills via its approved checkout;
[Skill references](docs/agent-routing.md) describe progressive routing.
No new app Skill or provider adapter is introduced.

Read [contracts](docs/application-contracts.md) for cross-repo boundaries. Application
code/tests/dependencies/Dockerfile and optional draft knowledge belong here only
after Human cutover. Production Compose, deploy, digest admission, secret provisioning,
iTop grants, networking, state mounts/backups/CMDB and runtime runbooks stay in
swarm-infra. Never edit production-mounted files or infer live facts from Git.
Knowledge is optional: at most 1–2 relevant concepts, then canonical sources.

Use the canonical standing-authorization contract for registered Build/Deploy Service requests.
An applicable active, technically verified profile permits standard assigned
operations without a new GO. Exceptions/new capabilities still require Human.
No direct production/iTop/email/scheduler/webhook/state operation is authorized here.
Keep both DRY_RUN and Path B gates; no outbox activation, UNCERTAIN retry or ledger
cleanup as recovery. Tests use synthetic inputs and temporary state.
Do not expose secrets or raw sensitive payloads in evidence.

Report issue/branch/SHA, scope, tests/CI, OKF impact, limits and Human gates;
finish `CHATGPT HANDOFF REQUIRED`. Green CI grants no runtime or merge authority.

The shared #886 delivery proposal becomes effective only after coordinated
review, merge and operational GO. Until then verify the installed hook: older
snapshots may publish automatically on commit. See `docs/agent-routing.md`.
