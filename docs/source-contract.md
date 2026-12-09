# ai-agent — authoritative source map and reading contract

**Purpose:** selective, task-based entrypoint to canonical code and supporting runbooks. This is a documentation index, **not** a duplicate specification, execution instruction override, or attestation of the currently deployed digest. **Original reviewed source commit:** `4299276099895abdb5fe51e436c8530ed9227460`. **Notification/outbox delta reviewed:** `8408724aaf6b5aa5fbe813952140e9388c22e495` (#839, parent #836).

| Question / boundary | Source of truth for versioned behavior | Related instruction/evidence |
|---|---|---|
| Cron registration, daily preconditions and early return | [`__main__.py`](../swarm_agent/__main__.py) | [deploy guide](http://192.168.3.4:3000/massimo/swarm-infra/src/commit/6b61400cce231fee106f561acc293ae3eaa11f32/docs/ai-agent/ai-agent-deploy-guide.md) |
| Filtering, clustering, complete admitted-batch classification, verdict dispatch | [`sift.py`](../swarm_agent/sift.py), [`orchestrator.py`](../swarm_agent/orchestrator.py) | [deploy guide](http://192.168.3.4:3000/massimo/swarm-infra/src/commit/6b61400cce231fee106f561acc293ae3eaa11f32/docs/ai-agent/ai-agent-deploy-guide.md) |
| SMTP setup, empty result skip, dry-run, send/exceptions | [`email_client.py`](../swarm_agent/email_client.py), [`secrets_loader.py`](../swarm_agent/secrets_loader.py) | [secret migration plan](http://192.168.3.4:3000/massimo/swarm-infra/src/commit/6b61400cce231fee106f561acc293ae3eaa11f32/docs/ai-agent/docker-secrets-migration-plan-579.md) |
| Loki acquisition and upstream data filters | [`loki_client.py`](../swarm_agent/loki_client.py), [`__main__.py`](../swarm_agent/__main__.py) | [deploy guide](http://192.168.3.4:3000/massimo/swarm-infra/src/commit/6b61400cce231fee106f561acc293ae3eaa11f32/docs/ai-agent/ai-agent-deploy-guide.md) |
| Incident classification and two-gate apply | [`incident_router.py`](../swarm_agent/incident_router.py), [`orchestrator.py`](../swarm_agent/orchestrator.py) | [adapter contract](http://192.168.3.4:3000/massimo/swarm-infra/src/commit/6b61400cce231fee106f561acc293ae3eaa11f32/docs/ai-agent/pathb-incident-adapter.md) |
| Durable episode / lookup / fail-closed | [`episode_fingerprint.py`](../swarm_agent/episode_fingerprint.py), [`incident_ledger.py`](../swarm_agent/incident_ledger.py), [`incident_adapter.py`](../swarm_agent/incident_adapter.py) | [Path B completion](http://192.168.3.4:3000/massimo/swarm-infra/src/commit/6b61400cce231fee106f561acc293ae3eaa11f32/docs/roadmap/agentic-v4.5/phase-14-completion-2026-10-20.md) |
| Offline Incident event planning, outbox and fake transport ACK (no runtime wiring) | [`incident_notifications.py`](../swarm_agent/incident_notifications.py), [`incident_adapter.py`](../swarm_agent/incident_adapter.py), [`incident_ledger.py`](../swarm_agent/incident_ledger.py) | [WP-AI-836-02 change](http://192.168.3.4:3000/massimo/swarm-infra/src/commit/6b61400cce231fee106f561acc293ae3eaa11f32/changes/CHANGE-20261203-ai-agent-notification-outbox.md) |
| Operator replay and exceptional recovery | [`incident_replay.py`](../swarm_agent/incident_replay.py), [`incident_link_recovery.py`](../swarm_agent/incident_link_recovery.py), [`incident_retry.py`](../swarm_agent/incident_retry.py) | [exceptional retry](http://192.168.3.4:3000/massimo/swarm-infra/src/commit/6b61400cce231fee106f561acc293ae3eaa11f32/docs/ai-agent/pathb-exceptional-retry.md) |
| Image, mounts, placement, external secret names | [infrastructure Compose](http://192.168.3.4:3000/massimo/swarm-infra/src/commit/6b61400cce231fee106f561acc293ae3eaa11f32/stacks/ai-agent/docker-compose.yml), [`Dockerfile`](../Dockerfile) | [deploy guide](http://192.168.3.4:3000/massimo/swarm-infra/src/commit/6b61400cce231fee106f561acc293ae3eaa11f32/docs/ai-agent/ai-agent-deploy-guide.md) |
| Context, governance, external CMDB | [repo `AGENTS.md`](http://192.168.3.4:3000/massimo/swarm-infra/src/commit/6b61400cce231fee106f561acc293ae3eaa11f32/AGENTS.md), [workspace map](http://192.168.3.4:3000/massimo/swarm-infra/src/commit/6b61400cce231fee106f561acc293ae3eaa11f32/.vscode/workspace-map.yml) | [ai-agent stack context](http://192.168.3.4:3000/massimo/swarm-infra/src/commit/6b61400cce231fee106f561acc293ae3eaa11f32/.vscode/agent-context/stacks/ai-agent.md) |

Use existing `test_llm.py`, `test_incident_*.py` and `tests/` for regressions; inspect test discovery and entrypoints before choosing a command. Don't infer that historical green CI or a prior image tag implies current production behavior.

## Minimal read paths for current work

**Email incident (diagnosis first):** `__main__.py` → `orchestrator.py` → `email_client.py`; inspect `loki_client.py`, `health.py` and `secrets_loader.py` only if evidence points there. Establish actual schedule/task/logs only from authorized runtime reads. Email suppression when zero results is not proof SMTP is broken. Do not print secrets or full message bodies.

**Future permanent iTop Incident apply:** `incident_router.py` → `orchestrator.py` → `incident_ledger.py` → `incident_adapter.py`; use [Path B provisioning](http://192.168.3.4:3000/massimo/swarm-infra/src/commit/6b61400cce231fee106f561acc293ae3eaa11f32/docs/ai-agent/pathb-runtime-provisioning.md) and dated Phase 14 completion. A controlled historical test of `Incident::5` is not proof live apply is currently enabled.

## Documentation drift and ambiguity

- [Stack context](http://192.168.3.4:3000/massimo/swarm-infra/src/commit/6b61400cce231fee106f561acc293ae3eaa11f32/.vscode/agent-context/stacks/ai-agent.md) contains legacy “Path B planned” wording that differs from [Phase 14 completion](http://192.168.3.4:3000/massimo/swarm-infra/src/commit/6b61400cce231fee106f561acc293ae3eaa11f32/docs/roadmap/agentic-v4.5/phase-14-completion-2026-10-20.md). Neither the old text nor this index may override explicit grants/live gates; flag to ChatGPT for separate correction.
- [`email_client.py`](../swarm_agent/email_client.py) retains Gitea-related labels/formatting while the application no longer creates Gitea issues directly (#695). Treat as a code/UX review candidate, not evidence of a running Gitea integration.
- No one may infer current SMTP credentials, deployed image, task health, scheduled-run results or backup restorability from these Git files. Record **UNKNOWN** until authorized verification.

## Offline notifications — WP-AI-836-01 / WP-AI-836-02

The planner and outbox APIs are not called by cron, webhook or orchestrator.
No concrete HTTP/SMTP/push transport is provided. Existing DRY_RUN/apply, email
and routing gates are unchanged. Only fake clients/temporary stores are used
for this increment; code availability is not production authorization.

### Confirmation and enrollment

Adapter `newly_created` still requires first create, exact readback and durable
confirmation, and excludes lookup/replay/exceptional retry. The separate planner
validates that provenance and creates new versioned outbox entries under the
ledger lock. Critical/warning are eligible; info stays log-only.

The optional `IncidentAdapterConfig.plan_notifications` defaults to False and
is not wired to runtime flags. If explicitly enabled for a new first creation,
`INCIDENT_CONFIRMED` and `notification_plan` commit together using the existing
JSON/pending-audit/JSONL protocol. Link reconciliation preserves this event even
if links are pending or the planner is never reached. Failure after remote iTop
create but before durable local confirmation still needs Path B reconciliation;
lookup cannot reconstruct eligibility or backfill a missing event.

`notification_intents` remains immutable. Additive `notification_outbox` records
carry state and attempt number; `outbox_version: 1` is recorded on enrollment.
Historical NOTIFICATION_PLANNED records without a version remain valid dedup
intents, **not deliverable outbox entries**. No migration or retroactive scan is
performed. New readers accept legacy records; mixed writers/downgrade against
new data are not certified. No ledger deletion is a recovery procedure.

### Attempt, acknowledgement and reconciliation

`inspect_notification`, `deliver_notification` and `reconcile_notification`
select exactly one episode/event; mutation also requires `expected_attempt`.
The existing lock spans validation, persistence and fake transport invocation.
It does not represent an authorization system or a production transport.

| State/result | Meaning and permitted next action |
|---|---|
| PENDING | Enrolled event awaiting an explicitly selected attempt. |
| SENDING_INTENT | Attempt counter advanced and durably recorded before invoking fake send. Crash anywhere afterward requires reconciliation, never automatic resend. |
| ACCEPTED_BY_TRANSPORT | Definitive transport acceptance; terminal for this event, **not proof of operator receipt**. |
| UNCERTAIN | Exception, timeout or ambiguous result; send blocked. Only a query for this exact idempotency key/attempt may reconcile. |
| DEFINITELY_NOT_SENT | Explicit transport evidence returns an uncertain/sending event to PENDING; another send needs a separate explicit selection with the current attempt counter. |

`TransportOutcome.ACCEPTED`, `DEFINITELY_NOT_SENT`, `UNKNOWN` are the injected
contract. Other response shapes and exceptions become UNKNOWN. Reconciliation
calls only the fake query method; it never sends. Payload is exactly event_id,
incident_ref, event_type and severity; event_id is also the idempotency key.
No logs, LLM content, raw errors, credentials, personal data or receipts persist
in the transport payload/audit. Neither the interface nor a future HTTP 2xx
establishes recipient delivery or exactly-once semantics.

### Crash consistency and limits

Every outbox operation reconstructs enrolled metadata and allowed transitions
from the existing audit, checks notification record hashes and compares it with
JSON. Missing/mismatched state, unknown versions and stale attempt selections
fail closed. Incident episode statuses are not changed by outbox transitions.

A state write without its matching audit append remains blocked for manual
recovery. If audit append succeeded but final pending-marker cleanup failed,
the existing loader can finalize that verified pair. A failed ACK commit never
permits automatic resend. Inspection can perform that existing pending-marker
finalization; it is not guaranteed to be a byte-preserving filesystem read.

The lock is held during fake I/O and audit verification scans existing history;
no latency/storage guarantees for real transports or Gluster/NFS are asserted.
Real transport, trustworthy reconciliation evidence, runtime wiring and the
independent ai-agent/iTop failure alert require later design and authorization.

## Admitted-cluster classification — #844 (offline source change)

`orchestrator.run` processes the admitted batch without an LLM/Incident count
quota. Legacy `MAX_ISSUES_PER_RUN`, `CRON_MAX_ISSUES_PER_RUN` and
`WEBHOOK_MAX_ISSUES_PER_RUN` settings no longer affect classification;
`RunResult`/webhook `issues_opened` and `skipped_guardrail` remain zero for
compatibility. `normal_op_added` still includes known-normal catalog hits;
`known_normal` identifies that subset. `log_only` counts benign/non-actionable
observations, not LLM failures or adapter outcomes.

Every admitted cluster has a terminal `classification` in existing verdict
telemetry: `known_normal`, `normal_operation`, `log_only`, `incident_candidate`
or `classification_pending`. Legacy `verdict` detail is retained. Candidate is
not confirmation: separate counters report verified first creates, remote
readback/reuse and Incident pending (including UNCERTAIN/links pending).

Exact catalog identity, two confirmations and sufficient confidence permit a
bypass. Recognizable kernel faults or upstream critical severity bypass normal
suppression and precede heuristic score; they do not themselves authorize an
Incident. Own verdict logs quoting a critical signature retain the self-log
filter; explicit upstream critical severity/class still takes priority for that
service. A confirmed critical Incident bypasses the warning priority threshold.
Malformed/low-confidence/unavailable LLM output remains pending, never normal.

Cron and webhook classification execute off the event loop, with one in-process
writer and no hidden SDK retries (45-second request timeout). Run metrics expose
queue wait, classification/LLM time, outcomes and available token usage.
No hard latency SLO is asserted. #830 adds durable incomplete classification
and acquisition metadata to existing JSON/audit storage, distinct from Incident
intents, with no automatic replay. The classification gate yields between
clusters to waiting authoritative critical work. Acquisition uses page-size
limits and complete disjoint intervals; irreducible saturation/errors/budget
leave explicit gaps. Webhook limits and representative samples remain unchanged.

Auto-silence is fail-closed pending verified identity/benignity policy; catalog
and email remain separate effects. See the [G5 source contract, acceptance and
recovery plan](http://192.168.3.4:3000/massimo/swarm-infra/src/commit/6b61400cce231fee106f561acc293ae3eaa11f32/docs/ai-agent/g5-safety-and-acceptance.md). A proposal
for correlation is not causal proof or an Incident link. The two Path B gates,
ledger/marker/CI allowlist, UNCERTAIN safeguards and plan_notifications=False
remain binding. This source change is not runtime activation or a G5 apply GO.
