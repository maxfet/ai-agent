# ai-agent — architecture, ownership and future extraction contract

**Classification:** application architecture / planning, not live evidence, production policy or OKF Concept. **Baseline:** main `4299276099895abdb5fe51e436c8530ed9227460`. Original #827 contract; #848/#7864 now authorizes offline extraction preparation only. No publication or ownership cutover is approved by this document.

## Bounded architecture

`APScheduler cron (07:00 local host)` or Grafana webhook → event acquisition (Grafana Cloud Loki, webhook contextual inputs) → sift / priorities / LLM → independent outcome channels: verdict export, email summary for processed investigate results, normal-operation catalog/Alertmanager, and Incident Path B routing/ledger/iTop only when all gates permit. See [code map](source-contract.md) for canonical implementation.

A healthy webhook endpoint does not establish that daily cron ran or SMTP accepted the message. A successful cron start does not prove a nonempty Loki batch, completed LLM, attempted SMTP send or mail delivery. Sending email and creating iTop Incident are **distinct external effects**, not interchangeable health probes. Never use synthetic live webhook/cron tests to probe email while persistent `DRY_RUN=false`: they may create unintended external effects.

## Application source vs infrastructure contract

| Boundary | Candidate extractable application component | Retain in swarm-infra / external authority |
|---|---|---|
| Source and tests | `swarm_agent/`, scoped `test_*.py`, `tests/`, Python dependencies, Dockerfile | CI governance, branch/PR policy, artifact admission |
| Entrypoint and behavior | cron/webhook, event processing, report assembly, Path B adapter/ledger code | Deployment authorization, image selection/digest and rollback |
| Secrets and identity | names-only required variable/secret interface; no values | Provisioning, rotation, iTop profiles and permissions, SMTP credential |
| Persistence | versioned storage schema, episode idempotency and failure semantics | GlusterFS mounts, snapshots/backup, restore evidence, host filesystem |
| Networking | HTTP endpoint contract and external-client dependencies | Swarm network, Cloudflare tunnel, host placement, firewall |
| CMDB | mapping/interface requirements | iTop records, dependency write ownership, current CI relationships |
| Documentation | source/test/contract indexes, concise optional knowledge | operational runbooks and dated incident/production evidence |

**Separation criterion:** an independent repo is considered only after artifact provenance, versioned interface, CI test isolation, transitive dependency validation, backward compatibility with infra Compose/deploy, source-to-image pin/digest, reproducible rollback, and state/backup contract are demonstrated. The original #814 modular-monorepo decision is historical context. #848 authorizes preparation of this selective extraction, conditional on the same admission criteria; no cross-repo publication or production change is authorized yet.

## Cross-boundary change checks

- **Reporting:** trace `__main__.run_daily`, orchestrator output and `email_client` together; distinguish `no raw events`, `no investigate results`, `DRY_RUN`, missing SMTP configuration, transport failure and recipient delivery. Do not assert a failure mode without current evidence. Existing `email_client` has historical Gitea issue terminology: validate semantics against the Path B router before editing.
- **Path B:** code supports Incident/link guarded by `DRY_RUN=false` **and** `AI_AGENT_INCIDENT_MODE=apply`, plus org/base URL, dedicated writer token and idempotency checks. [Path B adapter](http://192.168.3.4:3000/massimo/swarm-infra/src/commit/6b61400cce231fee106f561acc293ae3eaa11f32/docs/ai-agent/pathb-incident-adapter.md) and [runtime provisioning](http://192.168.3.4:3000/massimo/swarm-infra/src/commit/6b61400cce231fee106f561acc293ae3eaa11f32/docs/ai-agent/pathb-runtime-provisioning.md) are canonical; Phase 14 controlled proof is historical, not a standing live GO.
- **Live data:** source intent, historic completion and current Swarm/iTop/scheduler/SMTP state are separate evidence planes. If the observer cannot list ai-agent services, record **UNKNOWN** rather than inferring they are down.
- **Safety:** no deploy/restart, password readback, global secrets mode change or persistent iTop apply without explicitly approved R2/R3 change and Human gate.

## Migration readiness checklist (NOT a migration plan approval)

1. Package-only build/tests pass from an isolated context without copying sibling source.
2. CI and release image are traceable to source SHA, version and immutable digest.
3. Infrastructure Compose consumes versioned artifact; compatibility and rollback verified.
4. Ledger schema/locks, GlusterFS mounts and disaster recovery ownership written and validated.
5. Service/API, SMTP, Loki and iTop contracts versioned; credentials remain externally provisioned.
6. Agent and Human gates unchanged, with no split-brain authoritative configuration.
7. No repository, branch, deployment or data migration before a separate Human GO.
