---
type: Concept
title: ai-agent durable incident lifecycle and iTop write boundary
description: Finding classification, durable episode state and authorized iTop Incident/link writes are separate responsibilities.
tags: [ai-agent, itop, incident, idempotency, ledger, authorization]
status: draft
owner: "ChatGPT — editorial curation only; no runtime authority"
source_commit: 6b61400cce231fee106f561acc293ae3eaa11f32
scope: observability-ai
sources:
  - id: router
    resource: ../swarm_agent/incident_router.py
    title: Finding route classification
  - id: orchestration
    resource: ../swarm_agent/orchestrator.py
    title: Candidate validation and observed Incident outcomes
  - id: ledger
    resource: ../swarm_agent/incident_ledger.py
    title: Durable episode and write-intent contract
  - id: adapter
    resource: ../swarm_agent/incident_adapter.py
    title: iTop Incident and relationship adapter
  - id: notifications
    resource: ../swarm_agent/incident_notifications.py
    title: Offline confirmed Incident event planning
  - id: contract
    resource: http://192.168.3.4:3000/massimo/swarm-infra/src/commit/6b61400cce231fee106f561acc293ae3eaa11f32/docs/ai-agent/pathb-incident-adapter.md
    title: Canonical Path B controls and replay
  - id: completion
    resource: http://192.168.3.4:3000/massimo/swarm-infra/src/commit/6b61400cce231fee106f561acc293ae3eaa11f32/docs/roadmap/agentic-v4.5/phase-14-completion-2026-10-20.md
    title: Dated proof of controlled Path B test
---

# Relationship

A finding can be classified as actionable without authorizing an external write. An episode ID and durable ledger distinguish repeated evidence from new incidents, while the adapter performs guarded lookup, create and link reconciliation against allowlisted CMDB objects. An ambiguous result must remain fail-closed rather than trigger a blind retry.[^router][^ledger][^adapter][^contract]

Classification pending and Incident pending belong to different boundaries: one lacks a reliable finding, the other has an actionable candidate whose remote or local processing is incomplete. Durable classification/acquisition backlog is separate from Incident write intent; recovering an input never authorizes replay of an UNCERTAIN create. An admitted cluster is never a confirmed Incident merely because it was analyzed or stored as a NEW episode. Validated critical findings are not demoted solely by a warning-priority threshold, but critical prioritization still grants no external-write authority. Correlation by fingerprint cannot establish that distinct signatures represent distinct operational faults. Matching service identity and overlapping source time can support a causal review proposal without merging episodes or authorizing a relationship. Model-only critical severity requires source corroboration; it is distinct from authoritative urgent input.[^orchestration][^router][^ledger]

A newly confirmed first creation and a reused Incident are different events. With explicit opt-in, durable confirmation and outbox eligibility share one local commit; a later lookup cannot retroactively enroll historical Incidents or legacy intents. Pending CI links do not erase Incident confirmation. Critical/warning may be enrolled, while info remains log-only.[^adapter][^ledger]

An outbox intent, an attempted send, transport acceptance and operator receipt are distinct facts. Durable attempt state blocks a second send after a crash or ambiguous response. Reconciliation queries the exact event and attempt; only definitive non-send evidence can make it pending again. Audit/state agreement is a precondition, not something a retry may repair by erasing history. Transport acceptance never establishes recipient delivery or exactly-once behavior.[^ledger][^notifications]

# When useful

Use this concept when investigating or planning the future persistent Path B activation. The code requires both global `DRY_RUN=false` **and** `AI_AGENT_INCIDENT_MODE=apply`, as well as required configuration, dedicated credentials, mapping and authorized Human production gate. A Gitea issue is not the direct output of this path.

# Evidence limits

The dated Phase 14 closeout reports a controlled Incident creation and independent readback; it **does not** attest that persistent apply is running today. Existing ledger consistency, current profile grants, deployed image, reachable iTop and writable storage are **UNKNOWN** without separately approved observations. Outbox APIs are not wired into cron/webhook and provide no concrete sender; tests inject fake transports only. Remote iTop create and local confirmation are not a distributed transaction: a crash before local confirmation can still require Path B recovery without notification backfill. Missing audit after a partial commit blocks recovery; filesystem guarantees and future transport reconciliation remain unverified for production. Knowledge concepts provide no write authority and may not be used as credentials/recovery instructions.

[^router]: Versioned routing.
[^ledger]: Persistent episode state.
[^adapter]: Guarded adapter.
[^contract]: Operational contract and gates.

[^notifications]: Offline planning, fake transport custody and bounded reconciliation contract.

[^orchestration]: Canonical complete classification and separate candidate/confirmed/reused/pending accounting.

Migration provenance: source_commit belongs to `massimo/swarm-infra`; byte-identical application sources are listed in [extraction provenance](../docs/extraction-provenance.json). Local source references bind to this offline package. No app commit or live freshness is implied.
