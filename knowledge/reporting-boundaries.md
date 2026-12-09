---
type: Concept
title: ai-agent analysis and reporting boundaries
description: Daily scheduling, Loki retrieval, cluster analysis, email preparation and SMTP delivery have separate success conditions.
tags: [ai-agent, cron, loki, reporting, smtp, troubleshooting]
status: draft
owner: "ChatGPT — editorial curation only; no runtime authority"
source_commit: 6b61400cce231fee106f561acc293ae3eaa11f32
scope: observability-ai
sources:
  - id: entrypoint
    resource: ../swarm_agent/__main__.py
    title: Daily cron registration and execution
  - id: orchestration
    resource: ../swarm_agent/orchestrator.py
    title: Analysis and reporting handoff
  - id: classification
    resource: ../swarm_agent/llm.py
    title: Validated and incomplete model classifications
  - id: catalog
    resource: ../swarm_agent/catalog_updater.py
    title: Exact confirmed normal matching
  - id: email
    resource: ../swarm_agent/email_client.py
    title: Summary email behavior
  - id: runbook
    resource: http://192.168.3.4:3000/massimo/swarm-infra/src/commit/6b61400cce231fee106f561acc293ae3eaa11f32/docs/ai-agent/ai-agent-deploy-guide.md
    title: Canonical ai-agent operational instructions
---

# Relationship

The daily scheduler can fire without completing an analysis: the versioned `run_daily` code checks infrastructure health and the Loki event batch before calling the orchestrator. The orchestrator may complete while assembling **no investigate results**, and the email client intentionally skips an empty result set or operates in dry-run. Even an SMTP send attempt does not prove recipient delivery.[^entrypoint][^orchestration][^email]

An admitted batch can finish with incomplete classifications. Exact confirmed normal patterns bypass model analysis; model failures and insufficient confidence remain pending rather than benign. Source coverage, classification retention and timely processing are separate boundaries. Complete Loki leaf intervals establish API-range coverage while incomplete ranges and classifications persist in existing audited storage. This retention is not an automatic retry queue. Cooperative priority between clusters does not establish a hard delay bound. Summary reporting can expose pending work without resolving it.[^orchestration][^classification][^catalog]

An LLM normal-operation verdict does not justify suppressing alerts on unrelated devices. Auto-silence remains fail-closed without proven identity/benignity; preserving catalog and summary behavior grants no suppression authority.[^orchestration]

# When useful

Use this concept to scope a missing-summary investigation before opening only the relevant code and approved live evidence. Distinguish scheduling, data acquisition, processing, summary assembly, SMTP configuration, outbound transport and mailbox acceptance. An incident iTop create is a distinct downstream effect and should never be enabled to test email.

# Evidence limits

Whether today's cron fired, the service is running, its current `DRY_RUN`/SMTP secret mode, Loki availability, external SMTP acceptance or actual email receipt are **UNKNOWN** from repository-only evidence. Do not infer service health from a public `/health` response alone or turn `DRY_RUN=false` on merely to test. Operational credentials, restart and live webhook invocations require their own authorization.

[^entrypoint]: Canonical entrypoint.
[^orchestration]: Canonical processing handoff.
[^email]: Canonical SMTP implementation.

[^classification]: Canonical classification validation.
[^catalog]: Canonical normal-operation identity and confirmation.

Migration provenance: source_commit belongs to `massimo/swarm-infra`; byte-identical application sources are listed in [extraction provenance](../docs/extraction-provenance.json). Local source references bind to this offline package. No app commit or live freshness is implied.
