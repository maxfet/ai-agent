---
okf_version: "0.2"
---

# ai-agent — optional application knowledge pilot

**Draft, manual entrypoint.** Read repository [AGENTS.md](../AGENTS.md), applicable workspace/stack contexts and Skills **before** this index. Use knowledge only for explaining cross-component relationships; never as a source of operational authorization, current-state monitoring, recovery commands or incident-writing privileges.

- [Analysis and reporting boundaries](reporting-boundaries.md): when daily cron, processing, SMTP preparation and downstream effects are separate.
- [Incident lifecycle boundaries](incident-lifecycle-boundaries.md): episode persistence, idempotent iTop Incident/link creation, offline outbox intent, transport acceptance and uncertain-attempt reconciliation, and the two distinct apply gates.

Open **at most one or two** relevant concepts, then inspect their exact canonical sources at the task's pinned SHA. This is an application-level selection index, not a second copy of the [MFH root pilot](http://192.168.3.4:3000/massimo/swarm-infra/src/commit/83ce7d2565b10b67933dde08f7d01753e98c1b44/knowledge/index.md), and it is **not automatically routed** by `.vscode/workspace-map.yml`.

**Freshness:** originally drafted from main `4299276099895abdb5fe51e436c8530ed9227460`; both concepts now reviewed against implementation `0ef57cea1cb452c06984b85776ba342dca168c4a` for #830 G5 safety, including the earlier #844 classification and #839 notification boundaries. Recheck cited sources if changed. Both concepts remain `status: draft`, not Human-verified; runtime email delivery and iTop apply state are UNKNOWN without approved live evidence.

**Extract-ready intent:** if source is someday moved into a dedicated application repo, rebind cross-repository source links and governing instructions explicitly. A relative Markdown path is not an API contract or permission to duplicate infrastructure configuration.

Offline #848 package: use local [AGENTS](../AGENTS.md). Local concepts were rebound to the extraction baseline, with original source-repository provenance retained. Human cutover remains pending.
