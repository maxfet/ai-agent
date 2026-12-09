# ai-agent application contracts — extraction baseline

Source baseline and unchanged file hashes: [provenance](extraction-provenance.json).
This describes application interfaces; production policy and values stay in swarm-infra.
No live state, entitlement or deployment approval is asserted.

| Contract | Application authority | Infrastructure/external authority |
|---|---|---|
| Entrypoint / HTTP | `python -m swarm_agent`; `__main__.py`: GET `/health`, POST `/webhook/alert`; one APScheduler plus in-process classification gate | placement, port exposure, Cloudflare routing, allowed real invocations |
| Loki / model | `loki_client.py`, `llm.py`, `sift.py`: complete admitted-batch classification, coverage gaps/pending, confidence/critical validation | credentials, endpoint provisioning and budget/authorized observation |
| SMTP reporting | `email_client.py`: independent empty-result/dry-run/send boundaries; acceptance does not prove receipt | account/recipient/secret provisioning and Human test/activation |
| Normal operation | `catalog_updater.py`: exact confirmed identity, confidence and critical bypass; auto-silence remains fail-closed | persistent mount, backup, no manual catalog edits during migration |
| Incident Path B | router + adapter: global `DRY_RUN=false` AND `AI_AGENT_INCIDENT_MODE=apply`, configuration/readback/idempotency and mapping gates | separate Human GO, existing iTop profiles/grants/objects and native notifications |
| Persistence | `incident_ledger.py`: schema version 1, JSON/JSONL audit, lock/pending commit protocol, acquisition/classification pending separate from Incident intent | mount consistency, GlusterFS, permissions, backup/restore and retention decisions |
| Offline outbox | `incident_notifications.py`: optional planning defaults false, fake injected transport only; immutable intent and version-1 attempt state | no runtime wiring or real sender enabled by extraction |
| Image | unchanged Dockerfile: Python 3.12 slim, package/dependency build context | registry credentials, ARM64 manager build, unique semver/digest admission and controlled rollout |

Schema and serialized behavior are unchanged because the implementation is copied
byte for byte. Existing fixture tests cover old records, pending/audit, lock and
UNCERTAIN failure boundaries. This does not certify mixed-version writers or
filesystem recovery. Migration is source ownership only: no ledger/catalog
copy, restore, deletion or format rewrite. Roll back an image only through infra;
never erase new state to make an older image start. Downgrade compatibility needs
its existing explicit gate, including the 1.2.26 auto-silence risk.

Names-only configuration authority: `config_check.REQUIRED_ENV_KEYS`;
`secrets_loader.SECRET_ENV_VARS`, `BASELINE_REQUIRED_VARS`, mode `file|docker`;
module-specific options remain defined by code. No `.env` or credential fixture
is shipped. Baseline secret interface names are `openai_api_key`,
`grafana_cloud_logs_token`, `smtp_password`, `pathb_itop_auth_token` and
`pathb_itop_read_auth_token`. Cloudflared's token belongs to infra, not this app.
No config values should be duplicated into a second deployment template here.

Backward-compatible build/deploy keeps image repository `maxfet/swarm-ai-agent`,
command, paths, external secret names and all production Compose specs unchanged.
External SDK requirements retain existing lower bounds; Python base/dependencies
are not fully digest/lock pinned. That pre-existing reproducibility limit must
be recorded with each future image digest; no silent upgrade is included here.

Release definition: [manifest](../.mfh/application.json), [VERSION](../VERSION) and [isolated image smoke](../.mfh/smoke.py). Build/deploy/rollback are requested through the common Infrastructure Services contract; no infrastructure credential is present in this repository. Version 1.2.28 is an unpublished proposal, with unchanged 1.2.27 application behavior.
