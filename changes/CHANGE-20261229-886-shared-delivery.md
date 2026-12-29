# Change — #886 shared explicit delivery consumer

## 1. Identification

Issue: swarm-infra #886; mandate #12731/#12768; app BASE `441c63ffeab85d494e2ecff595b6783dd1cc80ff`. Codex writer; independent ChatGPT review and Human approval/merge.

## 2. Objective

Align app worker instructions with the shared infrastructure delivery proposal. This app does not duplicate hook implementation, identities or policy. Existing required CI workflow and schedule remain unchanged; latest HEAD native cancellation remains LIMIT.

## 8. Implementation plan

Document the shared worker snapshot, activation dependency and rollback; test documentation/CI boundary offline. Merge and activation require the coordinated infrastructure PR; no hooks/config are installed by this change.

## 9. Rollback plan

Revert documentation through a reviewed PR. Operational rollback of the shared snapshot requires the infrastructure activation plan and suspension of commits because the previous hook can auto-publish.

## 10. Pre-deploy checks

Review both repository HEADs, local tests and required status; no production deployment or credential changes.

## 11. Post-deploy checks

Only after coordinated Human GO: verify effective snapshot, local commits without network, explicit worker delivery and exact HEAD, no duplicate PR and preserved pre-push guard. Latest HEAD acceptance is a separate unresolved technical gate.

## CMDB impact

ApplicationSolution: none. CI infrastructure and required contexts: unchanged. Endpoints, host services, storage, network and backup: none for this source PR; Git configuration backup required before future activation. Risk: shared local lock is not distributed; native cancellation not qualified. No application runtime, secrets or grant change.

## Gates

One joint ChatGPT review, independent Human approval/merge and operational GO. #954 remains downstream of latest HEAD acceptance. No OKF semantic change: existing delivery boundary remains authoritative.
