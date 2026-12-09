# Change — standalone release definition #848 / #850

## 1. Identificazione

- Issue: #848 / #850, coordinated #847 / parent #745
- Baseline: 83ce7d2565b10b67933dde08f7d01753e98c1b44
- Risk: R1 offline source/CI; future identity/settings activation R3, release R2

## 2. Obiettivo

Prepare unchanged application package, impact-based CI and one source authority.

## 3. Stato iniziale della preparazione offline (08/12/2026)

At preparation time the app repository was empty and protection visibility was
UNKNOWN. Infra remains canonical; production 1.2.27, Path B dry_run and G5 APPLY
STOP are unaffected. Subsequent Human bootstrap, worker transport, runner and
repository backup evidence are recorded in
[#850/#8002](http://192.168.3.4:3000/massimo/swarm-infra/issues/850#issuecomment-8002).

## 4. Componenti modificati

Application manifest, version 1.2.28 proposal, isolated smoke and release request template.
App artifact preserves code/test/build hashes, contracts/navigation,
OKF draft links, agent bootstrap and scoped CI; no infra source deletion.

## 5. CI impattati

One proposed app Blocking workflow/job, scoped QNAP runner, no deployment secrets.
Required app context and selector/checkout code unchanged. No server CI for
unpublished patch. Reuse 285 application, 29 selector and 16 checkout tests;
validate the added release metadata and isolated smoke independently.

## 6. Dipendenze

App libraries/interfaces, unchanged ledger/schema/mount contracts; infra-controlled
ARM64 build/registry/deploy. Explicit shared worker transport #847 before push.

## 7. Rischi

Staging duplicate is non-authoritative; avoid dual writers. Source provenance
bridge/settings/backup coverage need review and Human activation. No live claim.

## 8. Piano implementazione

Follow the infrastructure-owned migration and cumulative activation plan at
massimo/swarm-infra, docs/runbooks/wp19-1-activation.md: offline validation,
initial Human approval of worker/bootstrap/service/profile activation, feature
publication + CI, release admission and explicit source authority cutover.
No infrastructure authority is duplicated in this repository.

## 9. Piano rollback

Keep patches/histories/data; stop publication/releases, retain infra authority
until cutover. Reconcile accepted app changes by reviewed commit if ownership
returns. No reset, force push, data/ledger restore or runtime operation now.

## 10. Verifiche pre-deploy

41 file hashes, 285 app tests, selector positive/negative/diff-error fallback,
checkout credentials, shared identity Git/worktree fixtures, syntax/links/OKF.

## 11. Verifiche post-deploy

N/A offline; initial activation requires the cumulative Human decision. Later
assigned standard releases use applicable active infra profiles without a new
per-run GO; missing prerequisites or out-of-profile operations stop.

## 12. Esito della preparazione offline

Reviewable offline package and patches only. No commit/push/settings/credential,
image publication, runtime change, iTop write or extra live observation.
Publication and CI outcomes belong to the PR and issue evidence; this historical
preparation record does not assert a merge, source cutover or runtime release.

## CMDB impact

None now; CMDB/backup/mount ownership remains infrastructure.

## iTop references

None changed; no new grant, Incident, relationship, SMTP or notification action.
